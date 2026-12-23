import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { basename, dirname, join, relative, sep } from "node:path";
import {
  AUTHORING_SNAPSHOT,
  authoringBuildInput,
  writeAuthoringSnapshot,
} from "./authoring-input.js";
import { IMPORT_META_URL } from "./launcher-source.js";
import { removeTree } from "./parallel-files.js";
import { inventory, isRuntimeIrrelevant } from "./payload.js";
import {
  renameWithRetry,
  TRANSIENT_ATTEMPTS,
  TRANSIENT_RETRY_MS,
} from "./rename-retry.js";
import {
  type BundleMetadata,
  type BundleTree,
  bundleEntryKey,
  lookupBundle,
  lookupInstallTree,
  placeBundle,
  type RuntimeCache,
  storeBundle,
} from "./runtime-cache.js";
import { workspacePackages } from "./runtime-dependencies.js";
import { listPayloadPackages, type PayloadPackage } from "./supply-chain.js";

const posix = (path: string) => path.split(sep).join("/");

/** An `exports` pattern target with every `*` replaced, as Node resolves it. */
export function wildcardTarget(target: string, subpath: string): string {
  return target.replaceAll("*", () => subpath);
}

export interface BundleOptions {
  /**
   * The runtime cache: when it holds the bundled runtime of these exact
   * dependencies the bundler does not run, and a bundler run is stored in it.
   */
  readonly cache?: RuntimeCache;
  /**
   * The payload still holds source maps and declarations: leave them out of
   * the files kept from it.
   */
  readonly strip?: boolean;
  /**
   * The payload's packages, when the caller has already listed them (the same
   * list of the same tree: it is recorded in bundle.json as it is).
   */
  readonly components?: readonly PayloadPackage[];
  /** Told whether the bundled runtime came from the cache or the bundler ran. */
  readonly onCache?: (found: "hit" | "miss") => void;
  /**
   * The cached bundle `lookupCachedBundle` found, for a payload that holds no
   * installed tree: it is placed, and nothing is read from a tree.
   */
  readonly cached?: CachedBundle;
}

export interface CachedBundle extends BundleTree {
  readonly metadata: BundleMetadata;
  /** The installed tree's identity (the digest of its file list). */
  readonly install: string;
}

/**
 * The bundled runtime `bundleDistribution` would take from `cache`, found
 * without placing the installed tree: the key needs only that tree's esbuild
 * version. Undefined on a miss, or for an entry stored before it recorded
 * what bundle.json needs.
 */
export function lookupCachedBundle(
  cache: RuntimeCache,
): CachedBundle | undefined {
  const tree = lookupInstallTree(cache);
  if (!tree) return undefined;
  let esbuild: string;
  try {
    esbuild = JSON.parse(
      readFileSync(
        join(tree.tree, "node_modules", "esbuild", "package.json"),
        "utf8",
      ),
    ).version;
  } catch {
    return undefined;
  }
  const found = lookupBundle(cache, bundleEntryKey(cache, esbuild));
  return found?.metadata
    ? { ...found, metadata: found.metadata, install: tree.digest }
    : undefined;
}

/**
 * The program the bundler runs in a child process. esbuild resolves a bare
 * import by walking up from the importing file, so an
 * import the payload's own packages do not satisfy (an optional `require` in a
 * try block, say) would be bundled from a `node_modules` above the payload on
 * the build machine: code the lock never named, and a payload that differs
 * between machines. Every input of the first build is therefore checked to lie
 * inside the payload before anything is written.
 */
export function runtimeBundleScript(
  esbuild: string,
  payload: string,
  entries: Readonly<Record<string, string>>,
  runtime: string,
): string {
  const tool = esbuild;
  return `
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { isAbsolute, join, relative, resolve, sep } from 'node:path';
const require = createRequire(${IMPORT_META_URL});
const { build } = require(${JSON.stringify(tool)});
const root = ${JSON.stringify(payload)};
const options = {
 entryPoints: ${JSON.stringify(entries)}, outdir: ${JSON.stringify(runtime)},
 bundle: true, splitting: true, metafile: true, write: false, format: 'esm', platform: 'node', target: 'node22',
 minify: true, sourcemap: false, chunkNames: 'chunk-[hash]',
 external: ['esbuild', 'jiti', '@silvia-odwyer/photon-node'],
 banner: {js: 'import {createRequire as __pishipRequire} from "node:module"; const require=__pishipRequire(${IMPORT_META_URL});'},
 plugins: [{ name: 'preserve-module-asset-urls', setup(build) {
  build.onLoad({filter: /\\.[cm]?js$/}, ({path}) => {
   const text = readFileSync(path, 'utf8');
   if (!text.includes('${IMPORT_META_URL}')) return;
   const source = relative(root,path).split(sep).join('/');
   return {contents: text.replaceAll('${IMPORT_META_URL}', 'new URL('+JSON.stringify('../'+source)+', ${IMPORT_META_URL}).href'), loader:'js'};
  });
 }}]
};
const scan = await build(options);
const outside = Object.keys(scan.metafile.inputs).filter((file) => {
 const path = relative(root, resolve(process.cwd(), file));
 return path.startsWith('..') || isAbsolute(path);
});
if (outside.length) throw new Error('the bundle would include files outside the payload: ' + outside.slice(0, 5).join(', '));
const sources = [];
const mapping = {};
for (const [name, path] of Object.entries(options.entryPoints)) {
 if (name.endsWith('worker') || name === 'piship-pi-environment') continue;
 const output = Object.entries(scan.metafile.outputs).find(([file]) => file.replaceAll('\\\\','/').endsWith('/'+name+'.js'))?.[1];
 if (!output) throw new Error('Missing bundle entry '+name);
 const names = output.exports;
 const prefix = name.replaceAll('-', '_');
 mapping[name] = names.map(key => [key, prefix+'_'+key]);
 sources.push('export {'+mapping[name].map(([key, renamed])=>key+' as '+renamed).join(',')+'} from '+JSON.stringify(path)+';');
}
const mainSource = ${JSON.stringify(join(runtime, ".main.mjs"))};
const bootSource = ${JSON.stringify(join(runtime, ".boot.mjs"))};
const { writeFileSync, rmSync } = require('node:fs');
writeFileSync(mainSource, sources.join('\\n'));
const dependency = (name, file) => JSON.stringify(join(root, 'node_modules', '@piship', name, 'dist', file));
writeFileSync(bootSource, 'export {formatError} from '+dependency('contracts', 'index.js')+'; export {verifyLaunchPayload} from '+dependency('core', 'index.js')+'; export {preparePiEnvironment} from '+dependency('pi', 'environment.js')+';');
await build({...options, entryPoints: { main: mainSource, boot: bootSource, 'codemode-worker': options.entryPoints['codemode-worker'], 'image-resize-worker': options.entryPoints['image-resize-worker'] }, splitting: false, write:true});
writeFileSync(${JSON.stringify(join(runtime, "exports.json"))}, JSON.stringify(mapping));
rmSync(mainSource); rmSync(bootSource);`;
}

/** Build-time only: combine JS while retaining upstream assets and public exports. */
export function bundleDistribution(
  payload: string,
  options: BundleOptions = {},
): void {
  // The native form also expands Windows 8.3 short names (RUNNER~1), so the
  // paths esbuild reports and the root they are made relative to agree.
  payload = realpathSync.native(payload);
  const strip = options.strip ?? options.cache?.strip === true;
  const prebundled = options.cached;
  const components =
    prebundled?.metadata.components ??
    options.components ??
    listPayloadPackages(payload);
  const runtime = join(payload, "runtime");
  const original = join(payload, ".bundle-input");
  const entries: Record<string, string> = {};
  const shims: { file: string; entry: string }[] = [];
  const add = (name: string, file: string, source = file) => {
    entries[name] = source;
    shims.push({ file, entry: name });
  };
  // A cached bundle placed without its tree needs none of this.
  if (!prebundled) {
    for (const name of workspacePackages) {
      const directory = join(payload, "node_modules", "@piship", name);
      const manifest = JSON.parse(
        readFileSync(join(directory, "package.json"), "utf8"),
      );
      for (const [key, value] of Object.entries(manifest.exports ?? {})) {
        const target =
          typeof value === "string"
            ? value
            : (value as { import?: string }).import;
        if (!target?.endsWith(".js")) continue;
        const file = join(directory, target);
        const entry = `piship-${name}${key === "." ? "" : key.slice(1).replaceAll("/", "-")}`;
        add(
          entry,
          file,
          name === "pi" && key === "."
            ? join(directory, "dist", "bundle.js")
            : file,
        );
      }
    }
    // Public module shims preserve extension imports.
    const upstream = join(payload, "node_modules", "@earendil-works");
    for (const name of [
      "pi-coding-agent",
      "pi-ai",
      "pi-agent-core",
      "pi-codemode",
      "pi-tui",
    ]) {
      const directory = join(upstream, name);
      const manifest = JSON.parse(
        readFileSync(join(directory, "package.json"), "utf8"),
      );
      const keys =
        name === "pi-ai"
          ? [".", "./compat", "./models", "./oauth", "./providers/all"]
          : ["."];
      for (const key of keys) {
        const declared =
          manifest.exports?.[key] ??
          (key.startsWith("./providers/")
            ? {
                import: wildcardTarget(
                  manifest.exports["./providers/*"].import,
                  key.slice("./providers/".length),
                ),
              }
            : undefined);
        const target =
          typeof declared === "string"
            ? declared
            : (declared?.import ?? (key === "." ? manifest.main : undefined));
        if (target)
          add(
            `${name}${key === "." ? "" : key.slice(1).replaceAll("/", "-")}`,
            join(directory, target),
          );
      }
    }
    const typebox = join(payload, "node_modules", "typebox");
    const typeboxManifest = JSON.parse(
      readFileSync(join(typebox, "package.json"), "utf8"),
    );
    for (const [key, value] of Object.entries(typeboxManifest.exports)) {
      const target = (value as { import: string }).import;
      add(
        `typebox${key === "." ? "" : key.slice(1).replaceAll("/", "-")}`,
        join(typebox, target),
      );
    }
    // Pi's extension loader resolves the pi-ai import of an extension to this
    // file by its path next to the loader (Pi 1.5.0).
    add(
      "pi-ai-extension-view",
      join(
        upstream,
        "pi-coding-agent",
        "dist",
        "core",
        "extensions",
        "pi-ai-extension-view.js",
      ),
    );
    add(
      "codemode-worker",
      join(upstream, "pi-codemode", "dist", "runtime", "worker.js"),
      join(
        payload,
        "node_modules",
        "@piship",
        "pi",
        "dist",
        "bundle-worker.js",
      ),
    );
    // This is an upstream runtime asset, not an integration import. Preserve its
    // code untouched and let the bundler follow its own relative dependencies.
    add(
      "image-resize-worker",
      join(
        upstream,
        "pi-coding-agent",
        "dist",
        "utils",
        "image-resize-worker.js",
      ),
    );
  }
  const load = createRequire(join(payload, "package.json"));
  const key =
    options.cache && !prebundled
      ? bundleEntryKey(options.cache, load("esbuild/package.json").version)
      : undefined;
  const cached =
    prebundled ??
    (options.cache && key ? lookupBundle(options.cache, key) : undefined);
  let placed = false;
  if (prebundled) {
    // No tree to bundle from instead: a failure here stands.
    placeBundle(prebundled, payload);
    placed = true;
  } else if (cached) {
    renameWithRetry(join(payload, "node_modules"), original);
    try {
      placeBundle(cached, payload);
      placed = true;
    } catch {
      // An entry that cannot be placed is bundled again from the tree.
      rmSync(runtime, { recursive: true, force: true });
      rmSync(join(payload, "node_modules"), { recursive: true, force: true });
      renameWithRetry(original, join(payload, "node_modules"));
    }
  }
  if (options.cache) options.onCache?.(placed ? "hit" : "miss");
  if (!placed) {
    mkdirSync(runtime, { recursive: true });
    const tool = load.resolve("esbuild");
    const script = runtimeBundleScript(tool, payload, entries, runtime);
    // biome-ignore lint/plugin: `node -` reads stdin with events, which did not hang.
    const result = spawnSync(process.execPath, ["--input-type=module", "-"], {
      input: script,
      encoding: "utf8",
      maxBuffer: 8 * 1024 * 1024,
    });
    if (result.status !== 0)
      throw new Error(
        `Runtime bundling failed: ${result.stderr || result.error?.message}`,
      );
    renameWithRetry(join(payload, "node_modules"), original);
  }
  const copyOptions = strip
    ? {
        recursive: true,
        filter: (path: string) => !isRuntimeIrrelevant(basename(path)),
      }
    : { recursive: true };
  const keep = (path: string) => {
    const source = join(original, path);
    if (!existsSync(source)) return;
    const target = join(payload, "node_modules", path);
    mkdirSync(dirname(target), { recursive: true });
    cpSync(source, target, copyOptions);
  };
  try {
    if (!placed) {
      // Package metadata and the small number of paths opened at runtime.
      for (const name of workspacePackages)
        keep(`@piship/${name}/package.json`);
      for (const name of [
        "pi-coding-agent",
        "pi-ai",
        "pi-agent-core",
        "pi-codemode",
        "pi-tui",
      ])
        keep(`@earendil-works/${name}/package.json`);
      for (const asset of [
        "package.json",
        "README.md",
        "CHANGELOG.md",
        "dist/modes/interactive/theme/dark.json",
        "dist/modes/interactive/theme/light.json",
        "dist/modes/interactive/assets",
        "dist/core/export-html/template.html",
        "dist/core/export-html/template.css",
        "dist/core/export-html/template.js",
        "dist/core/export-html/vendor",
      ])
        keep(`@earendil-works/pi-coding-agent/${asset}`);
      keep(
        `@earendil-works/pi-tui/native/${process.platform}/prebuilds/${process.platform}-${process.arch}`,
      );
      keep("typebox/package.json");
      keep("quickjs-wasi/package.json");
      keep("quickjs-wasi/quickjs.wasm");
      const jiti = "@earendil-works/pi-coding-agent/node_modules/jiti";
      if (existsSync(join(original, jiti))) {
        for (const file of [
          "package.json",
          "lib/jiti.mjs",
          "lib/jiti-static.mjs",
          "dist/jiti.cjs",
          "dist/babel.cjs",
        ]) {
          const target = join(payload, "node_modules", "jiti", file);
          mkdirSync(dirname(target), { recursive: true });
          cpSync(join(original, jiti, file), target);
        }
      }
      const photon =
        "@earendil-works/pi-coding-agent/node_modules/@silvia-odwyer/photon-node";
      if (existsSync(join(original, photon))) {
        mkdirSync(join(payload, "node_modules", "@silvia-odwyer"), {
          recursive: true,
        });
        cpSync(
          join(original, photon),
          join(payload, "node_modules", "@silvia-odwyer", "photon-node"),
          copyOptions,
        );
      }
      // Installed management commands still need the exact dependency metadata,
      // while authoring sources travel as one compressed file, expanded only for builds.
      const input = "@piship/core/dist/build-input";
      writeAuthoringSnapshot(
        authoringBuildInput(),
        join(payload, "node_modules", input, AUTHORING_SNAPSHOT),
      );
      keep(`${input}/package.json`);
      keep(`${input}/package-lock.json`);
      for (const name of workspacePackages)
        keep(`${input}/packages/${name}/package.json`);
      for (const shim of shims) {
        mkdirSync(dirname(shim.file), { recursive: true });
        const mapping = JSON.parse(
          readFileSync(join(runtime, "exports.json"), "utf8"),
        ) as Record<string, [string, string][]>;
        const output = shim.entry.endsWith("worker")
          ? `${shim.entry}.js`
          : shim.entry === "piship-pi-environment"
            ? "boot.js"
            : "main.js";
        const target = posix(
          relative(dirname(shim.file), join(runtime, output)),
        );
        const exports = mapping[shim.entry]
          ?.map(([key, renamed]) => `${renamed} as ${key}`)
          .join(", ");
        writeFileSync(
          shim.file,
          exports
            ? `export {${exports}} from ${JSON.stringify(target)};\n`
            : `export * from ${JSON.stringify(target)};\n`,
        );
      }
    }
    const commandDirectory = join(payload, "bin");
    // A runtime release has no branded command.
    for (const command of existsSync(commandDirectory)
      ? readdirSync(commandDirectory)
      : []) {
      const path = join(commandDirectory, command);
      if (command.endsWith(".cmd")) continue;
      const source = readFileSync(path, "utf8");
      writeFileSync(
        path,
        source
          .replace(
            'import { formatError } from "@piship/contracts";',
            'import { formatError as bootFormatError } from "../runtime/boot.js";\nlet formatError = bootFormatError;',
          )
          .replaceAll('"@piship/core"', '"../runtime/boot.js"')
          .replaceAll('"@piship/pi/environment"', '"../runtime/boot.js"')
          .replace(
            "preparePiEnvironment(metadata.app.id);",
            `preparePiEnvironment(metadata.app.id);\n  process.env.PI_PACKAGE_DIR = fileURLToPath(new URL("../node_modules/@earendil-works/pi-coding-agent/", ${IMPORT_META_URL}));\n  formatError = (await import("@piship/contracts")).formatError;`,
          ),
      );
    }
    rmSync(join(runtime, "exports.json"), { force: true });
    writeFileSync(
      join(payload, "metadata", "bundle.json"),
      `${JSON.stringify(
        {
          format: "esbuild-node-esm",
          components,
          entries: prebundled?.metadata.entries ?? Object.keys(entries),
          files: readdirSync(runtime).length,
        },
        null,
        2,
      )}\n`,
    );
  } finally {
    removeTree(original, {
      attempts: TRANSIENT_ATTEMPTS,
      delay: TRANSIENT_RETRY_MS,
    });
  }
  // Bundled files taken from the cache were hashed when it stored them.
  const digests = inventory(payload, cached && placed ? cached.inventory : {});
  if (!placed && options.cache && key)
    storeBundle(
      options.cache,
      key,
      payload,
      digests,
      Object.keys(digests).filter(
        (name) =>
          name.startsWith("runtime/") || name.startsWith("node_modules/"),
      ),
      {
        // Vendored Pi packages are not part of the bundle's key.
        components: components.filter((item) =>
          item.path.startsWith("node_modules/"),
        ),
        entries: Object.keys(entries),
      },
    );
  writeFileSync(
    join(payload, "metadata", "inventory.json"),
    `${JSON.stringify(digests, null, 2)}\n`,
  );
}
