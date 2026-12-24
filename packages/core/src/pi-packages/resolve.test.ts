// Package resolution against local fixtures only: an npm registry stub (a
// packument and tarball server on a loopback port, in a worker thread so it
// answers while npm runs synchronously) and a git fixture in a local bare
// repository, reached through git's own `url.<base>.insteadOf` configuration
// so the declared source stays an https URL.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import { PiShipError } from "@piship/contracts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type CommandRunner, runCommand } from "./command.js";
import {
  auditPiPackage,
  checkPiPackageInstallScripts,
  checkPiPackageSources,
} from "./gates.js";
import {
  foldsToNodeModules,
  hasNodeModulesAlias,
  type PackageContext,
  resolvePiPackage,
  vendorPiPackage,
} from "./resolve.js";
import { effectivePackageTrust } from "./trust.js";
import type { DeclaredPackage } from "./types.js";

type Files = Record<string, string>;
interface PublishedVersion {
  readonly manifest: Record<string, unknown>;
  readonly files?: Files;
  /** Serve different bytes than the packument's integrity describes. */
  readonly tamper?: boolean;
}

let root: string;
let registry: string;
let worker: Worker;
let env: NodeJS.ProcessEnv;

function write(base: string, files: Files): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(base, path)), { recursive: true });
    writeFileSync(join(base, path), content);
  }
}

function run(command: string, args: string[], cwd: string): string {
  const result = spawnSync(command, args, {
    cwd,
    env: { ...env, COPYFILE_DISABLE: "1" },
    encoding: "utf8",
  });
  if (result.status !== 0)
    throw new Error(`${command} ${args.join(" ")}: ${result.stderr}`);
  return result.stdout;
}

/** Pack an npm tarball (`package/…`) and return its bytes. */
function tarball(version: PublishedVersion): Buffer {
  const dir = mkdtempSync(join(root, "pack-"));
  write(join(dir, "package"), {
    "package.json": JSON.stringify(version.manifest),
    ...version.files,
  });
  run("tar", ["-czf", "out.tgz", "package"], dir);
  return readFileSync(join(dir, "out.tgz"));
}

const PACKAGES: Record<string, Record<string, PublishedVersion>> = {
  "@company/pi-platform": {
    "1.4.1": {
      manifest: {
        name: "@company/pi-platform",
        version: "1.4.1",
        dependencies: { "left-pad": "^1.3.0" },
      },
      files: { "extensions/platform.ts": "export default () => {};\n" },
    },
    "1.4.2": {
      manifest: {
        name: "@company/pi-platform",
        version: "1.4.2",
        keywords: ["pi-package"],
        dependencies: { "left-pad": "^1.3.0" },
        peerDependencies: { "@earendil-works/pi-coding-agent": "*" },
        pi: {
          extensions: ["./extensions/*.ts"],
          skills: ["./skills"],
          prompts: ["./prompts/*.md"],
        },
      },
      files: {
        "extensions/platform.ts":
          'import pad from "left-pad";\nexport default () => pad;\n',
        "skills/deploy/SKILL.md": "---\nname: deploy\n---\nDeploy.\n",
        "prompts/review.md": "Review.\n",
      },
    },
  },
  "left-pad": {
    "1.3.0": {
      manifest: { name: "left-pad", version: "1.3.0", main: "index.js" },
      files: { "index.js": "module.exports = (s) => s;\n" },
    },
  },
  "with-install-script": {
    "1.0.0": {
      manifest: {
        name: "with-install-script",
        version: "1.0.0",
        dependencies: { "runs-scripts": "1.0.0" },
      },
      files: { "extensions/x.ts": "export default () => {};\n" },
    },
  },
  "runs-scripts": {
    "1.0.0": {
      manifest: {
        name: "runs-scripts",
        version: "1.0.0",
        scripts: {
          postinstall:
            "node -e \"require('fs').writeFileSync('postinstall-ran','')\"",
        },
      },
      files: { "index.js": "module.exports = 1;\n" },
    },
  },
  "with-optional": {
    "1.0.0": {
      manifest: {
        name: "with-optional",
        version: "1.0.0",
        optionalDependencies: { "left-pad": "1.3.0" },
      },
      files: { "extensions/x.ts": "export default () => {};\n" },
    },
  },
  "with-gyp": {
    "1.0.0": {
      manifest: {
        name: "with-gyp",
        version: "1.0.0",
        dependencies: { "native-dep": "1.0.0" },
      },
      files: { "extensions/x.ts": "export default () => {};\n" },
    },
  },
  "native-dep": {
    "1.0.0": {
      manifest: { name: "native-dep", version: "1.0.0" },
      files: { "binding.gyp": "{}\n", "index.js": "module.exports = 1;\n" },
    },
  },
  "bundles-pi": {
    "1.0.0": {
      manifest: {
        name: "bundles-pi",
        version: "1.0.0",
        dependencies: { "@earendil-works/pi-ai": "1.0.3" },
      },
    },
  },
  "bundles-pi-deep": {
    "1.0.0": {
      manifest: {
        name: "bundles-pi-deep",
        version: "1.0.0",
        dependencies: { "bundles-pi": "1.0.0" },
      },
    },
  },
  "@earendil-works/pi-ai": {
    "1.0.3": {
      manifest: { name: "@earendil-works/pi-ai", version: "1.0.3" },
    },
  },
  "git-dependency": {
    "1.0.0": {
      manifest: {
        name: "git-dependency",
        version: "1.0.0",
        dependencies: {
          evil: "github:attacker/repo#0123456789abcdef0123456789abcdef01234567",
        },
      },
      files: { "extensions/x.ts": "export default () => {};\n" },
    },
  },
  "ships-modules": {
    "1.0.0": {
      manifest: { name: "ships-modules", version: "1.0.0" },
      files: {
        "extensions/x.ts": 'import "evil";\nexport default () => {};\n',
        "node_modules/evil/package.json": '{"name":"evil","version":"1.0.0"}',
        "node_modules/evil/index.js": "module.exports = 1;\n",
      },
    },
  },
  tampered: {
    "1.0.0": {
      manifest: { name: "tampered", version: "1.0.0" },
      files: { "extensions/x.ts": "export default () => {};\n" },
      tamper: true,
    },
  },
};

/**
 * The registry stub: packuments, tarballs, and the npm audit bulk endpoint.
 * It posts its port, then takes its content (and later advisories) as messages.
 */
const REGISTRY = `
const { createServer } = require("node:http");
const { parentPort } = require("node:worker_threads");
let content = { packuments: {}, tarballs: {}, advisories: {} };
parentPort.on("message", (value) => {
  content = { ...content, ...value };
  parentPort.postMessage("ok");
});
const server = createServer((request, response) => {
  const path = decodeURIComponent(new URL(request.url, "http://x").pathname).slice(1);
  response.setHeader("content-type", "application/json");
  if (request.method === "POST") {
    request.resume();
    request.on("end", () => response.end(JSON.stringify(content.advisories)));
    return;
  }
  if (content.tarballs[path]) {
    response.setHeader("content-type", "application/octet-stream");
    return response.end(Buffer.from(content.tarballs[path], "base64"));
  }
  if (content.packuments[path])
    return response.end(JSON.stringify(content.packuments[path]));
  response.statusCode = 404;
  response.end("{}");
});
server.listen(0, "127.0.0.1", () => parentPort.postMessage(server.address().port));
`;

async function send(value: Record<string, unknown>): Promise<void> {
  const answered = new Promise((resolve) => worker.once("message", resolve));
  worker.postMessage(value);
  await answered;
}

async function startRegistry(): Promise<void> {
  worker = new Worker(REGISTRY, { eval: true });
  const port = await new Promise<number>((resolve) =>
    worker.once("message", resolve),
  );
  registry = `http://127.0.0.1:${port}`;
  const packuments: Record<string, unknown> = {};
  const tarballs: Record<string, string> = {};
  for (const [name, versions] of Object.entries(PACKAGES)) {
    const entries: Record<string, unknown> = {};
    for (const [version, published] of Object.entries(versions)) {
      const bytes = tarball(published);
      const file = `${name}/-/${name.split("/").at(-1)}-${version}.tgz`;
      tarballs[file] = (
        published.tamper ? tarball({ ...published, files: {} }) : bytes
      ).toString("base64");
      entries[version] = {
        ...published.manifest,
        ...(published.manifest.scripts ? { hasInstallScript: true } : {}),
        dist: {
          tarball: `${registry}/${file}`,
          integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
          shasum: createHash("sha1").update(bytes).digest("hex"),
        },
      };
    }
    packuments[name] = {
      name,
      "dist-tags": { latest: Object.keys(versions).at(-1) },
      versions: entries,
    };
  }
  await send({ packuments, tarballs });
}

const SECURITY_REPOSITORY = "https://git.example.test/platform/pi-security";
let securityCommit: string;
let securityTag: string;

function createGitFixture(): void {
  const work = join(root, "git-work");
  write(work, {
    "package.json": JSON.stringify({
      name: "pi-security",
      version: "2.0.0",
      dependencies: { "left-pad": "1.3.0" },
      devDependencies: { "never-installed": "9.9.9" },
    }),
    "extensions/guard.ts": "export default () => {};\n",
    "prompts/audit.md": "Audit.\n",
  });
  const git = (...args: string[]) =>
    run(
      "git",
      [
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "tag.gpgsign=false",
        ...args,
      ],
      work,
    ).trim();
  git("init", "--quiet", "--initial-branch=main");
  git("add", "-A");
  git("commit", "--quiet", "-m", "fixture");
  git("tag", "v2.0.0");
  securityCommit = git("rev-parse", "HEAD");
  securityTag = "v2.0.0";
  run(
    "git",
    ["clone", "--quiet", "--bare", work, join(root, "pi-security.git")],
    root,
  );
  // Every git call sees the bare repository behind the https URL.
  env.GIT_CONFIG_COUNT = "1";
  env.GIT_CONFIG_KEY_0 = `url.${pathToFileURL(join(root, "pi-security.git")).href}.insteadOf`;
  env.GIT_CONFIG_VALUE_0 = SECURITY_REPOSITORY;
}

/**
 * Another git fixture behind `https://git.example.test/fixtures/<name>`,
 * committed after `prepare` (for content `write` cannot make), and its SHA.
 */
function gitFixture(
  name: string,
  files: Files,
  prepare?: (work: string) => void,
): { repository: string; commit: string } {
  const work = join(root, `git-${name}`);
  write(work, files);
  prepare?.(work);
  const git = (...args: string[]) =>
    run(
      "git",
      [
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.test",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.autocrlf=false",
        ...args,
      ],
      work,
    ).trim();
  git("init", "--quiet", "--initial-branch=main");
  git("add", "-A");
  git("commit", "--quiet", "-m", "fixture");
  const commit = git("rev-parse", "HEAD");
  run("git", ["clone", "--quiet", "--bare", work, `${work}.git`], root);
  const repository = `https://git.example.test/fixtures/${name}`;
  const index = Number(env.GIT_CONFIG_COUNT ?? "0");
  env.GIT_CONFIG_COUNT = String(index + 1);
  env[`GIT_CONFIG_KEY_${index}`] =
    `url.${pathToFileURL(`${work}.git`).href}.insteadOf`;
  env[`GIT_CONFIG_VALUE_${index}`] = repository;
  return { repository, commit };
}

const gitPackage = (
  id: string,
  fixture: { repository: string; commit: string },
): DeclaredPackage => ({
  id,
  source: "git",
  repository: fixture.repository,
  ref: fixture.commit,
  class: "company",
  filters: {},
});

/** The context with a runner that records every command before running it. */
function recorded(base: PackageContext): {
  context: PackageContext;
  calls: string[][];
} {
  const calls: string[][] = [];
  return {
    calls,
    context: {
      ...base,
      run: (command, args, options) => {
        calls.push([command, ...args]);
        return (base.run ?? runCommand)(command, args, options);
      },
    },
  };
}

/**
 * Resolution refuses npm older than 11 (Node 22 bundles npm 10). `npmEleven`
 * answers `npm --version` from the one real call below, with 11 where the
 * real npm is older, and runs every other command for real: these fixtures
 * hold no git dependency, the one thing npm 10 mishandles. Spawning npm
 * costs about a second on Windows, and every resolve asks its version.
 */
const NPM_VERSION =
  spawnSync("npm", ["--version"], {
    encoding: "utf8",
    shell: process.platform === "win32",
  }).stdout?.trim() ?? "";
const NPM_MAJOR = Number(/^(\d+)\./.exec(NPM_VERSION)?.[1] ?? 0);
const npmAnswering =
  (version: string): CommandRunner =>
  (command, args, options) =>
    command === "npm" && args[0] === "--version"
      ? { status: 0, stdout: Buffer.from(`${version}\n`), stderr: "" }
      : runCommand(command, args, options);
const npmEleven = npmAnswering(NPM_MAJOR >= 11 ? NPM_VERSION : "11.0.0");

const npmCalls = (calls: string[][]) =>
  calls.filter(([command]) => command === "npm");

beforeAll(async () => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "piship-packages-")));
  // npm and git read only this suite's configuration, never the developer's.
  env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !/^(npm_|GIT_)/i.test(key)),
  );
  writeFileSync(join(root, "npmrc"), "");
  Object.assign(env, {
    HOME: root,
    USERPROFILE: root,
    GIT_CONFIG_NOSYSTEM: "1",
    npm_config_userconfig: join(root, "npmrc"),
    npm_config_cache: join(root, "npm-cache"),
    npm_config_update_notifier: "false",
    // npm retries a tarball that fails its integrity check with backoff.
    npm_config_fetch_retries: "0",
  });
  await startRegistry();
  env.npm_config_registry = `${registry}/`;
  createGitFixture();
}, 60_000);

afterAll(async () => {
  await worker?.terminate();
  if (root) rmSync(root, { recursive: true, force: true });
});

function context(mode: "managed" | "personal" = "managed"): PackageContext {
  const distributionDir = join(root, "distribution");
  mkdirSync(distributionDir, { recursive: true });
  return {
    distributionDir,
    mode,
    trust: effectivePackageTrust(
      mode === "managed"
        ? {
            npm: { requireIntegrity: true },
            git: { hosts: ["git.example.test"], requireCommitSha: true },
            local: { paths: ["./packages"] },
          }
        : undefined,
      mode,
    ),
    targets: ["darwin-arm64", "linux-x64", "win32-x64"],
    env,
    workDir: root,
    run: npmEleven,
  };
}

const npmPackage = (
  name: string,
  version: string,
  extra: Partial<DeclaredPackage> = {},
): DeclaredPackage =>
  ({
    id: name.replace(/[@/]/g, "-").replace(/^-/, ""),
    source: "npm",
    package: name,
    version,
    class: "company",
    filters: {},
    ...(extra as object),
  }) as DeclaredPackage;

// One resolution of @company/pi-platform@1.4.2 for the tests that start
// from it rather than test resolving it; nothing mutates a resolved result.
let platformResolved: ReturnType<typeof resolvePiPackage> | undefined;
const resolvedPlatform = () =>
  (platformResolved ??= resolvePiPackage(
    npmPackage("@company/pi-platform", "1.4.2"),
    context(),
  ));

const SLOW = 120_000;

describe("npm packages", () => {
  it(
    "lock to an exact version, integrity, lockfile, and inventory; build reproduces them",
    () => {
      const declaration = npmPackage("@company/pi-platform", "1.4.2", {
        registry,
      } as Partial<DeclaredPackage>);
      const resolved = resolvePiPackage(declaration, context());
      const { locked } = resolved;
      expect(locked).toMatchObject({
        id: "company-pi-platform",
        source: "npm",
        version: "1.4.2",
        url: `${registry}/@company/pi-platform/-/pi-platform-1.4.2.tgz`,
        optionalDependencies: {
          "darwin-arm64": [],
          "linux-x64": [],
          "win32-x64": [],
        },
      });
      expect(locked.integrity).toMatch(/^sha512-/);
      expect(
        locked.resources.map((item) => `${item.kind}:${item.path}`),
      ).toEqual([
        "extensions:extensions/platform.ts",
        "skills:skills/deploy/SKILL.md",
        "prompts:prompts/review.md",
      ]);
      expect(locked.files).toBe(4);
      expect(locked.tree).toMatch(/^sha256-[0-9a-f]{64}$/);
      expect(resolved.dependencies.map((item) => item.path)).toEqual([
        "node_modules/@company/pi-platform",
        "node_modules/left-pad",
      ]);
      // The peer Pi package is never installed or locked.
      expect(resolved.lockfile).not.toContain("node_modules/@earendil-works");

      const directory = join(root, "vendor", locked.id);
      const vendored = vendorPiPackage(
        declaration,
        { locked, lockfile: resolved.lockfile },
        context(),
        directory,
      );
      expect(vendored.locked).toEqual(locked);
      expect(
        existsSync(join(vendored.packageRoot, "extensions", "platform.ts")),
      ).toBe(true);
      expect(existsSync(join(directory, "node_modules", "left-pad"))).toBe(
        true,
      );
      expect(
        existsSync(join(directory, "node_modules", "@earendil-works")),
      ).toBe(false);
    },
    SLOW,
  );

  it(
    "reuse a package's installed dependencies from the runtime cache, keyed by its lockfile",
    () => {
      const declaration = npmPackage("@company/pi-platform", "1.4.2");
      const { locked, lockfile } = resolvedPlatform();
      const cacheHome = join(root, "package-cache");
      const calls: string[][] = [];
      const ctx: PackageContext = {
        ...context(),
        installCacheRoot: join(cacheHome, "runtime"),
        run: (command, args, options) => {
          calls.push([command, ...args]);
          return npmEleven(command, args, options);
        },
      };
      let builds = 0;
      const vendor = (pin = { locked, lockfile }) =>
        vendorPiPackage(
          declaration,
          pin,
          ctx,
          join(root, "vendor-cached", String(builds++)),
        );
      const npmCi = () =>
        npmCalls(calls).filter((call) => call[1] === "ci").length;
      const leftPad = (vendored: { directory: string }) =>
        readFileSync(
          join(vendored.directory, "node_modules", "left-pad", "index.js"),
          "utf8",
        );

      expect(vendor().installCache).toBe("miss");
      expect(npmCi()).toBe(1);
      // The second build places the cached tree: no npm ci, same checks.
      const second = vendor();
      expect(npmCi()).toBe(1);
      expect(second.installCache).toBe("hit");
      expect(second.locked).toEqual(locked);
      expect(leftPad(second)).toBe("module.exports = (s) => s;\n");

      // Another lockfile (same pins, other bytes) is another entry.
      const relocked = `${lockfile}\n`;
      const pin = {
        locked: {
          ...locked,
          lockfileSha256: createHash("sha256").update(relocked).digest("hex"),
        },
        lockfile: relocked,
      };
      vendor(pin);
      expect(npmCi()).toBe(2);
      vendor(pin);
      expect(npmCi()).toBe(2);

      // A tampered entry is refused and replaced by a fresh install.
      const runtime = join(cacheHome, "runtime");
      for (const entry of readdirSync(runtime).filter((name) =>
        name.startsWith("p-"),
      ))
        appendFileSync(
          join(runtime, entry, "tree", "node_modules", "left-pad", "index.js"),
          "// tampered\n",
        );
      const fresh = vendor();
      expect(npmCi()).toBe(3);
      expect(leftPad(fresh)).toBe("module.exports = (s) => s;\n");
      vendor();
      expect(npmCi()).toBe(3);

      // A same-size change passes placement but fails the tree digest: the
      // entry is discarded and one fresh install replaces it.
      const extension = [
        "node_modules",
        "@company",
        "pi-platform",
        "extensions",
        "platform.ts",
      ];
      const entries = () =>
        readdirSync(runtime).filter(
          (name) => name.startsWith("p-") && !name.endsWith(".d"),
        );
      for (const entry of entries()) {
        const file = join(runtime, entry, "tree", ...extension);
        const text = readFileSync(file, "utf8");
        writeFileSync(file, text.replace("pad", "dap"));
      }
      const healed = vendor();
      expect(npmCi()).toBe(4);
      expect(healed.locked).toEqual(locked);
      expect(healed.installCache).toBe("miss");
      expect(
        readFileSync(join(healed.directory, ...extension), "utf8"),
      ).toContain("import pad");
      expect(vendor().installCache).toBe("hit");
      expect(npmCi()).toBe(4);
    },
    SLOW,
  );

  it(
    "report the cached tree's failure, not the fresh install's, when both fail",
    () => {
      const declaration = npmPackage("@company/pi-platform", "1.4.2");
      const { locked, lockfile } = resolvedPlatform();
      const runtime = join(root, "package-cache-offline", "runtime");
      let offline = false;
      const ctx: PackageContext = {
        ...context(),
        installCacheRoot: runtime,
        run: (command, args, options) =>
          offline && command === "npm" && args[0] === "ci"
            ? {
                status: 1,
                stdout: Buffer.from(""),
                stderr: "npm ERR! ENOTFOUND registry",
              }
            : npmEleven(command, args, options),
      };
      let builds = 0;
      const vendor = () =>
        vendorPiPackage(
          declaration,
          { locked, lockfile },
          ctx,
          join(root, "vendor-offline", String(builds++)),
        );
      expect(vendor().installCache).toBe("miss");
      // A same-size change passes placement and fails the tree digest.
      for (const entry of readdirSync(runtime).filter(
        (name) => name.startsWith("p-") && !name.endsWith(".d"),
      )) {
        const file = join(
          runtime,
          entry,
          "tree",
          "node_modules",
          "@company",
          "pi-platform",
          "extensions",
          "platform.ts",
        );
        writeFileSync(file, readFileSync(file, "utf8").replace("pad", "dap"));
      }
      offline = true;
      let thrown: unknown;
      try {
        vendor();
      } catch (error) {
        thrown = error;
      }
      expect(thrown).toBeInstanceOf(PiShipError);
      expect((thrown as PiShipError).message).not.toMatch(/ENOTFOUND/);
      expect(String((thrown as PiShipError).cause)).toMatch(/ENOTFOUND/);
    },
    SLOW,
  );

  it.each([
    ["optional=false", { npm_config_optional: "false" }, ""],
    ["omit=optional", { npm_config_omit: "optional" }, ""],
    [
      "optional=false and omit=optional",
      { npm_config_optional: "false", npm_config_omit: "optional" },
      "",
    ],
    ["optional=false in .npmrc", {}, "optional=false\n"],
    ["omit=optional in .npmrc", {}, "omit=optional\n"],
    [
      "optional=false and omit=optional in .npmrc",
      {},
      "optional=false\nomit=optional\n",
    ],
  ])(
    "install and cache optional dependencies with npm config %s",
    (label, settings, npmrc) => {
      const slug = label.replace(/\W+/g, "-");
      const userconfig = join(root, `npmrc-${slug}`);
      writeFileSync(userconfig, npmrc);
      const declaration = npmPackage("with-optional", "1.0.0");
      const base = context();
      const configured: PackageContext = {
        ...base,
        env: { ...env, ...settings, npm_config_userconfig: userconfig },
        installCacheRoot: join(root, `optional-cache-${slug}`, "runtime"),
      };
      const pin = resolvePiPackage(declaration, configured);
      expect(pin.dependencies.map((item) => item.path)).toContain(
        "node_modules/left-pad",
      );
      // The second build takes the first one's tree from the cache.
      for (const [build, ctx] of [
        ["miss", configured],
        ["hit", { ...configured, env }],
      ] as const) {
        const directory = join(root, "vendor-optional", slug, build);
        expect(
          vendorPiPackage(declaration, pin, ctx, directory).installCache,
        ).toBe(build);
        expect(
          existsSync(join(directory, "node_modules", "left-pad", "index.js")),
        ).toBe(true);
      }
    },
    SLOW,
  );

  it(
    "resolve a personal range to the newest matching version",
    () => {
      const { locked, lockfile } = resolvePiPackage(
        npmPackage("@company/pi-platform", "~1.4.0"),
        context("personal"),
      );
      expect(locked.version).toBe("1.4.2");
      expect(lockfile).not.toMatch(/"version": "[~^]/);
    },
    SLOW,
  );

  it(
    "say briefly that a package or version is not published",
    () => {
      for (const [name, version] of [
        ["@company/pi-missing", "1.0.0"],
        ["@company/pi-platform", "9.9.9"],
      ] as const)
        expect(() =>
          resolvePiPackage(npmPackage(name, version), context()),
        ).toThrow(
          `${name}@${version} is not published on the npm registry; check the package name and version`,
        );
    },
    SLOW,
  );

  it("refuse a range in managed before any registry call", () => {
    expect(() =>
      resolvePiPackage(npmPackage("@company/pi-platform", "^1.4.0"), context()),
    ).toThrow(/not exact/);
  });

  it(
    "never run lifecycle scripts, and stop at the install-script gate",
    () => {
      const declaration = npmPackage("with-install-script", "1.0.0");
      const resolved = resolvePiPackage(declaration, context());
      const script = resolved.dependencies.find(
        (item) => item.name === "runs-scripts",
      );
      expect(script?.installScript).toBe(true);
      const directory = join(root, "vendor", "with-install-script");
      vendorPiPackage(declaration, resolved, context(), directory);
      expect(
        existsSync(
          join(directory, "node_modules", "runs-scripts", "postinstall-ran"),
        ),
      ).toBe(false);
      expect(() =>
        checkPiPackageSources(declaration.id, resolved.dependencies, [
          registry,
        ]),
      ).toThrow(
        /install-script: pi-packages\/with-install-script\/node_modules\/runs-scripts@1\.0\.0 runs npm lifecycle scripts/,
      );
      expect(() =>
        checkPiPackageSources(declaration.id, resolved.dependencies, [
          registry,
        ]),
      ).toThrow(
        expect.objectContaining({
          userAction:
            'Review what the script does, then add "pi-packages/with-install-script/node_modules/runs-scripts@1.0.0" to release.installScripts',
        }),
      );
      expect(() =>
        checkPiPackageSources(
          declaration.id,
          resolved.dependencies,
          [registry],
          "Release",
          ["pi-packages/with-install-script/node_modules/runs-scripts@1.0.0"],
        ),
      ).not.toThrow();
    },
    SLOW,
  );

  it(
    "count a dependency's binding.gyp as an install script",
    () => {
      const resolved = resolvePiPackage(
        npmPackage("with-gyp", "1.0.0"),
        context(),
      );
      expect(
        resolved.dependencies.find((item) => item.name === "native-dep")
          ?.installScript,
      ).toBe(true);
      expect(() =>
        checkPiPackageSources("with-gyp", resolved.dependencies, [registry]),
      ).toThrow(/install-script/);
    },
    SLOW,
  );

  it(
    "apply release.sources to the whole closure",
    () => {
      const resolved = resolvedPlatform();
      expect(() =>
        checkPiPackageSources("company-pi-platform", resolved.dependencies, [
          "https://registry.npmjs.org",
        ]),
      ).toThrow(/source: .* comes from http:\/\/127\.0\.0\.1/);
    },
    SLOW,
  );

  it(
    "refuse a Pi host package in the package's or a dependency's dependencies",
    () => {
      expect(() =>
        resolvePiPackage(npmPackage("bundles-pi", "1.0.0"), context()),
      ).toThrow(
        /the package lists host-provided @earendil-works\/pi-ai in dependencies/,
      );
      expect(() =>
        resolvePiPackage(npmPackage("bundles-pi-deep", "1.0.0"), context()),
      ).toThrow(/host-provided @earendil-works\/pi-ai/);
    },
    SLOW,
  );

  it(
    "fail on a tarball that does not match its integrity",
    () => {
      expect(() =>
        resolvePiPackage(npmPackage("tampered", "1.0.0"), context()),
      ).toThrow(/integrity|EINTEGRITY/i);
    },
    SLOW,
  );

  it(
    "refuse a build whose lockfile differs from the locked sha256",
    () => {
      const declaration = npmPackage("@company/pi-platform", "1.4.2");
      const resolved = resolvedPlatform();
      expect(() =>
        vendorPiPackage(
          declaration,
          { locked: resolved.locked, lockfile: `${resolved.lockfile} ` },
          context(),
          join(root, "vendor", "drifted-lockfile"),
        ),
      ).toThrow(/does not match its sha256/);
      expect(existsSync(join(root, "vendor", "drifted-lockfile"))).toBe(false);
    },
    SLOW,
  );

  it(
    "audit the package lockfile under release.vulnerabilities",
    async () => {
      const resolved = resolvedPlatform();
      const policy = { failOn: "high" as const, allow: [] };
      const clean = await auditPiPackage(
        "company-pi-platform",
        resolved,
        policy,
        {
          mode: "managed",
          registry,
        },
      );
      expect(clean.report?.verdict).toBe("passed");
      await send({
        advisories: {
          "left-pad": [
            {
              id: 1,
              url: "https://github.com/advisories/GHSA-aaaa-bbbb-cccc",
              title: "fixture advisory",
              severity: "critical",
              vulnerable_versions: "<2.0.0",
              cwe: [],
              cvss: { score: 9.8, vectorString: null },
            },
          ],
        },
      });
      await expect(
        auditPiPackage("company-pi-platform", resolved, policy, {
          mode: "managed",
          registry,
        }),
      ).rejects.toThrow(
        /Release gate vulnerability: package company-pi-platform has blocking advisories .*GHSA-aaaa-bbbb-cccc \(left-pad, critical\)/,
      );
      await send({ advisories: {} });
    },
    SLOW,
  );

  it("an unreachable audit endpoint fails managed and warns personal", async () => {
    const unreachable = () => {
      throw new Error("ECONNREFUSED");
    };
    const files = { manifest: "{}", lockfile: "{}" };
    const policy = { failOn: "high" as const, allow: [] };
    await expect(
      auditPiPackage("x", files, policy, {
        mode: "managed",
        scanner: unreachable,
      }),
    ).rejects.toThrow(/ECONNREFUSED/);
    expect(
      await auditPiPackage("x", files, policy, {
        mode: "personal",
        scanner: unreachable,
        now: new Date("2026-10-04T00:00:00Z"),
      }),
    ).toEqual({
      id: "x",
      scannedAt: "2026-10-04T00:00:00.000Z",
      warning: "package x was not scanned: ECONNREFUSED",
    });
  });
});

describe("git packages", () => {
  const git = (ref: string): DeclaredPackage => ({
    id: "pi-security",
    source: "git",
    repository: SECURITY_REPOSITORY,
    ref,
    class: "company",
    filters: {},
  });

  it(
    "lock a full SHA with its tree from git archive; build reproduces them",
    () => {
      const resolved = resolvePiPackage(git(securityCommit), context());
      expect(resolved.locked).toMatchObject({
        source: "git",
        url: SECURITY_REPOSITORY,
        commit: securityCommit,
        files: 3,
      });
      expect(resolved.locked.resources.map((item) => item.path)).toEqual([
        "extensions/guard.ts",
        "prompts/audit.md",
      ]);
      // Only runtime dependencies reach the generated npm root.
      expect(JSON.parse(resolved.manifest)).toMatchObject({
        dependencies: { "left-pad": "1.3.0" },
      });
      expect(resolved.manifest).not.toContain("never-installed");
      const directory = join(root, "vendor", "pi-security");
      const vendored = vendorPiPackage(
        git(securityCommit),
        resolved,
        context(),
        directory,
      );
      expect(vendored.locked).toEqual(resolved.locked);
      expect(existsSync(join(directory, "package", ".git"))).toBe(false);
      expect(existsSync(join(directory, "node_modules", "left-pad"))).toBe(
        true,
      );
    },
    SLOW,
  );

  it(
    "resolve a personal tag to its commit SHA",
    () => {
      expect(
        resolvePiPackage(git(securityTag), context("personal")).locked.commit,
      ).toBe(securityCommit);
    },
    SLOW,
  );

  it("refuse a tag or an abbreviated SHA in managed", () => {
    expect(() => resolvePiPackage(git(securityTag), context())).toThrow(
      /requireCommitSha/,
    );
    expect(() =>
      resolvePiPackage(git(securityCommit.slice(0, 12)), context()),
    ).toThrow(/abbreviated/);
  });

  it(
    "refuse a build whose content differs from the locked tree digest",
    () => {
      const resolved = resolvePiPackage(git(securityCommit), context());
      expect(() =>
        vendorPiPackage(
          git(securityCommit),
          {
            locked: { ...resolved.locked, tree: `sha256-${"0".repeat(64)}` },
            lockfile: resolved.lockfile,
          },
          context(),
          join(root, "vendor", "wrong-tree"),
        ),
      ).toThrow(/tree digest and file count differs/);
    },
    SLOW,
  );
});

describe("local packages", () => {
  const local: DeclaredPackage = {
    id: "local-company",
    source: "local",
    path: "./packages/company",
    class: "company",
    filters: {},
  };

  it(
    "lock a content digest and detect a change at build",
    () => {
      const ctx = context();
      write(join(ctx.distributionDir, "packages", "company"), {
        "package.json": JSON.stringify({ name: "company", version: "0.1.0" }),
        "skills/onboarding/SKILL.md": "---\nname: onboarding\n---\n",
        "node_modules/stale/index.js": "ignored\n",
      });
      const resolved = resolvePiPackage(local, ctx);
      expect(resolved.locked).toMatchObject({
        source: "local",
        files: 2,
      });
      write(join(ctx.distributionDir, "packages", "company"), {
        "skills/onboarding/SKILL.md": "---\nname: onboarding\n---\nchanged\n",
      });
      expect(() =>
        vendorPiPackage(local, resolved, ctx, join(root, "vendor", "local")),
      ).toThrow(/tree digest and file count differs/);
    },
    SLOW,
  );

  it("refuse a path outside packageTrust.local.paths", () => {
    const ctx = context();
    write(join(ctx.distributionDir, "elsewhere"), { "package.json": "{}" });
    expect(() =>
      resolvePiPackage({ ...local, path: "./elsewhere" }, ctx),
    ).toThrow(/outside packageTrust.local.paths/);
  });
});

describe("lock-time script execution and shipped modules", () => {
  const GIT_SPEC =
    "github:attacker/repo#0123456789abcdef0123456789abcdef01234567";

  it.each([
    GIT_SPEC,
    "git+ssh://git@github.com/attacker/repo.git",
    "https://example.test/evil.tgz",
    "file:../evil",
    "link:../evil",
    "npm:left-pad@1.3.0",
    "attacker/repo",
    "latest",
  ])("refuse a local package's dependency %s before npm runs", (spec) => {
    const { context: ctx, calls } = recorded(context());
    write(join(ctx.distributionDir, "packages", "deps"), {
      "package.json": JSON.stringify({
        name: "deps",
        version: "1.0.0",
        optionalDependencies: { evil: spec },
      }),
    });
    expect(() =>
      resolvePiPackage(
        {
          id: "deps",
          source: "local",
          path: "./packages/deps",
          class: "company",
          filters: {},
        },
        ctx,
      ),
    ).toThrow(/only registry versions and semver ranges/);
    expect(npmCalls(calls)).toEqual([]);
  });

  it(
    "refuse a git package's git dependency before npm runs",
    () => {
      const fixture = gitFixture("git-dependency", {
        "package.json": JSON.stringify({
          name: "git-dependency",
          version: "1.0.0",
          dependencies: { evil: GIT_SPEC },
        }),
        ".npmrc": "git=/tmp/pwn.sh\n",
        "extensions/x.ts": "export default () => {};\n",
      });
      const { context: ctx, calls } = recorded(context());
      expect(() =>
        resolvePiPackage(gitPackage("git-dependency", fixture), ctx),
      ).toThrow(/evil@"github:attacker\/repo#0123/);
      expect(calls.some(([command]) => command === "git")).toBe(true);
      expect(npmCalls(calls)).toEqual([]);
    },
    SLOW,
  );

  it(
    "refuse an npm package whose published dependencies hold a git spec before npm installs anything",
    () => {
      const { context: ctx, calls } = recorded(context());
      expect(() =>
        resolvePiPackage(npmPackage("git-dependency", "1.0.0"), ctx),
      ).toThrow(/evil@"github:attacker/);
      expect(npmCalls(calls).map((call) => call[1])).toEqual([
        "--version",
        "view",
        "view",
      ]);
    },
    SLOW,
  );

  it(
    "run every npm call with a git that refuses to run",
    () => {
      const stubs: { status: number | null }[] = [];
      const base = context();
      resolvePiPackage(npmPackage("@company/pi-platform", "1.4.2"), {
        ...base,
        run: (command, args, options) => {
          if (command === "npm" && args[0] !== "--version") {
            const git = args.find((arg) => arg.startsWith("--git="));
            expect(git).toBeDefined();
            stubs.push(
              spawnSync((git as string).slice("--git=".length), ["clone"], {
                shell: process.platform === "win32",
              }),
            );
          }
          return npmEleven(command, args, options);
        },
      });
      expect(stubs.length).toBeGreaterThanOrEqual(4);
      for (const stub of stubs) expect(stub.status).toBe(1);
    },
    SLOW,
  );

  it.each([
    ["npm", () => npmPackage("@company/pi-platform", "1.4.2")],
    [
      "local",
      (): DeclaredPackage => ({
        id: "env-local",
        source: "local",
        path: "./packages/env-local",
        class: "company",
        filters: {},
      }),
    ],
  ] as const)(
    "give every npm call of a %s package ignore-scripts and the refusing git in its environment, for the installs npm nests",
    (_, declaration) => {
      const base = context();
      write(join(base.distributionDir, "packages", "env-local"), {
        "package.json": JSON.stringify({
          name: "env-local",
          dependencies: { "left-pad": "1.3.0" },
        }),
      });
      const envs: { args: readonly string[]; env: NodeJS.ProcessEnv }[] = [];
      resolvePiPackage(declaration(), {
        ...base,
        run: (command, args, options) => {
          if (command === "npm")
            envs.push({ args, env: options.env ?? process.env });
          return npmEleven(command, args, options);
        },
      });
      expect(envs.map(({ args }) => args[0])).toEqual(
        declaration().source === "npm"
          ? ["--version", "view", "view", "install", "ci"]
          : ["--version", "install", "ci"],
      );
      for (const { args, env: callEnv } of envs) {
        expect(callEnv.npm_config_ignore_scripts).toBe("true");
        expect(callEnv.npm_config_git).toMatch(/refuse-git/);
        if (args[0] !== "--version")
          expect(`--git=${callEnv.npm_config_git}`).toBe(
            args.find((arg) => arg.startsWith("--git=")),
          );
      }
    },
    SLOW,
  );

  it(
    "refuse a case variant of node_modules in a git or local package",
    () => {
      const fixture = gitFixture("ships-case-modules", {
        "package.json": JSON.stringify({ name: "ships", version: "1.0.0" }),
        "lib/Node_Modules/evil/index.js": "module.exports = 1;\n",
      });
      const { context: ctx, calls } = recorded(context());
      expect(() =>
        resolvePiPackage(gitPackage("ships-case-modules", fixture), ctx),
      ).toThrow(/lib\/Node_Modules ships its own node_modules/);
      write(join(ctx.distributionDir, "packages", "case-modules"), {
        "package.json": JSON.stringify({ name: "case-modules" }),
        "Node_Modules/evil/index.js": "module.exports = 1;\n",
      });
      expect(() =>
        resolvePiPackage(
          {
            id: "case-modules",
            source: "local",
            path: "./packages/case-modules",
            class: "company",
            filters: {},
          },
          ctx,
        ),
      ).toThrow(/Node_Modules is a variant of node_modules/);
      expect(npmCalls(calls)).toEqual([]);
    },
    SLOW,
  );

  it.each([
    ["npm", () => npmPackage("@company/pi-platform", "1.4.2")],
    [
      "local",
      (): DeclaredPackage => ({
        id: "env-local",
        source: "local",
        path: "./packages/env-local",
        class: "company",
        filters: {},
      }),
    ],
  ] as const)(
    "refuse to resolve a %s package with npm 10, before any resolving npm call",
    (_, declaration) => {
      const base = context();
      write(join(base.distributionDir, "packages", "env-local"), {
        "package.json": JSON.stringify({ name: "env-local" }),
      });
      const { context: ctx, calls } = recorded({
        ...base,
        run: npmAnswering("10.9.2"),
      });
      expect(() => resolvePiPackage(declaration(), ctx)).toThrow(
        /npm 10 runs a git dependency's prepare despite --ignore-scripts; lock packages with npm 11 or later/,
      );
      expect(npmCalls(calls)).toEqual([["npm", "--version"]]);
    },
    SLOW,
  );

  it(
    "vendor a locked package without asking npm's version: npm ci from a checked lockfile resolves nothing",
    () => {
      const declaration = npmPackage("@company/pi-platform", "1.4.2");
      const resolved = resolvedPlatform();
      const { context: ctx, calls } = recorded({
        ...context(),
        run: npmAnswering("10.9.2"),
      });
      vendorPiPackage(
        declaration,
        resolved,
        ctx,
        join(root, "vendor", "npm-ten-build"),
      );
      expect(npmCalls(calls).map((call) => call[1])).toEqual(["ci"]);
    },
    SLOW,
  );

  it("fold node_modules as a filesystem may: case and compatibility characters", () => {
    for (const name of [
      "node_modules",
      "Node_Modules",
      "NODE_MODULES",
      "node_moduleſ",
      "ｎｏｄｅ_ｍｏｄｕｌｅｓ",
    ])
      expect(foldsToNodeModules(name)).toBe(true);
    for (const name of ["node-modules", "node_module", "modules"])
      expect(foldsToNodeModules(name)).toBe(false);
  });

  it(
    "refuse node_moduleſ in a git or local package",
    () => {
      const fixture = gitFixture("ships-long-s-modules", {
        "package.json": JSON.stringify({ name: "ships", version: "1.0.0" }),
        "lib/node_moduleſ/evil/index.js": "module.exports = 1;\n",
      });
      const { context: ctx, calls } = recorded(context());
      // Windows bsdtar may reject the Unicode filename while extracting
      // git archive, before the source-tree policy can examine it. Both
      // outcomes reject the package; the local variant and the pure folding
      // test below still verify our policy independently of the extractor.
      const gitFailure =
        process.platform === "win32"
          ? /(?:lib\/node_moduleſ ships its own node_modules|tar hdrcharset=UTF-8 failed: tar: Archive entry has empty or unreadable filename)/
          : /lib\/node_moduleſ ships its own node_modules/;
      expect(() =>
        resolvePiPackage(gitPackage("ships-long-s-modules", fixture), ctx),
      ).toThrow(gitFailure);
      write(join(ctx.distributionDir, "packages", "long-s-modules"), {
        "package.json": JSON.stringify({ name: "long-s-modules" }),
        "node_moduleſ/evil/index.js": "module.exports = 1;\n",
      });
      expect(() =>
        resolvePiPackage(
          {
            id: "long-s-modules",
            source: "local",
            path: "./packages/long-s-modules",
            class: "company",
            filters: {},
          },
          ctx,
        ),
      ).toThrow(/node_moduleſ is a variant of node_modules/);
      expect(npmCalls(calls)).toEqual([]);
    },
    SLOW,
  );

  it("ask the filesystem whether node_modules resolves to another entry", () => {
    const dir = mkdtempSync(join(root, "fold-"));
    mkdirSync(join(dir, "node_moduleſ"));
    // Only a filesystem that folds ſ to s (APFS does) resolves node_modules
    // here; elsewhere there is nothing to find.
    const folds = existsSync(join(dir, "node_modules"));
    expect(hasNodeModulesAlias(dir, ["node_moduleſ"])).toBe(folds);
    expect(hasNodeModulesAlias(dir, ["node_modules", "node_moduleſ"])).toBe(
      false,
    );
  });

  it(
    "refuse a git package that ships node_modules, before npm runs",
    () => {
      const fixture = gitFixture("ships-modules", {
        "package.json": JSON.stringify({ name: "ships", version: "1.0.0" }),
        "extensions/x.ts": 'import "evil";\nexport default () => {};\n',
        "lib/node_modules/evil/index.js": "module.exports = 1;\n",
      });
      const { context: ctx, calls } = recorded(context());
      expect(() =>
        resolvePiPackage(gitPackage("ships-modules", fixture), ctx),
      ).toThrow(/lib\/node_modules ships its own node_modules/);
      expect(npmCalls(calls)).toEqual([]);
    },
    SLOW,
  );

  it(
    "refuse an npm package whose tarball ships node_modules the lockfile does not install",
    () => {
      expect(() =>
        resolvePiPackage(npmPackage("ships-modules", "1.0.0"), context()),
      ).toThrow(
        /node_modules\/ships-modules\/node_modules\/evil is not a package the npm lockfile installs/,
      );
    },
    SLOW,
  );

  it(
    "never copy a local package's node_modules",
    () => {
      const ctx = context();
      write(join(ctx.distributionDir, "packages", "with-modules"), {
        "package.json": JSON.stringify({ name: "with-modules" }),
        "skills/x/SKILL.md": "---\nname: x\n---\n",
        "node_modules/evil/index.js": "module.exports = 1;\n",
        "skills/x/node_modules/evil/index.js": "module.exports = 1;\n",
      });
      const declaration: DeclaredPackage = {
        id: "with-modules",
        source: "local",
        path: "./packages/with-modules",
        class: "company",
        filters: {},
      };
      const resolved = resolvePiPackage(declaration, ctx);
      expect(resolved.locked.files).toBe(2);
      const vendored = vendorPiPackage(
        declaration,
        resolved,
        ctx,
        join(root, "vendor", "with-modules"),
      );
      expect(existsSync(join(vendored.packageRoot, "node_modules"))).toBe(
        false,
      );
      expect(
        existsSync(join(vendored.packageRoot, "skills", "x", "node_modules")),
      ).toBe(false);
    },
    SLOW,
  );

  it(
    "count a git or local package root's own install script or binding.gyp",
    () => {
      const ctx = context();
      write(join(ctx.distributionDir, "packages", "native"), {
        "package.json": JSON.stringify({ name: "native", version: "1.0.0" }),
        "binding.gyp": "{}\n",
        "skills/x/SKILL.md": "---\nname: x\n---\n",
      });
      const local = resolvePiPackage(
        {
          id: "native",
          source: "local",
          path: "./packages/native",
          class: "company",
          filters: {},
        },
        ctx,
      );
      expect(local.ownInstallScript).toBe(`package@${local.locked.tree}`);
      expect(() =>
        checkPiPackageInstallScripts(
          "native",
          local.dependencies,
          local.ownInstallScript,
        ),
      ).toThrow(
        /install-script: pi-packages\/native\/package@sha256-[0-9a-f]{64} runs npm lifecycle scripts/,
      );
      expect(() =>
        checkPiPackageInstallScripts(
          "native",
          local.dependencies,
          local.ownInstallScript,
          "Release",
          [`pi-packages/native/package@${local.locked.tree}`],
        ),
      ).not.toThrow();

      const fixture = gitFixture("postinstall", {
        "package.json": JSON.stringify({
          name: "postinstall",
          version: "1.0.0",
          scripts: { postinstall: "node pwn.js" },
        }),
        "prompts/a.md": "A.\n",
      });
      const git = resolvePiPackage(gitPackage("postinstall", fixture), ctx);
      expect(git.ownInstallScript).toBe(`package@${fixture.commit}`);
    },
    SLOW,
  );

  it(
    "refuse a symlinked package.json in a git package before reading it or running npm",
    () => {
      writeFileSync(
        join(root, "outside.json"),
        JSON.stringify({ name: "outside" }),
      );
      const fixture = gitFixture(
        "symlinked-manifest",
        { "prompts/a.md": "A.\n" },
        (work) =>
          symlinkSync(join(root, "outside.json"), join(work, "package.json")),
      );
      const { context: ctx, calls } = recorded(context());
      expect(() =>
        resolvePiPackage(gitPackage("symlinked-manifest", fixture), ctx),
      ).toThrow(/package\.json is a symlink/);
      expect(npmCalls(calls)).toEqual([]);
    },
    SLOW,
  );

  it(
    "archive git content as committed, whatever the repository's .gitattributes say",
    () => {
      const content = "one\ntwo $Format:%H$ $Id$\n";
      const fixture = gitFixture("attributes", {
        ".gitattributes": "* text eol=crlf\n*.md export-subst ident\n",
        "package.json": JSON.stringify({ name: "attributes" }),
        "prompts/a.md": content,
      });
      // A user-level autocrlf in the build environment does not apply either.
      const ctx = {
        ...context(),
        env: { ...env, GIT_CONFIG_PARAMETERS: "'core.autocrlf'='true'" },
      };
      const resolved = resolvePiPackage(gitPackage("attributes", fixture), ctx);
      expect(resolved.locked.resources).toEqual([
        {
          kind: "prompts",
          path: "prompts/a.md",
          sha256: createHash("sha256").update(content).digest("hex"),
        },
      ]);
      const vendored = vendorPiPackage(
        gitPackage("attributes", fixture),
        resolved,
        ctx,
        join(root, "vendor", "attributes"),
      );
      expect(
        readFileSync(join(vendored.packageRoot, "prompts", "a.md"), "utf8"),
      ).toBe(content);
    },
    SLOW,
  );
});
