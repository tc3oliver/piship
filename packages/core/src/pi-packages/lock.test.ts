// `piship lock` with Pi packages, the offline stale-lock check, and the
// build's vendoring step, against a local package and a git fixture in a
// local bare repository (reached through git's own insteadOf configuration,
// so the declared repository stays an https URL). Neither package has
// dependencies; the npm package of the registry check comes from a stub
// registry on a loopback port, with npm's configuration and cache isolated.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";
import { readManifest } from "@piship/schema";
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it,
  type TestContext,
} from "vitest";
import { selfSignedLoopbackCertificate } from "../../../../tests/helpers/x509.js";
import {
  changedLocalPackages,
  lockManifest,
  relockKeepingPackages,
  requireCurrentLock,
  staleInstallScriptWarnings,
} from "../lock.js";
import { digest } from "../digest.js";
import type { DistributionLock } from "../lock-schema.js";
import { type CommandRunner, runCommand } from "./command.js";
import { checkCertifiedPackage } from "./gates.js";
import {
  lockPiPackages,
  PACKAGE_LOCK_DIRECTORY,
  vendorPiPackages,
} from "./lock.js";

const REPOSITORY = "https://git.example.test/platform/pi-review";
let root: string;
let commit: string;

function write(base: string, files: Record<string, string>): void {
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(base, path)), { recursive: true });
    writeFileSync(join(base, path), content);
  }
}

function git(cwd: string, ...args: string[]): string {
  const result = spawnSync(
    "git",
    [
      "-c",
      "user.name=Fixture",
      "-c",
      "user.email=fixture@example.test",
      "-c",
      "commit.gpgsign=false",
      ...args,
    ],
    { cwd, encoding: "utf8" },
  );
  if (result.status !== 0) throw new Error(result.stderr);
  return result.stdout.trim();
}

beforeAll(() => {
  root = realpathSync(mkdtempSync(join(tmpdir(), "piship-package-lock-")));
  const work = join(root, "git-work");
  write(work, {
    "package.json": JSON.stringify({ name: "pi-review", version: "1.0.0" }),
    "prompts/review.md": "Review the change.\n",
  });
  git(work, "init", "--quiet", "--initial-branch=main");
  git(work, "add", "-A");
  git(work, "commit", "--quiet", "-m", "fixture");
  commit = git(work, "rev-parse", "HEAD");
  git(root, "clone", "--quiet", "--bare", work, join(root, "pi-review.git"));
  // This file runs in a process of its own, so the git mapping stays here.
  process.env.GIT_CONFIG_COUNT = "1";
  process.env.GIT_CONFIG_KEY_0 = `url.${pathToFileURL(join(root, "pi-review.git")).href}.insteadOf`;
  process.env.GIT_CONFIG_VALUE_0 = REPOSITORY;
});

afterAll(() => {
  if (root) rmSync(root, { recursive: true, force: true });
});

function distribution(): string {
  const dir = mkdtempSync(join(root, "distribution-"));
  write(dir, {
    "resources/AGENTS.md": "# Reviewer\n",
    "packages/team/package.json": JSON.stringify({
      name: "team",
      version: "0.1.0",
      pi: { skills: ["./skills"] },
    }),
    "packages/team/skills/triage/SKILL.md":
      "---\nname: triage\ndescription: Triage an issue.\n---\nTriage.\n",
    "piship.yaml": `schema: piship/v1alpha6
app: { id: reviewer, name: Reviewer, command: reviewer, version: 1.0.0 }
runtime: { pi: "1.11.0" }
deployment: { mode: personal }
identity: { mode: none }
credential: { provider: pi-native }
inference: { provider: pi-native }
resources:
  instructions:
    user: [./resources/AGENTS.md]
  packages:
    - id: team
      source: local
      path: ./packages/team
      class: user
    - id: pi-review
      source: git
      repository: ${REPOSITORY}
      ref: ${commit}
      class: company
packageTrust:
  git: { hosts: [git.example.test] }
  local: { paths: [./packages] }
policy:
  default: allow
updates: { channel: stable, channels: [stable] }
`,
  });
  return join(dir, "piship.yaml");
}

// A distribution locked once and copied for each test that starts from a
// current lock rather than tests locking: a lock holds no absolute path, and
// each lock runs npm and git for both packages.
let lockedTemplate: string | undefined;
function lockedDistribution(): string {
  if (!lockedTemplate) {
    lockedTemplate = distribution();
    lockManifest(lockedTemplate);
  }
  const dir = mkdtempSync(join(root, "distribution-"));
  cpSync(dirname(lockedTemplate), dir, { recursive: true });
  return join(dir, "piship.yaml");
}

const readLock = (manifest: string): DistributionLock =>
  JSON.parse(
    readFileSync(join(dirname(manifest), "piship.lock"), "utf8"),
  ) as DistributionLock;

/**
 * `piship lock` refuses to resolve with npm older than 11 (Node 22 bundles
 * npm 10). The tests that lock through `lockManifest`, which takes no
 * runner, need a real npm 11 and are skipped without one; the others call
 * `lockPiPackages` with a runner that answers `npm --version` from one real
 * call, with 11 when the real npm is older. Their fixtures hold no git dependency, the one
 * thing npm 10 mishandles, so every other npm call stays real. CI installs
 * npm 11, so there a missing npm 11 fails the test instead of skipping it.
 */
const NPM_VERSION =
  spawnSync("npm", ["--version"], {
    encoding: "utf8",
    shell: process.platform === "win32",
  }).stdout?.trim() ?? "";
const NPM_MAJOR = Number(/^(\d+)\./.exec(NPM_VERSION)?.[1] ?? 0);
const NPM_RESOLVES = NPM_MAJOR >= 11;
const NPM_SKIP = `npm ${NPM_MAJOR} cannot lock Pi packages; piship lock requires npm 11 or later`;
const requireNpm11 = (context: TestContext): void => {
  if (process.env.CI) expect(NPM_MAJOR, NPM_SKIP).toBeGreaterThanOrEqual(11);
  context.skip(!NPM_RESOLVES, NPM_SKIP);
};
// Answered from the one real call above: spawning npm costs about a second
// on Windows, and every package resolve asks its version.
const run: CommandRunner = (command, args, options) =>
  command === "npm" && args[0] === "--version"
    ? {
        status: 0,
        stdout: Buffer.from(`${NPM_RESOLVES ? NPM_VERSION : "11.0.0"}\n`),
        stderr: "",
      }
    : runCommand(command, args, options);
const lockPackages = (manifest: string) =>
  lockPiPackages(readManifest(manifest), dirname(manifest), { run });

describe("Pi packages in the lock", () => {
  it("lock records each package, stores its npm root beside the lock, and stays current offline", (context) => {
    requireNpm11(context);
    const manifest = distribution();
    lockManifest(manifest);
    const lock = readLock(manifest);
    expect(lock.packages?.map((item) => item.id)).toEqual([
      "team",
      "pi-review",
    ]);
    expect(lock.packages?.[1]).toMatchObject({
      source: "git",
      url: REPOSITORY,
      commit,
      files: 2,
      resources: [{ kind: "prompts", path: "prompts/review.md" }],
    });
    expect(lock.packages?.[0]?.resources).toMatchObject([
      { kind: "skills", path: "skills/triage/SKILL.md" },
    ]);
    expect(lock.digests?.packages).toMatch(/^sha256-/);
    for (const id of ["team", "pi-review"])
      expect(
        existsSync(
          join(
            dirname(manifest),
            PACKAGE_LOCK_DIRECTORY,
            id,
            "package-lock.json",
          ),
        ),
      ).toBe(true);
    // The stale-lock check reads the recorded entries and never reaches git.
    const offline = process.env.GIT_CONFIG_VALUE_0;
    process.env.GIT_CONFIG_VALUE_0 = "https://unused.example.test/";
    try {
      expect(() => requireCurrentLock(manifest)).not.toThrow();
    } finally {
      process.env.GIT_CONFIG_VALUE_0 = offline;
    }
  }, 120_000);

  it("a changed local package or a changed stored lockfile makes the lock stale", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const base = dirname(manifest);
    write(base, {
      "packages/team/skills/triage/SKILL.md":
        "---\nname: triage\ndescription: Triage an issue.\n---\nChanged.\n",
    });
    // build names the changed local package, as test and dev do.
    expect(() => requireCurrentLock(manifest)).toThrow(
      /stale: .*piship\.lock: the files of the local Pi package team changed/,
    );
    lockManifest(manifest);
    expect(() => requireCurrentLock(manifest)).not.toThrow();
    const stored = join(
      base,
      PACKAGE_LOCK_DIRECTORY,
      "pi-review",
      "package-lock.json",
    );
    writeFileSync(stored, `${readFileSync(stored, "utf8")}\n`);
    expect(() => requireCurrentLock(manifest)).toThrow(/stale/);
    expect(() => requireCurrentLock(manifest)).not.toThrow(/local Pi package/);
  }, 120_000);

  it("names a local package whose files changed, and none for other edits", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const base = dirname(manifest);
    expect(changedLocalPackages(manifest)).toEqual([]);
    write(base, { "resources/AGENTS.md": "# Reviewer, edited\n" });
    expect(changedLocalPackages(manifest)).toEqual([]);
    write(base, {
      "packages/team/skills/triage/SKILL.md":
        "---\nname: triage\ndescription: Triage an issue.\n---\nEdited.\n",
    });
    expect(changedLocalPackages(manifest)).toEqual(["team"]);
    // The automatic relock still stops: the package is relocked on purpose.
    expect(relockKeepingPackages(manifest)).toBeUndefined();
  }, 120_000);

  it("relocks offline after an edit that leaves every package input as locked", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const base = dirname(manifest);
    const lockPath = join(base, "piship.lock");
    const yaml = readFileSync(manifest, "utf8");
    writeFileSync(manifest, yaml.replace("version: 1.0.0", "version: 1.0.1"));
    expect(() => requireCurrentLock(manifest)).toThrow(/stale/);
    // Git is unreachable: keeping the recorded packages needs no network.
    const offline = process.env.GIT_CONFIG_VALUE_0;
    process.env.GIT_CONFIG_VALUE_0 = "https://unused.example.test/";
    try {
      expect(relockKeepingPackages(manifest)).toBe(lockPath);
    } finally {
      process.env.GIT_CONFIG_VALUE_0 = offline;
    }
    expect(requireCurrentLock(manifest).app.version).toBe("1.0.1");

    // A changed declaration, or a changed stored lockfile, keeps the stop.
    const locked = readFileSync(lockPath, "utf8");
    writeFileSync(
      manifest,
      readFileSync(manifest, "utf8").replace("class: user", "class: company"),
    );
    expect(relockKeepingPackages(manifest)).toBeUndefined();
    expect(readFileSync(lockPath, "utf8")).toBe(locked);
    writeFileSync(
      manifest,
      readFileSync(manifest, "utf8")
        .replace("class: company", "class: user")
        .replace("version: 1.0.1", "version: 1.0.2"),
    );
    const stored = join(
      base,
      PACKAGE_LOCK_DIRECTORY,
      "team",
      "package-lock.json",
    );
    writeFileSync(stored, `${readFileSync(stored, "utf8")}\n`);
    expect(relockKeepingPackages(manifest)).toBeUndefined();
    expect(readFileSync(lockPath, "utf8")).toBe(locked);
  }, 120_000);

  it("does not keep packages an older PiShip resolved", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const lockPath = join(dirname(manifest), "piship.lock");
    const older = JSON.parse(readFileSync(lockPath, "utf8"));
    older.runtime.pishipVersion = "0.0.1";
    const text = `${JSON.stringify(older, null, 2)}\n`;
    writeFileSync(lockPath, text);
    writeFileSync(
      manifest,
      readFileSync(manifest, "utf8").replace(
        "version: 1.0.0",
        "version: 1.0.1",
      ),
    );
    expect(relockKeepingPackages(manifest)).toBeUndefined();
    expect(readFileSync(lockPath, "utf8")).toBe(text);
  }, 120_000);

  it("lock keeps exact npm and local packages it already recorded, and resolves a git one again", (context) => {
    requireNpm11(context);
    const manifest = distribution();
    lockManifest(manifest);
    const base = dirname(manifest);
    const lockPath = join(base, "piship.lock");
    write(base, { "resources/AGENTS.md": "# Reviewer, edited\n" });
    // A git ref can move, so the git package is resolved again: unreachable.
    const offline = process.env.GIT_CONFIG_VALUE_0;
    process.env.GIT_CONFIG_VALUE_0 = "https://unused.example.test/";
    try {
      expect(() => lockManifest(manifest)).toThrow();
    } finally {
      process.env.GIT_CONFIG_VALUE_0 = offline;
    }
    // Without it, the local package is recomputed offline and npm never runs.
    writeFileSync(
      manifest,
      readFileSync(manifest, "utf8").replace(
        / {4}- id: pi-review\n(?: {6}.*\n)+/,
        "",
      ),
    );
    lockManifest(manifest);
    const resolved = readFileSync(lockPath, "utf8");
    writeFileSync(
      manifest,
      readFileSync(manifest, "utf8").replace(
        "version: 1.0.0",
        "version: 1.0.1",
      ),
    );
    const path = process.env.PATH;
    process.env.PATH = join(base, "no-npm-here");
    try {
      expect(lockManifest(manifest)).toBe(lockPath);
    } finally {
      process.env.PATH = path;
    }
    expect(readLock(manifest).app.version).toBe("1.0.1");
    expect(readLock(manifest).packages).toEqual(
      (JSON.parse(resolved) as DistributionLock).packages,
    );
    // A changed local package is not kept: npm is needed again.
    write(base, {
      "packages/team/skills/triage/SKILL.md":
        "---\nname: triage\ndescription: Triage an issue.\n---\nChanged.\n",
    });
    process.env.PATH = join(base, "no-npm-here");
    try {
      expect(() => lockManifest(manifest)).toThrow();
    } finally {
      process.env.PATH = path;
    }
  }, 120_000);

  it("a relock resolves from the stored npm lockfile, so transitive versions stay put", () => {
    const manifest = distribution();
    const base = dirname(manifest);
    lockPackages(manifest);
    const stored = join(
      base,
      PACKAGE_LOCK_DIRECTORY,
      "team",
      "package-lock.json",
    );
    const before = readFileSync(stored, "utf8");
    const seen: string[] = [];
    lockPiPackages(readManifest(manifest), base, {
      run: (command, args, options) => {
        if (command === "npm" && args.includes("--package-lock-only"))
          seen.push(
            readFileSync(
              join(String(options.cwd), "package-lock.json"),
              "utf8",
            ),
          );
        return run(command, args, options);
      },
    });
    expect(seen).toContain(before);
  }, 120_000);

  it("switching pretranspile on or off makes the lock stale until it is locked again", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    expect(readLock(manifest).packages?.[0]).not.toHaveProperty("pretranspile");
    const off = readFileSync(manifest, "utf8");
    const declaration = "      path: ./packages/team\n      class: user\n";
    expect(off).toContain(declaration);
    writeFileSync(
      manifest,
      off.replace(declaration, `${declaration}      pretranspile: true\n`),
    );
    expect(() => requireCurrentLock(manifest)).toThrow(/stale/);
    lockManifest(manifest);
    expect(readLock(manifest).packages?.[0]).toMatchObject({
      pretranspile: true,
    });
    expect(() => requireCurrentLock(manifest)).not.toThrow();
    writeFileSync(manifest, off);
    expect(() => requireCurrentLock(manifest)).toThrow(/stale/);
    lockManifest(manifest);
    expect(readLock(manifest).packages?.[0]).not.toHaveProperty("pretranspile");
  }, 120_000);

  it("an undeclared package's npm root is removed when the lock is written", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const source = readFileSync(manifest, "utf8");
    writeFileSync(
      manifest,
      source.replace(/ {4}- id: pi-review\n(?: {6}.*\n)+/, ""),
    );
    lockManifest(manifest);
    expect(readLock(manifest).packages?.map((item) => item.id)).toEqual([
      "team",
    ]);
    expect(
      existsSync(join(dirname(manifest), PACKAGE_LOCK_DIRECTORY, "pi-review")),
    ).toBe(false);
  }, 120_000);

  it("the install-script review applies without lifecycle.release, to a package root's own binding.gyp too, and release.installScripts can review it", () => {
    const manifest = distribution();
    write(dirname(manifest), { "packages/team/binding.gyp": "{}\n" });
    let key = "";
    let action: string | undefined;
    try {
      lockPackages(manifest);
    } catch (error) {
      key = /pi-packages\/team\/package@sha256-[0-9a-f]{64}/.exec(
        (error as Error).message,
      )?.[0] as string;
      action = (error as { userAction?: string }).userAction;
    }
    expect(key).toMatch(/^pi-packages\/team\/package@sha256-[0-9a-f]{64}$/);
    expect(action).toBe(
      `Review what the script does, then add "${key}" to release.installScripts`,
    );
    // The key the gate names is one the manifest can record.
    writeFileSync(
      manifest,
      `${readFileSync(manifest, "utf8")}release:\n  installScripts: ["${key}"]\n`,
    );
    expect(() => lockPackages(manifest)).not.toThrow();
  }, 120_000);

  it("lock warns about reviewed install scripts that match nothing it resolved", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const lock = readLock(manifest);
    const team = `pi-packages/team/package@${lock.packages?.[0]?.tree}`;
    const review = `pi-packages/pi-review/package@${commit}`;
    const upgraded = "pi-packages/team/node_modules/left-pad@1.0.0";
    const removed = "pi-packages/gone/node_modules/left-pad@1.0.0";
    const stored = join(
      dirname(manifest),
      PACKAGE_LOCK_DIRECTORY,
      "team",
      "package-lock.json",
    );
    const npm = JSON.parse(readFileSync(stored, "utf8"));
    npm.packages["node_modules/left-pad"] = { version: "1.0.1" };
    writeFileSync(stored, JSON.stringify(npm));
    writeFileSync(
      join(dirname(manifest), "piship.lock"),
      JSON.stringify({
        ...lock,
        release: {
          installScripts: [
            team,
            review,
            "pi-packages/team/node_modules/left-pad@1.0.1",
            upgraded,
            removed,
          ],
        },
      }),
    );
    expect(
      staleInstallScriptWarnings(join(dirname(manifest), "piship.lock")).map(
        (item) => item.message,
      ),
    ).toEqual(
      [upgraded, removed].map(
        (entry) =>
          `${entry} matches nothing in the locked packages, so it reviews nothing; it can be removed`,
      ),
    );
  }, 120_000);

  it("a certified package's evidence must match the locked tree", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const tree = readLock(manifest).packages?.[1]?.tree;
    expect(tree).toMatch(/^sha256-[0-9a-f]{64}$/);
    const company = readFileSync(manifest, "utf8");
    const certified = (integrity: string) =>
      company.replace(
        "      class: company\n",
        [
          "      class: certified",
          "      certified:",
          "        version: 1.0.0",
          `        source: ${REPOSITORY}`,
          `        integrity: ${integrity}`,
          "        license: MIT",
          '        pi: ["1.11.0"]',
          "        platforms: []",
          "",
        ].join("\n"),
      );
    writeFileSync(manifest, certified(`sha256-${"0".repeat(64)}`));
    expect(() => lockPackages(manifest)).toThrow(
      `pi-review: the locked package does not match its certified integrity: the evidence records sha256-${"0".repeat(64)}, the lock resolved tree ${tree}`,
    );
    writeFileSync(manifest, certified(tree as string));
    expect(lockPackages(manifest)[1]?.class).toBe("certified");
  }, 120_000);

  it("a certified npm package's evidence must name the locked version", () => {
    const evidence = {
      id: "x",
      version: "1.0.0",
      source: "https://registry.example.test/x",
      integrity: `sha256-${"a".repeat(64)}`,
      license: "MIT",
      pi: ["1.11.0"],
      platforms: [],
    };
    const locked = {
      id: "x",
      source: "npm" as const,
      class: "certified" as const,
      version: "1.0.0",
      integrity: "sha512-AAAA",
      tree: evidence.integrity,
      files: 1,
      resources: [],
    };
    const declaration = {
      id: "x",
      class: "certified" as const,
      certified: evidence,
    };
    expect(() => checkCertifiedPackage(declaration, locked)).not.toThrow();
    expect(() =>
      checkCertifiedPackage(declaration, { ...locked, version: "1.0.1" }),
    ).toThrow(
      /certified evidence is for version 1\.0\.0, but the lock resolved 1\.0\.1/,
    );
    expect(() =>
      checkCertifiedPackage(declaration, {
        ...locked,
        tree: `sha256-${"b".repeat(64)}`,
      }),
    ).toThrow(/does not match its certified integrity/);
    expect(() =>
      checkCertifiedPackage({ id: "x", class: "certified" }, locked),
    ).toThrow(/without certification evidence/);
  });

  it("the build vendors every package under pi-packages/<id> from the lock", (context) => {
    requireNpm11(context);
    const manifest = lockedDistribution();
    const lock = requireCurrentLock(manifest);
    const payload = mkdtempSync(join(root, "payload-"));
    const vendored = vendorPiPackages(
      lock,
      readManifest(manifest),
      dirname(manifest),
      payload,
    );
    expect(vendored.map((item) => item.locked)).toEqual(lock.packages);
    expect(
      readFileSync(
        join(
          payload,
          "pi-packages",
          "pi-review",
          "package",
          "prompts",
          "review.md",
        ),
        "utf8",
      ),
    ).toBe("Review the change.\n");
    expect(
      existsSync(
        join(
          payload,
          "pi-packages",
          "team",
          "package",
          "skills",
          "triage",
          "SKILL.md",
        ),
      ),
    ).toBe(true);
  }, 120_000);
});

/**
 * A stub registry in a worker, which answers while npm runs synchronously. It
 * posts its port, then takes its state as messages: `hide` and `swap` (name@version
 * to another integrity), `down`, and `login`. Tarballs are named after the path
 * prefix the packument was asked under, so `/mirror/` and
 * `/artifactory/api/npm/npm/` are other registries.
 */
const REGISTRY = `
const { createServer } = require("node:https");
const { parentPort, workerData } = require("node:worker_threads");
let state = {};
let requests = [];
parentPort.on("message", (value) => {
  if (value !== "requests") { state = value; requests = []; }
  parentPort.postMessage(requests);
});
const server = createServer(workerData.tls, (request, response) => {
  requests.push(request.url);
  const fail = (status) => { response.statusCode = status; response.end("{}"); };
  if (state.down) return fail(503);
  if (state.login && request.headers.authorization !== state.login) return fail(401);
  const [, prefix, path] = /^(\\/mirror|\\/artifactory\\/api\\/npm\\/npm|)\\/([^?]*)/.exec(decodeURIComponent(request.url));
  const packed = Object.values(workerData.published).find((item) => path.endsWith("/" + item.file));
  if (packed) return response.end(Buffer.from(packed.bytes));
  const versions = Object.entries(workerData.published).filter(([spec, item]) =>
    item.manifest.name === path && !(state.hide ?? []).includes(spec));
  if (!versions.length) return fail(404);
  response.setHeader("content-type", "application/json");
  response.setHeader("cache-control", "public, max-age=0");
  response.end(JSON.stringify({
    name: path,
    "dist-tags": { latest: versions.at(-1)[1].manifest.version },
    time: Object.fromEntries(versions.map(([, item]) => [item.manifest.version, "2026-12-01T00:00:00.000Z"])),
    versions: Object.fromEntries(versions.map(([spec, item]) => [item.manifest.version, {
      ...item.manifest,
      dist: {
        tarball: "https://" + request.headers.host + prefix + "/" + path + (prefix.startsWith("/art") ? "/-/" + path + "/" : "/-/") + item.file,
        integrity: state.swap?.[spec] ?? item.integrity,
      },
    }])),
  }));
});
server.listen(0, "127.0.0.1", () => parentPort.postMessage(server.address().port));
`;

interface Published {
  readonly manifest: Record<string, unknown>;
  readonly file: string;
  readonly bytes: Buffer;
  readonly integrity: string;
}
interface RegistryState {
  readonly hide?: readonly string[];
  readonly swap?: Readonly<Record<string, string>>;
  readonly down?: boolean;
  readonly login?: string;
}
type Entry = Record<string, unknown>;

describe("the registry check of piship lock", () => {
  const published: Record<string, Published> = {};
  const NEWER = "dep@1.0.1";
  let worker: Worker;
  let registry: string;
  let npmrc: string;
  let templateCache = "";
  const inherited = { ...process.env };

  const ask = async (message: RegistryState | "requests") => {
    const answer = new Promise<string[]>((resolve) =>
      worker.once("message", resolve),
    );
    worker.postMessage(message);
    return answer;
  };
  /** The registry's state; `dep` 1.0.1 is not published yet unless said so. */
  const serve = (state: RegistryState = {}) => ask({ hide: [NEWER], ...state });
  /** npm's configuration for the next command, with its own copy of the first lock's cache. */
  const configure = (...lines: string[]) => {
    writeFileSync(npmrc, `registry=${registry}/\n${lines.join("\n")}\n`);
    const cache = mkdtempSync(join(root, "npm-cache-"));
    if (templateCache) cpSync(templateCache, cache, { recursive: true });
    process.env.npm_config_cache = cache;
  };

  beforeAll(async () => {
    const kit = {
      name: "kit",
      dependencies: { dep: "^1.0.0", "@scope/part": "1.0.0" },
      optionalDependencies: { "other-platform": "1.0.0" },
      pi: { prompts: ["./prompts"] },
    };
    for (const manifest of [
      { ...kit, version: "0.9.0" },
      { ...kit, version: "1.0.0" },
      { name: "dep", version: "1.0.0" },
      { name: "dep", version: "1.0.1" },
      { name: "@scope/part", version: "1.0.0" },
      { name: "other-platform", version: "1.0.0", os: ["aix"], cpu: ["ppc64"] },
      { name: "unrelated", version: "1.0.0" },
    ]) {
      const spec = `${manifest.name}@${manifest.version}`;
      const dir = mkdtempSync(join(root, "pack-"));
      write(join(dir, "package"), {
        "package.json": JSON.stringify(manifest),
        "prompts/go.md": `${spec}\n`,
      });
      const packed = spawnSync("tar", ["-czf", "out.tgz", "package"], {
        cwd: dir,
        env: { ...process.env, COPYFILE_DISABLE: "1" },
      });
      expect(packed.status).toBe(0);
      const bytes = readFileSync(join(dir, "out.tgz"));
      published[spec] = {
        manifest,
        file: `${manifest.name.split("/").at(-1)}-${manifest.version}.tgz`,
        bytes,
        integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
      };
    }
    const tls = selfSignedLoopbackCertificate();
    worker = new Worker(REGISTRY, {
      eval: true,
      workerData: { published, tls: { cert: tls.certificate, key: tls.key } },
    });
    const port = await new Promise<number>((resolve) =>
      worker.once("message", resolve),
    );
    registry = `https://127.0.0.1:${port}`;
    npmrc = join(root, "npmrc");
    for (const key of Object.keys(process.env))
      if (/^npm_/i.test(key)) delete process.env[key];
    writeFileSync(join(root, "registry.pem"), tls.certificate);
    Object.assign(process.env, {
      NODE_EXTRA_CA_CERTS: join(root, "registry.pem"),
      HOME: root,
      USERPROFILE: root,
      npm_config_userconfig: npmrc,
      npm_config_globalconfig: join(root, "npmrc-global"),
      npm_config_update_notifier: "false",
      npm_config_fetch_retries: "0",
    });
  }, 60_000);

  afterAll(async () => {
    await worker?.terminate();
    for (const key of Object.keys(process.env))
      if (!(key in inherited)) delete process.env[key];
    Object.assign(process.env, inherited);
  });

  // One first lock, copied for each test; a lock holds no absolute path.
  let template: string | undefined;
  async function locked(): Promise<string> {
    configure();
    await serve();
    if (!template) {
      const dir = mkdtempSync(join(root, "distribution-"));
      write(dir, {
        "resources/AGENTS.md": "# Reviewer\n",
        "piship.yaml": `schema: piship/v1
app: { id: reviewer, name: Reviewer, command: reviewer, version: 1.0.0 }
deployment: { mode: personal }
identity: { mode: none }
credential: { provider: pi-native }
inference: { provider: pi-native }
resources:
  instructions:
    user: [./resources/AGENTS.md]
  packages:
    - { id: kit, source: npm, package: kit, version: 1.0.0, class: user }
policy:
  default: allow
updates: { channel: stable, channels: [stable] }
release:
  sources: ["${registry}"]
`,
      });
      lockManifest(join(dir, "piship.yaml"));
      template = dir;
      templateCache = process.env.npm_config_cache as string;
    }
    const dir = mkdtempSync(join(root, "distribution-"));
    cpSync(template, dir, { recursive: true });
    return join(dir, "piship.yaml");
  }

  const lockfileOf = (manifest: string) =>
    join(dirname(manifest), PACKAGE_LOCK_DIRECTORY, "kit", "package-lock.json");
  const versions = (manifest: string) =>
    Object.fromEntries(
      Object.entries(
        (
          JSON.parse(readFileSync(lockfileOf(manifest), "utf8")) as {
            packages: Record<string, { version?: string }>;
          }
        ).packages,
      ).map(([path, entry]) => [
        path.replace("node_modules/", ""),
        entry.version,
      ]),
    );
  /** Edit the stored npm lockfile, and with `both` make piship.lock agree with it. */
  function edit(
    manifest: string,
    change: (packages: Record<string, Entry>) => void,
    both: boolean,
  ): void {
    const stored = lockfileOf(manifest);
    const npm = JSON.parse(readFileSync(stored, "utf8"));
    change(npm.packages);
    const text = `${JSON.stringify(npm, null, 2)}\n`;
    writeFileSync(stored, text);
    if (!both) return;
    const { version, integrity, resolved } = npm.packages["node_modules/kit"];
    record(manifest, {
      lockfileSha256: createHash("sha256").update(text).digest("hex"),
      version,
      integrity,
      url: resolved,
    });
  }
  /** Change the package's entry in piship.lock, and the digests over it. */
  function record(manifest: string, values: Entry): void {
    const lock = JSON.parse(JSON.stringify(readLock(manifest)));
    Object.assign(lock.packages[0], values);
    if (lock.digests?.packages) lock.digests.packages = digest(lock.packages);
    writeFileSync(
      join(dirname(manifest), "piship.lock"),
      `${JSON.stringify(lock, null, 2)}\n`,
    );
    expect(() => requireCurrentLock(manifest)).not.toThrow();
  }
  /** `entry` takes another published tarball: its location and its integrity. */
  const replace = (entry: Entry | undefined): void => {
    Object.assign(entry as Entry, {
      resolved: `${registry}/unrelated/-/unrelated-1.0.0.tgz`,
      integrity: published["unrelated@1.0.0"]?.integrity,
    });
  };
  /** The stored lockfile's bytes change, so npm resolves the package again. */
  const touch = (manifest: string) =>
    writeFileSync(
      lockfileOf(manifest),
      `${readFileSync(lockfileOf(manifest), "utf8")}\n`,
    );
  /** The error of a lock that must fail and leave piship.lock as it was. */
  function refused(manifest: string): {
    code: string;
    text: string;
  } {
    const path = join(dirname(manifest), "piship.lock");
    const before = readFileSync(path, "utf8");
    let error:
      | { code: string; message: string; userAction?: string }
      | undefined;
    try {
      lockManifest(manifest);
    } catch (caught) {
      error = caught as typeof error;
    }
    expect(error, "piship lock must stop").toBeDefined();
    expect(readFileSync(path, "utf8")).toBe(before);
    return {
      code: error?.code ?? "",
      text: `${error?.message} ${error?.userAction}`,
    };
  }

  for (const [label, spec, path, marks] of [
    ["a dependency", "dep@1.0.0", "node_modules/dep", {}],
    ["the package itself", "kit@1.0.0", "node_modules/kit", {}],
    ["a scoped one", "@scope/part@1.0.0", "node_modules/@scope/part", {}],
    [
      "another platform's",
      "other-platform@1.0.0",
      "node_modules/other-platform",
      {},
    ],
    ["one marked peer", "dep@1.0.0", "node_modules/dep", { peer: true }],
    ["one marked bundled", "dep@1.0.0", "node_modules/dep", { inBundle: true }],
  ] as const)
    it(`stops on an integrity the registry does not give: ${label}`, async (context) => {
      requireNpm11(context);
      // Alone, it is resolved again; with piship.lock agreeing, it is kept.
      for (const both of label.startsWith("a dep") || label.startsWith("the")
        ? [false, true]
        : [true]) {
        const manifest = await locked();
        edit(
          manifest,
          (packages) => {
            replace(packages[path]);
            Object.assign(packages[path] as Entry, marks);
          },
          both,
        );
        const { code, text } = refused(manifest);
        expect(code).toBe("INTEGRITY_FAILED");
        expect(text).toContain(
          `${spec} (${registry}/unrelated/-/unrelated-1.0.0.tgz)`,
        );
        expect(text).toContain("piship.lock.d/packages/kit/package-lock.json");
      }
    }, 120_000);

  it("checks a nested copy, several hashes in one integrity, and the integrity in piship.lock", async (context) => {
    requireNpm11(context);
    const nested = await locked();
    edit(
      nested,
      (packages) => {
        const path = "node_modules/kit/node_modules/dep";
        packages[path] = { ...packages["node_modules/dep"] };
        replace(packages[path]);
      },
      true,
    );
    expect(refused(nested).code).toBe("INTEGRITY_FAILED");

    const hashes = await locked();
    edit(
      hashes,
      (packages) => {
        const dep = packages["node_modules/dep"] as Entry;
        dep.integrity = `${dep.integrity} ${published["unrelated@1.0.0"]?.integrity}`;
      },
      true,
    );
    expect(refused(hashes).code).toBe("INTEGRITY_FAILED");

    const recorded = await locked();
    const path = join(dirname(recorded), "piship.lock");
    const lock = JSON.parse(readFileSync(path, "utf8"));
    lock.packages[0].integrity = published["unrelated@1.0.0"]?.integrity;
    if (lock.digests?.packages) lock.digests.packages = digest(lock.packages);
    writeFileSync(path, `${JSON.stringify(lock, null, 2)}\n`);
    const { code, text } = refused(recorded);
    expect(code).toBe("INTEGRITY_FAILED");
    expect(text).toContain("kit@1.0.0");

    // A stored lockfile that lists no packages confirms nothing.
    const empty = await locked();
    const stored = JSON.parse(readFileSync(lockfileOf(empty), "utf8"));
    delete stored.packages;
    writeFileSync(lockfileOf(empty), JSON.stringify(stored));
    const emptied = JSON.parse(JSON.stringify(readLock(empty)));
    emptied.packages[0].lockfileSha256 = createHash("sha256")
      .update(readFileSync(lockfileOf(empty)))
      .digest("hex");
    if (emptied.digests?.packages)
      emptied.digests.packages = digest(emptied.packages);
    writeFileSync(
      join(dirname(empty), "piship.lock"),
      `${JSON.stringify(emptied, null, 2)}\n`,
    );
    expect(refused(empty).code).toBe("LOCK_INVALID");
  }, 120_000);

  it("keeps every version when the registry offers a newer one", async (context) => {
    requireNpm11(context);
    const manifest = await locked();
    const before = versions(manifest);
    expect(before).toMatchObject({ dep: "1.0.0" });
    await serve({ hide: [] });
    // Unchanged: the recorded packages are kept, and checked.
    lockManifest(manifest);
    expect(versions(manifest)).toEqual(before);
    expect(await ask("requests")).toContain("/dep");
    await serve({ hide: [] });
    touch(manifest);
    lockManifest(manifest);
    expect(versions(manifest)).toEqual(before);
    expect(await ask("requests")).toContain("/dep");
  }, 120_000);

  it("locks the declared exact version, and keeps the entries only when both files hold it", async (context) => {
    requireNpm11(context);
    const other = {
      version: "0.9.0",
      resolved: `${registry}/kit/-/kit-0.9.0.tgz`,
      integrity: published["kit@0.9.0"]?.integrity,
    };
    // The version in package-lock.json, and the one in piship.lock.
    for (const [stored, recorded] of [
      ["1.0.0", "1.0.0"],
      ["0.9.0", "0.9.0"],
      ["0.9.0", "1.0.0"],
      ["1.0.0", "0.9.0"],
    ]) {
      const label = `${stored} in package-lock.json, ${recorded} in piship.lock`;
      const manifest = await locked();
      const path = join(dirname(manifest), "piship.lock");
      const before = readFileSync(path, "utf8");
      const [entry] = readLock(manifest).packages ?? [];
      const pinned = versions(manifest);
      if (stored === "0.9.0")
        edit(
          manifest,
          (packages) => {
            Object.assign(packages["node_modules/kit"] as Entry, other);
            Object.assign(packages[""]?.dependencies as Entry, {
              kit: recorded,
            });
          },
          true,
        );
      record(
        manifest,
        recorded === "1.0.0"
          ? {
              version: entry?.version,
              integrity: entry?.integrity,
              url: entry?.url,
            }
          : {
              version: other.version,
              integrity: other.integrity,
              url: other.resolved,
            },
      );
      expect(() => requireCurrentLock(manifest), label).not.toThrow();
      await serve({ hide: [] });
      // Kept entries leave the stored lockfile unwritten.
      utimesSync(lockfileOf(manifest), 1, 1);
      lockManifest(manifest);
      expect(statSync(lockfileOf(manifest)).mtimeMs === 1000, label).toBe(
        stored === "1.0.0" && recorded === "1.0.0",
      );
      expect(versions(manifest), label).toEqual(pinned);
      expect(readFileSync(path, "utf8"), label).toBe(before);
      expect(await ask("requests"), label).toContain("/dep");
    }
  }, 120_000);

  it("resolves a declared range again each time, and takes no tag", async (context) => {
    requireNpm11(context);
    const manifest = await locked();
    const declare = (version: string) =>
      writeFileSync(
        manifest,
        readFileSync(manifest, "utf8").replace(
          /package: kit, version: [^,]+,/,
          `package: kit, version: "${version}",`,
        ),
      );
    declare(">=0.9.0");
    await serve({ hide: [NEWER, "kit@1.0.0"] });
    lockManifest(manifest);
    expect(versions(manifest)).toMatchObject({ kit: "0.9.0", dep: "1.0.0" });
    expect(readLock(manifest).packages?.[0]?.version).toBe("0.9.0");
    await serve({ hide: [] });
    lockManifest(manifest);
    expect(versions(manifest)).toMatchObject({ kit: "1.0.0", dep: "1.0.0" });
    expect(readLock(manifest).packages?.[0]?.version).toBe("1.0.0");
    declare("latest");
    expect(refused(manifest).text).toContain("dist-tag");
  }, 120_000);

  it("asks nothing of the registry when dev and test relock", async (context) => {
    requireNpm11(context);
    const manifest = await locked();
    await serve({ down: true });
    expect(() => requireCurrentLock(manifest)).not.toThrow();
    // What dev and test run for a manifest edit that changes no package.
    writeFileSync(
      manifest,
      readFileSync(manifest, "utf8").replace("name: Reviewer", "name: Critic"),
    );
    expect(relockKeepingPackages(manifest)).toBeDefined();
    expect(() => requireCurrentLock(manifest)).not.toThrow();
    expect(await ask("requests")).toEqual([]);
  }, 120_000);

  it("accepts another download location for the same integrity, and npm's own settings", async (context) => {
    requireNpm11(context);
    const login = "Bearer stub-token";
    const host = registry.replace("https:", "");
    for (const [state, ...lines] of [
      [{}, `registry=${registry}/mirror/`],
      [{}, `registry=${registry}/artifactory/api/npm/npm/`],
      [{}, `@scope:registry=${registry}/mirror/`],
      [{ login }, `${host}/:_authToken=stub-token`],
    ] as [RegistryState, ...string[]][]) {
      const manifest = await locked();
      const before = readFileSync(join(dirname(manifest), "piship.lock"));
      configure(...lines);
      await serve(state);
      expect(() => lockManifest(manifest), lines.join()).not.toThrow();
      expect(
        readFileSync(join(dirname(manifest), "piship.lock")),
        lines.join(),
      ).toEqual(before);
      expect(await ask("requests"), lines.join()).toContain(
        lines[0]?.startsWith("registry=")
          ? `${new URL(lines[0].slice("registry=".length)).pathname}dep`
          : "/dep",
      );
    }
    // npm's own settings, for kept packages and for those resolved again.
    for (const settings of [
      ["before=2026-01-01", "optional=false", "prefer-offline=true"],
      [
        "min-release-age=9999",
        "omit=optional",
        "save=false",
        "cache-min=99999",
      ],
    ])
      for (const from of ["npmrc", "environment"])
        for (const kept of [true, false]) {
          const label = `${settings}, ${from}, ${kept ? "kept" : "resolved again"}`;
          const manifest = await locked();
          const path = join(dirname(manifest), "piship.lock");
          const before = [readFileSync(path, "utf8"), versions(manifest)];
          if (!kept) touch(manifest);
          configure(...(from === "npmrc" ? settings : []));
          const variables = settings.map((setting) => {
            const [key = "", value] = setting.split("=");
            return [`npm_config_${key.replaceAll("-", "_")}`, value] as const;
          });
          if (from === "environment")
            Object.assign(process.env, Object.fromEntries(variables));
          await serve();
          try {
            expect(() => lockManifest(manifest), label).not.toThrow();
          } finally {
            for (const [variable] of variables) delete process.env[variable];
          }
          expect(versions(manifest), label).toEqual(before[1]);
          if (kept) expect(readFileSync(path, "utf8"), label).toBe(before[0]);
          expect(await ask("requests"), label).toContain("/dep");
        }
    // The other way: locked through a mirror, checked on the plain registry.
    const manifest = await locked();
    edit(
      manifest,
      (packages) => {
        for (const entry of Object.values(packages))
          if (typeof entry.resolved === "string")
            entry.resolved = entry.resolved.replace(
              registry,
              `${registry}/mirror`,
            );
      },
      true,
    );
    expect(() => lockManifest(manifest)).not.toThrow();
    expect(await ask("requests")).toContain("/dep");
  }, 120_000);

  it("stops, saying what to do and without credentials, when the registry does not confirm a version", async (context) => {
    requireNpm11(context);
    const secret = "s3cret-value";
    const host = registry.replace("https://", "");
    for (const kept of [true, false])
      for (const [label, state, line, expected] of (
        [
          [
            "removed version",
            { hide: ["dep@1.0.0"] },
            "",
            /dep@1\.0\.0 \(.*If the version was removed from the registry/s,
          ],
          ["no login", { login: "Bearer other" }, "", /E401.*credentials/s],
          [
            "refused login",
            { login: "Bearer other" },
            `//${host}/:_authToken=${secret}`,
            /E401.*credentials/s,
          ],
          ["registry error", { down: true }, "", /E503/],
          ["npm offline", {}, "offline=true", /ENOTCACHED/],
          [
            "unreachable",
            {},
            `registry=http://user:${secret}@127.0.0.1:1/`,
            /ECONNREFUSED.*registry access/s,
          ],
          [
            "unreachable, token in the query",
            {},
            `registry=http://127.0.0.1:1/?token=${secret}`,
            /ECONNREFUSED.*registry access/s,
          ],
        ] as [string, RegistryState, string, RegExp][]
      ).filter(([label]) => kept || /^removed|offline$|query$/.test(label))) {
        const manifest = await locked();
        if (!kept) touch(manifest);
        configure(line);
        await serve(state);
        const { code, text } = refused(manifest);
        expect(code, label).toBe("UPDATE_FAILED");
        expect(text, label).toMatch(expected);
        expect(text, label).not.toContain(secret);
      }
  }, 180_000);
});
