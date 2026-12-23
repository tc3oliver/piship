import { spawn } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import {
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readManifest } from "@piship/schema";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  deadPid,
  livePid,
  stopLiveProcesses,
} from "../../../tests/helpers/processes.js";
import { plantTemporary } from "../../../tests/helpers/temporaries.js";
import { createArchive } from "./archive.js";
import {
  buildDistribution,
  currentTarget,
  EVIDENCED_TARGETS,
  LOCK_SCHEMA_V1ALPHA3,
  LOCK_SCHEMA_V1ALPHA5,
  lockManifest,
  PI_COMPATIBILITY,
  payloadInventory,
  requireCurrentLock,
  resolveLock,
  verifyPayload,
} from "./index.js";
import { STATE_SCHEMAS } from "./migration.js";
import { loadEsbuild, optimizePiPackages } from "./pi-packages/footprint.js";
import { runtimeCacheDisabled } from "./release/build.js";
import {
  buildRelease,
  CHANNEL_SCHEMA,
  type CommandResult,
  checkReleaseInputs,
  checkSourceUrl,
  compareReleases,
  downloadArchive,
  evaluateSignatures,
  signatureWarning,
  evaluateVulnerabilities,
  isUnqualifiedPayload,
  localBuildMarkerPath,
  markLocalBuild,
  npmAuditScanner,
  piCompatibility,
  piCompatibilitySurfaces,
  RELEASE_FILES,
  readChannel,
  signChannel,
  verifyRelease,
} from "./release/index.js";
import { runCommand } from "./release/shared.js";
import {
  generateSigningKey,
  keyFingerprint,
  pemSigner,
  signBytes,
} from "./signing.js";
import { formatChecksums } from "./supply-chain.js";

// ------------------------------------------------------------------ fixtures

const BUILD_INPUT = process.env.PISHIP_BUILD_INPUT as string;
const KEY = generateSigningKey("test-release");
const TRUSTED = [{ id: KEY.id, publicKey: KEY.publicKey }];
const EPOCH = "1767225600"; // 2026-01-01T00:00:00Z
const ADVISORY = "GHSA-aaaa-bbbb-cccc";
const HOST_EVIDENCED = EVIDENCED_TARGETS.includes(currentTarget());

const roots: string[] = [];
const ENV_KEYS = [
  "PISHIP_INSTALL_HOME",
  "PISHIP_BIN_HOME",
  "PISHIP_STATE_HOME",
  "PISHIP_BUILD_INPUT",
  "SOURCE_DATE_EPOCH",
  "ACMEPI_UPDATE_SOURCE",
];
let savedEnv: Record<string, string | undefined> = {};

beforeEach(() => {
  savedEnv = Object.fromEntries(ENV_KEYS.map((key) => [key, process.env[key]]));
  process.env.SOURCE_DATE_EPOCH = EPOCH;
});
afterEach(() => {
  stopLiveProcesses();
  for (const [key, value] of Object.entries(savedEnv))
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});

function temp(prefix = "piship-release-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  roots.push(dir);
  return dir;
}

interface ProjectOptions {
  readonly id?: string;
  readonly version?: string;
  readonly schema?: string;
  /** Extra top-level YAML appended to the manifest. */
  readonly extra?: string;
  /** Replaces the default `release:` section. */
  readonly release?: string;
  /** Replaces the default `resources:` section. */
  readonly resources?: string;
  readonly lock?: boolean;
  /** A managed distribution with plain https access endpoints. */
  readonly managed?: boolean;
  /** Replaces the v1alpha5 `updates.trust` body (indented four spaces). */
  readonly trust?: string;
}

const COMPANY_RESOURCES = `resources:
  instructions:
    company: [./resources/AGENTS.md]
`;
const MANAGED_ACCESS = `identity:
  mode: oidc
  oidc:
    issuer: https://login.acme.example
    clientId: acmepi
    redirectUri: http://127.0.0.1:8765/callback
credential:
  provider: http-broker
  broker: { endpoint: https://broker.acme.example/token }
inference:
  provider: openai-compatible
  baseUrl: https://gateway.acme.example/v1
models:
  default: acme/coder
  allowed: [acme/coder]
  catalog:
    acme/coder: { name: Acme Coder, contextWindow: 128000, maxOutputTokens: 8192 }
`;

const DEFAULT_RELEASE = `release:
  vulnerabilities:
    failOn: high
    allow:
      - id: ${ADVISORY}
        reason: not reachable from the packaged runtime
        expires: 2026-12-31
`;

/** `updates.trust` YAML whose root and channel roles are `keys` at threshold 1. */
function bootstrapTrust(
  keys: readonly { id: string; publicKey: string }[],
): string {
  const ids = keys.map((key) => key.id).join(", ");
  return `    bootstrap:
      version: 1
      expires: 2099-01-01T00:00:00Z
      keys:
${keys.map((key) => `        - id: ${key.id}\n          publicKey: ${key.publicKey}\n`).join("")}      roles:
        root: { keyIds: [${ids}], threshold: 1 }
        channel: { keyIds: [${ids}], threshold: 1 }
`;
}

function manifestSource(options: ProjectOptions = {}): string {
  const id = options.id ?? "acmepi";
  const schema = options.schema ?? "piship/v1alpha5";
  const v5 = schema === "piship/v1alpha5" || schema === "piship/v1alpha6";
  const v4 = schema === "piship/v1alpha4" || v5;
  return `schema: ${schema}
app:
  id: ${id}
  name: AcmePi
  command: ${id}
  version: ${options.version ?? "1.0.0"}
runtime:
  pi: "1.11.0"
deployment:
  mode: ${options.managed ? "managed" : "personal"}
${options.managed ? MANAGED_ACCESS : ""}${v4 ? "variables:\n  - ACMEPI_UPDATE_SOURCE\n" : ""}${
  options.resources ??
  `resources:
  instructions:
    user: [./resources/AGENTS.md]
`
}${
  v4
    ? `updates:
  channel: stable
  channels: [stable, candidate]
  source: \${ACMEPI_UPDATE_SOURCE}
  rollback: true
  trust:
${
  options.trust !== undefined
    ? options.trust
    : v5
      ? `    bootstrap:
      version: 1
      expires: 2099-01-01T00:00:00Z
      keys:
        - id: ${KEY.id}
          publicKey: ${KEY.publicKey}
      roles:
        root: { keyIds: [${KEY.id}], threshold: 1 }
        channel: { keyIds: [${KEY.id}], threshold: 1 }
`
      : `    keys:
      - id: ${KEY.id}
        publicKey: ${KEY.publicKey}
`
}${options.release ?? DEFAULT_RELEASE}`
    : ""
}${options.extra ?? ""}`;
}

function project(options: ProjectOptions = {}): { dir: string; path: string } {
  const dir = temp("piship-project-");
  mkdirSync(join(dir, "resources"));
  writeFileSync(join(dir, "resources", "AGENTS.md"), "# AcmePi\n");
  const path = join(dir, "piship.yaml");
  writeFileSync(path, manifestSource(options));
  if (options.lock !== false) lockManifest(path);
  return { dir, path };
}

function write(path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content);
}

/** Canonical payload layout without npm: what buildDistribution produces, minus the real runtime. */
function fakeAssemble(manifestPath: string, outputRoot: string): string {
  const base = dirname(resolve(manifestPath));
  const lock = JSON.parse(readFileSync(join(base, "piship.lock"), "utf8")) as {
    app: { id: string; command: string };
    resources: { path: string }[];
  };
  const out = join(outputRoot, lock.app.id);
  mkdirSync(out, { recursive: true });
  cpSync(manifestPath, join(out, "piship.yaml"));
  cpSync(join(base, "piship.lock"), join(out, "piship.lock"));
  cpSync(
    join(process.env.PISHIP_BUILD_INPUT ?? BUILD_INPUT, "package-lock.json"),
    join(out, "package-lock.json"),
  );
  for (const resource of lock.resources)
    write(
      join(out, "resources", resource.path),
      readFileSync(join(base, resource.path), "utf8"),
    );
  write(
    join(out, "metadata", "target.json"),
    `${JSON.stringify({ platform: process.platform, arch: process.arch }, null, 2)}\n`,
  );
  write(
    join(out, "bin", lock.app.command),
    "#!/usr/bin/env node\nconsole.log('payload');\n",
  );
  write(
    join(out, "node_modules", "alpha", "package.json"),
    JSON.stringify({ name: "alpha", version: "1.0.0", license: "MIT" }),
  );
  write(join(out, "node_modules", "alpha", "LICENSE"), "MIT License\nalpha\n");
  write(
    join(out, "node_modules", "@scope", "beta", "package.json"),
    JSON.stringify({ name: "@scope/beta", version: "2.0.0", license: "ISC" }),
  );
  write(
    join(out, "metadata", "inventory.json"),
    `${JSON.stringify(payloadInventory(out), null, 2)}\n`,
  );
  return out;
}

function fakeRun(
  payload: string,
  _command: string,
  args: readonly string[],
): CommandResult {
  const lock = JSON.parse(
    readFileSync(join(payload, "piship.lock"), "utf8"),
  ) as {
    app: { name: string; version: string };
    runtime: { version: string };
  };
  if (args[0] === "version")
    return {
      status: 0,
      stdout: `${lock.app.name} ${lock.app.version}\nPi ${lock.runtime.version} (PiShip 0.1.0)\n`,
      stderr: "",
    };
  if (args[0] === "--smoke")
    return { status: 0, stdout: '{"initialized":true}\n', stderr: "" };
  if (args[0] === "capabilities")
    return { status: 0, stdout: "[]\n", stderr: "" };
  return { status: 2, stdout: "", stderr: `unexpected ${args.join(" ")}` };
}

const cleanScanner = () => ({ auditReportVersion: 2, vulnerabilities: {} });

/** `npm audit signatures --json` output. */
function signatureOutput(
  invalid: readonly object[] = [],
  missing: readonly object[] = [],
  status = invalid.length || missing.length ? 1 : 0,
): CommandResult {
  return { status, stdout: JSON.stringify({ invalid, missing }), stderr: "" };
}
const cleanSignatures = () => signatureOutput();

function advisory(severity: string, id = ADVISORY) {
  return {
    auditReportVersion: 2,
    vulnerabilities: {
      alpha: {
        severity,
        via: [
          {
            source: 1234,
            title: "Prototype pollution",
            url: `https://github.com/advisories/${id}`,
            severity,
          },
        ],
      },
    },
  };
}

const NO_KEYS =
  "found no dependencies to audit that were installed from a supported registry";

const MIRROR = "https://mirror.example/npm/";
const OFFICIAL = "https://registry.npmjs.org/";
const mirrorConfig = (extra: Record<string, string> = {}) => ({
  registry: MIRROR,
  ...extra,
});

/** A payload directory whose lock records official URLs, as PiShip's does. */
function lockedPayload(...names: string[]) {
  const directory = mkdtempSync(join(tmpdir(), "piship-signatures-"));
  roots.push(directory);
  writeFileSync(
    join(directory, "package-lock.json"),
    JSON.stringify({
      packages: Object.fromEntries(
        names.map((name) => [
          `node_modules/${name}`,
          { version: "1.0.0", resolved: `${OFFICIAL}${name}/-/x.tgz` },
        ]),
      ),
    }),
  );
  return directory;
}
const noKeys = (registries?: Record<string, string>, summary = NO_KEYS) => ({
  status: 1,
  stdout: JSON.stringify({ error: { summary, detail: "" } }),
  stderr: "",
  ...(registries ? { registries } : {}),
});

const failure = (code: string, text: string) => ({
  status: 1,
  stdout: JSON.stringify({ error: { code, summary: text, detail: "" } }),
  stderr: "",
});

function build(path: string, options: Parameters<typeof buildRelease>[1] = {}) {
  return buildRelease(path, {
    outputRoot: join(dirname(path), "dist"),
    assemble: fakeAssemble,
    runTest: fakeRun,
    scanner: cleanScanner,
    signatureAuditor: cleanSignatures,
    now: () => new Date("2026-06-01T00:00:00Z"),
    ...options,
  });
}

function caught(
  fn: () => unknown,
): Error & { code?: string; userAction?: string } {
  try {
    fn();
  } catch (error) {
    return error as Error & { code?: string };
  }
  throw new Error("expected a throw");
}
async function rejection(
  promise: Promise<unknown>,
): Promise<Error & { code?: string; userAction?: string }> {
  try {
    await promise;
  } catch (error) {
    return error as Error & { code?: string; userAction?: string };
  }
  throw new Error("expected a rejection");
}

function flipByte(path: string, offset?: number): void {
  const bytes = readFileSync(path);
  const at = offset ?? Math.floor(bytes.length / 2);
  bytes[at] = (bytes[at] as number) ^ 0xff;
  writeFileSync(path, bytes);
}

/**
 * Lock and check a project against a copy of the build input whose npm lock
 * `edit` changed, with fresh module instances that read that input.
 */
async function withNpmLock<T>(
  edit: (packages: Record<string, Record<string, unknown>>) => void,
  run: (
    core: typeof import("./index.js"),
    release: typeof import("./release/index.js"),
  ) => T,
): Promise<T> {
  const input = temp("piship-build-input-");
  const npmLock = JSON.parse(
    readFileSync(join(BUILD_INPUT, "package-lock.json"), "utf8"),
  ) as { packages: Record<string, Record<string, unknown>> };
  edit(npmLock.packages);
  writeFileSync(
    join(input, "package-lock.json"),
    JSON.stringify(npmLock, null, 2),
  );
  process.env.PISHIP_BUILD_INPUT = input;
  vi.resetModules();
  try {
    return run(await import("./index.js"), await import("./release/index.js"));
  } finally {
    process.env.PISHIP_BUILD_INPUT = BUILD_INPUT;
    vi.resetModules();
  }
}

// --------------------------------------------------------------------- lock

describe("lock piship-lock/v1alpha5", () => {
  it("is deterministic and records sources, digests, updates, release, and state schemas", () => {
    const { path } = project({ lock: false });
    const first = readFileSync(lockManifest(path), "utf8");
    const second = readFileSync(lockManifest(path), "utf8");
    expect(second).toBe(first);
    const lock = requireCurrentLock(path);
    expect(lock.schema).toBe(LOCK_SCHEMA_V1ALPHA5);
    expect(lock.manifest.sha256).toMatch(/^sha256-[0-9a-f]{64}$/);
    expect(lock.runtime.stateSchemas).toEqual(STATE_SCHEMAS);
    for (const item of lock.runtime.packages) {
      expect(item.resolved).toMatch(/^https:\/\//);
      expect(item.integrity).toMatch(/^sha512-/);
    }
    expect(
      lock.runtime.packages
        .filter((item) => item.installScript)
        .map((item) => item.path),
    ).toEqual(["node_modules/esbuild", "node_modules/protobufjs"]);
    expect(Object.keys(lock.digests ?? {}).sort()).toEqual([
      "access",
      "audit",
      "capabilities",
      "mcp",
      "policy",
      "resources",
      "sandbox",
    ]);
    for (const value of Object.values(lock.digests ?? {}))
      expect(value).toMatch(/^sha256-[0-9a-f]{64}$/);
    expect(lock.updates).toEqual({
      channel: "stable",
      channels: ["stable", "candidate"],
      source: `\${ACMEPI_UPDATE_SOURCE}`,
      rollback: true,
      trust: {
        bootstrap: {
          version: 1,
          expires: "2099-01-01T00:00:00Z",
          keys: TRUSTED,
          roles: {
            root: { keyIds: [KEY.id], threshold: 1 },
            channel: { keyIds: [KEY.id], threshold: 1 },
          },
        },
      },
    });
    expect(lock.release).toEqual({
      targets: ["linux-x64", "darwin-arm64", "win32-x64"],
      sources: ["https://registry.npmjs.org"],
      vulnerabilities: {
        failOn: "high",
        allow: [
          {
            id: ADVISORY,
            reason: "not reachable from the packaged runtime",
            expires: "2026-12-31",
          },
        ],
      },
    });
  });

  it("keeps every registry package and leaves out only workspace links", () => {
    const npmLock = JSON.parse(
      readFileSync(join(BUILD_INPUT, "package-lock.json"), "utf8"),
    ) as { packages: Record<string, { dev?: boolean; link?: boolean }> };
    const entries = Object.entries(npmLock.packages).filter(
      ([path, value]) => path.startsWith("node_modules/") && !value.dev,
    );
    const links = entries.filter(([, value]) => value.link);
    expect(links.map(([path]) => path).sort()).toEqual(
      [
        "adapter-conformance",
        "adapter-sdk",
        "audit",
        "cli",
        "contracts",
        "core",
        "credentials",
        "identity",
        "inference",
        "mcp",
        "pi",
        "policy",
        "sandbox",
        "schema",
      ].map((name) => `node_modules/@piship/${name}`),
    );
    const { path } = project();
    const locked = resolveLock(path).runtime.packages;
    expect(locked.map((item) => item.path)).toEqual(
      entries
        .filter(([, value]) => !value.link)
        .map(([path]) => path)
        .sort((a, b) => a.localeCompare(b)),
    );
    expect(
      locked.some((item) => item.path.startsWith("node_modules/@piship/")),
    ).toBe(false);
    // Pi and its sibling packages are hoisted (Pi 1.0.1+ ships no
    // shrinkwrap) and carry registry integrity.
    const prefix = "node_modules/@earendil-works/";
    const pi = locked.filter(
      (item) =>
        item.path.startsWith(prefix) &&
        !item.path.slice(prefix.length).includes("/"),
    );
    expect(pi.map((item) => item.path.split("/").pop())).toEqual([
      "pi-agent-core",
      "pi-ai",
      "pi-codemode",
      "pi-coding-agent",
      "pi-mcp",
      "pi-schema",
      "pi-telemetry",
      "pi-tui",
    ]);
    for (const item of pi) expect(item.integrity).toMatch(/^sha512-/);
  });

  it("changes the resource digest when a resource changes", () => {
    const { dir, path } = project();
    const before = resolveLock(path).digests?.resources;
    writeFileSync(join(dir, "resources", "AGENTS.md"), "# changed\n");
    const after = resolveLock(path).digests?.resources;
    expect(after).not.toBe(before);
  });

  it("keeps templates and never resolved variable values or secret material", () => {
    process.env.ACMEPI_UPDATE_SOURCE =
      "https://resolved-host.example/secret-path";
    const { path } = project({ lock: false });
    const text = readFileSync(lockManifest(path), "utf8");
    expect(text).toContain(`\${ACMEPI_UPDATE_SOURCE}`);
    expect(text).not.toContain("resolved-host.example");
    expect(text).not.toContain("PRIVATE KEY");
    const privateBody = KEY.privateKeyPem
      .split("\n")
      .filter((line) => line && !line.startsWith("-----"))
      .join("");
    expect(text).not.toContain(privateBody);
    expect(text).not.toMatch(/password|bearer|api_?key|"token"/i);
  });

  it("leaves the v1alpha3 lock shape unchanged", () => {
    const { path } = project({ schema: "piship/v1alpha3" });
    const lock = requireCurrentLock(path);
    expect(lock.schema).toBe(LOCK_SCHEMA_V1ALPHA3);
    expect(lock).not.toHaveProperty("digests");
    expect(lock).not.toHaveProperty("updates");
    expect(lock).not.toHaveProperty("release");
    expect(lock.runtime).not.toHaveProperty("stateSchemas");
    for (const item of lock.runtime.packages) {
      expect(item).not.toHaveProperty("resolved");
      expect(item).not.toHaveProperty("installScript");
      expect(Object.keys(item).sort()).toEqual([
        "integrity",
        "path",
        "version",
      ]);
    }
  });
});

// ------------------------------------------------------------------- gates

// The release and lifecycle suites run only on an evidenced target. Every CI
// runner (ubuntu-latest, macos-latest, windows-latest) is one, so there a
// target that is not must fail rather than silently skip those suites.
it.runIf(process.env.CI === "true")(
  "runs the evidenced-target suites on every CI runner",
  () => {
    expect(EVIDENCED_TARGETS, currentTarget()).toContain(currentTarget());
  },
);

describe.runIf(HOST_EVIDENCED)("release gates", () => {
  it("accepts a current v1alpha5 lock with only reviewed install scripts", () => {
    const { path } = project();
    expect(checkReleaseInputs(path).schema).toBe(LOCK_SCHEMA_V1ALPHA5);
  });

  it("lock: refuses a stale lock after a resource edit", () => {
    const { dir, path } = project();
    writeFileSync(join(dir, "resources", "AGENTS.md"), "# edited\n");
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("LOCK_INVALID");
    expect(error.message).toMatch(/Release gate lock: .*stale/);
    expect(error.userAction).toMatch(
      /^Review the manifest and resource changes, then run .* lock .*piship\.yaml/,
    );
  });

  it("lock: refuses a tampered lock file", () => {
    const { dir, path } = project();
    const lockPath = join(dir, "piship.lock");
    const lock = JSON.parse(readFileSync(lockPath, "utf8"));
    lock.release.sources = ["https://evil.example"];
    writeFileSync(lockPath, `${JSON.stringify(lock, null, 2)}\n`);
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("LOCK_INVALID");
    expect(error.message).toMatch(/Release gate lock/);
  });

  it("lock: refuses a missing lock", () => {
    const { path } = project({ lock: false });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.message).toMatch(/Release gate lock: Lockfile missing/);
    // A first release has no lock to review against.
    expect(error.userAction).toMatch(/^Run .* lock .*piship\.yaml"?$/);
  });

  it("schema: refuses a v1alpha3 manifest", () => {
    const { path } = project({ schema: "piship/v1alpha3" });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("CONFIG_INVALID");
    expect(error.message).toMatch(/Release gate schema: .*piship\/v1alpha3/);
  });

  it("schema: refuses a v1alpha4 manifest; releases need v1alpha5 or later", () => {
    const { path } = project({ schema: "piship/v1alpha4" });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("CONFIG_INVALID");
    expect(error.message).toMatch(
      /Release gate schema: production releases need a piship\/v1alpha5, piship\/v1alpha6, or piship\/v1 manifest \(found piship\/v1alpha4\)/,
    );
  });

  it("trust: builds an update-disabled release from a source without bootstrap trust", () => {
    // Nothing can verify an update for it, so update fails closed; the
    // release itself is no less trustworthy than one with no source.
    const { path } = project({ trust: "    {}\n" });
    expect(checkReleaseInputs(path).updates?.trust).not.toHaveProperty(
      "bootstrap",
    );
  });

  it("trust: refuses a managed distribution whose root and channel roles share a key", () => {
    // What piship migrate makes of a v1alpha4 key set: the legacy key in
    // both roles. The owner must split the roles before a managed release.
    const { path } = project({ managed: true, resources: COMPANY_RESOURCES });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(
      new RegExp(
        `Release gate trust: the update root and channel roles share ${KEY.id}`,
      ),
    );
  });

  it("trust: accepts a managed distribution with distinct root and channel keys", () => {
    const root = generateKeyPairSync("ed25519")
      .publicKey.export({ type: "spki", format: "der" })
      .toString("base64");
    const { path } = project({
      managed: true,
      resources: COMPANY_RESOURCES,
      trust: `    bootstrap:
      version: 1
      expires: 2099-01-01T00:00:00Z
      keys:
        - id: acme-root
          publicKey: ${root}
        - id: ${KEY.id}
          publicKey: ${KEY.publicKey}
      roles:
        root: { keyIds: [acme-root], threshold: 1 }
        channel: { keyIds: [${KEY.id}], threshold: 1 }
`,
    });
    expect(checkReleaseInputs(path).schema).toBe(LOCK_SCHEMA_V1ALPHA5);
  });

  it("trust: accepts a personal distribution whose roles share a key", () => {
    const { path } = project();
    expect(checkReleaseInputs(path).deployment.mode).toBe("personal");
  });

  it("target: refuses a target outside release.targets", () => {
    const { path } = project();
    const error = caught(() => checkReleaseInputs(path, "linux-arm64"));
    expect(error.code).toBe("CONFIG_INVALID");
    expect(error.message).toMatch(
      /Release gate target: linux-arm64 is not in release.targets/,
    );
    // Adding linux-arm64 would not help, so it says where releases build.
    expect(error.message).toMatch(
      /builds releases only on linux-x64, darwin-arm64, win32-x64/,
    );
  });

  it("target: refuses a declared target without lifecycle evidence", () => {
    const { path } = project({
      release:
        "release:\n  targets: [linux-x64, linux-arm64, darwin-arm64, win32-x64]\n",
    });
    expect(
      caught(() => checkReleaseInputs(path, "linux-arm64")).message,
    ).toMatch(
      /Release gate target: linux-arm64 has no installed lifecycle evidence/,
    );
  });

  it("target: refuses cross-target builds", () => {
    const { path } = project();
    const other = EVIDENCED_TARGETS.find(
      (target) => target !== currentTarget(),
    ) as string;
    expect(caught(() => checkReleaseInputs(path, other)).message).toMatch(
      /Release gate target: releases are built on their target/,
    );
  });

  it("pi: refuses a pinned Pi this PiShip records as unsupported", () => {
    const { path } = project();
    const known = PI_COMPATIBILITY["1.11.0"] as Record<string, string>;
    const saved = { ...known };
    try {
      for (const surface of Object.keys(known)) known[surface] = "unsupported";
      const error = caught(() => checkReleaseInputs(path));
      expect(error.message).toMatch(/Release gate pi: /);
      expect(error.message).toMatch(/1\.11\.0/);
    } finally {
      Object.assign(known, saved);
    }
    expect(() => checkReleaseInputs(path)).not.toThrow();
  });

  it("pi: an unpinned Pi cannot reach the compatibility gate; locking and the lock gate reject it", () => {
    const { dir, path } = project();
    // The schema-valid manifest pins Pi; changing it fails the build-pin check first.
    writeFileSync(
      path,
      readFileSync(path, "utf8").replace('pi: "1.11.0"', 'pi: "0.86.0"'),
    );
    expect(() => lockManifest(path)).toThrow(/Pi 0.86.0 is not available/);
    const error = caught(() => checkReleaseInputs(path));
    expect(error.message).toMatch(/Pi 0.86.0 is not available/);
    // Editing the locked runtime version is a stale lock, not a compatibility result.
    writeFileSync(path, manifestSource());
    lockManifest(path);
    const lockPath = join(dir, "piship.lock");
    writeFileSync(
      lockPath,
      readFileSync(lockPath, "utf8").replace(
        '"version": "1.1.0"',
        '"version": "0.86.0"',
      ),
    );
    expect(caught(() => checkReleaseInputs(path)).message).toMatch(
      /Release gate lock: .*stale/,
    );
  });

  it("source: refuses packages from an unapproved origin", () => {
    const { path } = project({
      release: "release:\n  sources: [https://npm.internal.example]\n",
    });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(
      /Release gate source: .* comes from https:\/\/registry.npmjs.org, which is not in release.sources \(https:\/\/npm.internal.example\)/,
    );
    expect(error.userAction).toBe(
      "Add https://registry.npmjs.org to release.sources if it is an approved origin, or resolve the package from one already listed",
    );
    // `piship build` runs the same gate before assembling anything.
    const out = temp("piship-build-out-");
    const built = caught(() => buildDistribution(path, out));
    expect(built.code).toBe("POLICY_DENIED");
    expect(built.message).toMatch(
      /Build gate source: .* comes from https:\/\/registry.npmjs.org, which is not in release.sources/,
    );
    expect(readdirSync(out)).toEqual([]);
  });

  it("source: refuses a registry package the npm lock records without integrity", async () => {
    let victim = "";
    const error = await withNpmLock(
      (packages) => {
        const entry = Object.entries(packages).find(
          ([path, value]) =>
            path.startsWith("node_modules/") && !value.dev && !value.link,
        ) as [string, Record<string, unknown>];
        victim = `${entry[0]}@${String(entry[1].version)}`;
        delete entry[1].integrity;
      },
      (core, release) => {
        const { path } = project({ lock: false });
        core.lockManifest(path);
        // The entry is kept in the lock, so the gate can see it.
        expect(
          core
            .requireCurrentLock(path)
            .runtime.packages.map((item) => `${item.path}@${item.version}`),
        ).toContain(victim);
        return caught(() => release.checkReleaseInputs(path));
      },
    );
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toContain(
      `Release gate source: ${victim} is missing integrity`,
    );
  });

  it("source: a link outside the workspace packages is not treated as a workspace package", async () => {
    const error = await withNpmLock(
      (packages) => {
        packages["node_modules/@piship/extra"] = {
          resolved: "../elsewhere/extra",
          link: true,
        };
      },
      (core, release) => {
        const { path } = project({ lock: false });
        core.lockManifest(path);
        expect(
          core
            .requireCurrentLock(path)
            .runtime.packages.map((item) => item.path),
        ).toContain("node_modules/@piship/extra");
        return caught(() => release.checkReleaseInputs(path));
      },
    );
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toMatch(
      /Release gate source: node_modules\/@piship\/extra@ is missing integrity/,
    );
  });

  it("install-script: refuses an unreviewed npm lifecycle script", async () => {
    const input = temp("piship-build-input-");
    const npmLock = JSON.parse(
      readFileSync(join(BUILD_INPUT, "package-lock.json"), "utf8"),
    ) as { packages: Record<string, Record<string, unknown>> };
    const victim = Object.entries(npmLock.packages).find(
      ([path, value]) =>
        path.startsWith("node_modules/") &&
        !value.dev &&
        value.integrity &&
        !value.hasInstallScript,
    ) as [string, Record<string, unknown>];
    victim[1].hasInstallScript = true;
    writeFileSync(
      join(input, "package-lock.json"),
      JSON.stringify(npmLock, null, 2),
    );
    process.env.PISHIP_BUILD_INPUT = input;
    vi.resetModules();
    try {
      const core = await import("./index.js");
      const release = await import("./release/index.js");
      const { path } = project({ lock: false });
      core.lockManifest(path);
      const lock = core.requireCurrentLock(path);
      expect(
        lock.runtime.packages.find((item) => item.path === victim[0])
          ?.installScript,
      ).toBe(true);
      const error = caught(() => release.checkReleaseInputs(path));
      expect(error.code).toBe("POLICY_DENIED");
      expect(error.message).toContain(
        `Release gate install-script: ${victim[0]}@${String(victim[1].version)} runs npm lifecycle scripts`,
      );
      // `piship build` refuses it too, before npm could run the script.
      const built = caught(() =>
        core.buildDistribution(path, temp("piship-build-out-")),
      );
      expect(built.code).toBe("POLICY_DENIED");
      expect(built.message).toContain(
        `Build gate install-script: ${victim[0]}@${String(victim[1].version)}`,
      );
    } finally {
      process.env.PISHIP_BUILD_INPUT = BUILD_INPUT;
      vi.resetModules();
    }
  });

  it("policy: refuses enforced rules that disagree on one action and resource", () => {
    const { path } = project({
      extra: `policy:
  enforced:
    - id: acme.read.deny
      action: filesystem.read
      resource: "~/.ssh/**"
      effect: deny
    - id: acme.read.allow
      action: filesystem.read
      resource: "~/.ssh/**"
      effect: allow
`,
    });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(
      /Release gate policy: enforced rules for filesystem.read ~\/.ssh\/\*\* disagree \(deny and allow\)/,
    );
  });

  it("policy: refuses a managed deny on an unsupported action (POLICY_UNENFORCEABLE)", async () => {
    const root = generateKeyPairSync("ed25519")
      .publicKey.export({ type: "spki", format: "der" })
      .toString("base64");
    const managed = (extra: string, schema?: string) =>
      project({
        managed: true,
        ...(schema ? { schema } : {}),
        resources: COMPANY_RESOURCES,
        trust: `    bootstrap:
      version: 1
      expires: 2099-01-01T00:00:00Z
      keys:
        - id: acme-root
          publicKey: ${root}
        - id: ${KEY.id}
          publicKey: ${KEY.publicKey}
      roles:
        root: { keyIds: [acme-root], threshold: 1 }
        channel: { keyIds: [${KEY.id}], threshold: 1 }
`,
        extra,
      }).path;
    const rules = `policy:
  enforced:
    - id: acme.web.deny
      action: web.request
      effect: deny
`;
    const error = caught(() => checkReleaseInputs(managed(rules)));
    expect(error.code).toBe("POLICY_UNENFORCEABLE");
    expect(error.message).toMatch(
      /^Release gate policy: policy.enforced rule acme.web.deny \(deny web.request:\*\*\)/,
    );
    expect(error).toMatchObject({
      userAction: expect.stringContaining(
        '"web.request:**" to policy.acknowledgeUnenforced',
      ),
    });
    // An acknowledged rule passes; the acknowledgement is in the lock.
    const acknowledged = checkReleaseInputs(
      managed(
        `${rules}  acknowledgeUnenforced: ["web.request:**"]\n`,
        "piship/v1alpha6",
      ),
    );
    expect(
      acknowledged.governance?.manifest.policy.acknowledgeUnenforced,
    ).toEqual(["web.request:**"]);
    // Acknowledging another resource does not cover the rule.
    expect(
      caught(() =>
        checkReleaseInputs(
          managed(
            `${rules}  acknowledgeUnenforced: ["web.request:example.com"]\n`,
            "piship/v1alpha6",
          ),
        ),
      ).code,
    ).toBe("POLICY_UNENFORCEABLE");
    // Wildcard and prefix rules never trigger it.
    expect(
      checkReleaseInputs(
        managed(`policy:
  enforced:
    - id: acme.web.all
      action: web.*
      effect: deny
`),
      ).deployment.mode,
    ).toBe("managed");
    // A personal distribution only warns at validate.
    expect(
      checkReleaseInputs(project({ extra: rules }).path).deployment.mode,
    ).toBe("personal");
    // A required sandbox contains the network only when it denies it. Build
    // on a (simulated) linux-x64 host, which has a sandbox adapter, so the
    // policy gate decides on every host, win32 included.
    const network = (mode: "deny" | "allow") => `sandbox:
  required: true
  network:
    mode: ${mode}
policy:
  enforced:
    - id: acme.net.deny
      action: network.connect
      effect: deny
`;
    vi.resetModules();
    vi.doMock("./index.js", async (original) => ({
      ...(await original<typeof import("./index.js")>()),
      currentTarget: () => "linux-x64",
    }));
    try {
      const release = await import("./release/index.js");
      const open = caught(() =>
        release.checkReleaseInputs(managed(network("allow")), "linux-x64"),
      );
      expect(open.code).toBe("POLICY_UNENFORCEABLE");
      expect(open.message).toContain("acme.net.deny (deny network.connect:**)");
      expect(
        release.checkReleaseInputs(managed(network("deny")), "linux-x64")
          .deployment.mode,
      ).toBe("managed");
    } finally {
      vi.doUnmock("./index.js");
      vi.resetModules();
    }
  });

  it("policy: duplicate rule ids are already rejected by the manifest schema", () => {
    const { path } = project({
      lock: false,
      extra: `policy:
  enforced:
    - id: acme.rule
      action: tool.execute
      effect: deny
  defaults:
    - id: acme.rule
      action: tool.execute
      effect: allow
`,
    });
    expect(() => readManifest(path)).toThrow(/already used in policy.enforced/);
    expect(caught(() => checkReleaseInputs(path)).message).toMatch(
      /already used/,
    );
  });

  it("policy: refuses a declared resource whose trust class policy denies", () => {
    const { path } = project({
      extra: "policy:\n  resourceTrust:\n    user: deny\n",
    });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(
      /Release gate policy: instructions .*AGENTS.md is declared user, which policy.resourceTrust denies/,
    );
  });

  it("policy: refuses a declared MCP server whose trust class policy denies", () => {
    const server = (cls: string) => `mcp:
  servers:
    docs: { transport: streamable-http, url: "https://mcp.example.com/mcp", class: ${cls} }
policy:
  resourceTrust:
    company: deny
`;
    const error = caught(() =>
      checkReleaseInputs(
        project({ schema: "piship/v1alpha6", extra: server("company") }).path,
      ),
    );
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toContain(
      "MCP server docs is declared company, which policy.resourceTrust denies",
    );
    expect(
      checkReleaseInputs(
        project({ schema: "piship/v1alpha6", extra: server("user") }).path,
      ).deployment.mode,
    ).toBe("personal");
  });

  it("policy: refuses an enabled capability whose provider class policy.providerTrust denies", () => {
    const { path } = project({
      extra: `capabilities:
  workflow:
    enabled: true
    provider: { id: builtin/workflow }
policy:
  providerTrust:
    builtin: deny
`,
    });
    const error = caught(() => checkReleaseInputs(path));
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(/^Release gate policy: /);
    expect(error.message).toContain(
      "capability workflow is enabled with a builtin provider, which policy.providerTrust denies",
    );
  });

  it("certification: certified evidence is enforced when locking (the gate is a second layer)", () => {
    const { dir, path } = project({
      lock: false,
      resources: `resources:
  instructions:
    user: [./resources/AGENTS.md]
  skills:
    certified:
      - path: ./resources/certified/notes
        id: notes
        version: 1.0.0
        source: https://example.org/notes
        integrity: sha256-${"0".repeat(64)}
        license: MIT
        pi: ["1.11.0"]
`,
    });
    write(
      join(dir, "resources", "certified", "notes", "SKILL.md"),
      "# notes\n",
    );
    expect(() => lockManifest(path)).toThrow(/integrity/i);
    expect(caught(() => checkReleaseInputs(path)).message).toMatch(
      /Release gate lock|integrity/i,
    );
  });

  it.runIf(process.platform !== "win32")(
    "sandbox: a required sandbox passes on a supported host target",
    () => {
      const { path } = project({ extra: "sandbox:\n  required: true\n" });
      expect(
        checkReleaseInputs(path).governance?.manifest.sandbox.required,
      ).toBe(true);
    },
  );

  it.runIf(process.platform !== "win32")(
    "sandbox: win32 cannot be reached from this host; the target gate refuses first",
    () => {
      const { path } = project({ extra: "sandbox:\n  required: true\n" });
      expect(
        caught(() => checkReleaseInputs(path, "win32-x64")).message,
      ).toMatch(/Release gate target: releases are built on their target/);
    },
  );

  it("sandbox: refuses a required sandbox for win32-x64, which has no adapter", async () => {
    // Build on a (simulated) win32-x64 host so the target gate passes and the
    // sandbox gate is the one that decides, on every host.
    vi.resetModules();
    vi.doMock("./index.js", async (original) => ({
      ...(await original<typeof import("./index.js")>()),
      currentTarget: () => "win32-x64",
    }));
    try {
      const release = await import("./release/index.js");
      const { path } = project({ extra: "sandbox:\n  required: true\n" });
      const error = caught(() => release.checkReleaseInputs(path, "win32-x64"));
      expect(error.code).toBe("SANDBOX_UNAVAILABLE");
      expect(error.message).toBe(
        "Release gate sandbox: the distribution requires an OS sandbox and PiShip has no sandbox adapter for win32-x64",
      );
      const optional = project({ extra: "sandbox:\n  required: false\n" });
      expect(
        release.checkReleaseInputs(optional.path, "win32-x64").app.id,
      ).toBe("acmepi");
      // A remote backend does not depend on the target's OS sandbox.
      const remote = project({
        extra:
          "sandbox:\n  required: true\n  provider: e2b-compatible\n  endpoint: https://sandbox.example.com\n",
      });
      expect(release.checkReleaseInputs(remote.path, "win32-x64").app.id).toBe(
        "acmepi",
      );
    } finally {
      vi.doUnmock("./index.js");
      vi.resetModules();
    }
  });

  it.runIf(process.platform === "win32")(
    "sandbox: refuses a required sandbox on win32",
    () => {
      const { path } = project({ extra: "sandbox:\n  required: true\n" });
      const error = caught(() => checkReleaseInputs(path));
      expect(error.code).toBe("SANDBOX_UNAVAILABLE");
      expect(error.message).toMatch(/Release gate sandbox/);
    },
  );

  it("test: a failing required test stops the build and leaves no output", async () => {
    const { dir, path } = project();
    const error = await rejection(
      build(path, {
        runTest: (payload, command, args) =>
          args[0] === "--smoke"
            ? { status: 1, stdout: "", stderr: "smoke failed: boom" }
            : fakeRun(payload, command, args),
      }),
    );
    expect(error.code).toBe("UPDATE_FAILED");
    expect(error.message).toMatch(
      /Release gate test: required test offline-smoke failed: smoke failed: boom/,
    );
    expect(error.userAction).toMatch(
      /then acmepi --smoke; fix the distribution/,
    );
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it("test: a version check that does not name the pinned Pi fails", async () => {
    const { path } = project();
    const error = await rejection(
      build(path, {
        runTest: () => ({
          status: 0,
          stdout: "AcmePi 1.0.0\nPi 0.1.0\n",
          stderr: "",
        }),
      }),
    );
    expect(error.message).toMatch(/required test launch-version failed/);
  });

  it("vulnerability: a high advisory fails the build", async () => {
    const { dir, path } = project();
    const error = await rejection(
      build(path, { scanner: () => advisory("high", "GHSA-zzzz-yyyy-xxxx") }),
    );
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(
      /Release gate vulnerability: blocking advisories at or above high: GHSA-zzzz-yyyy-xxxx \(alpha, high\)/,
    );
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it("vulnerability: an allowlisted advisory with a future expiry passes", async () => {
    const { path } = project();
    const built = await build(path, { scanner: () => advisory("critical") });
    const report = JSON.parse(
      readFileSync(join(built.directory, "vulnerabilities.json"), "utf8"),
    );
    expect(report.verdict).toBe("passed");
    expect(report.findings).toEqual([
      expect.objectContaining({
        id: ADVISORY,
        status: "allowed",
        severity: "critical",
      }),
    ]);
    expect(built.metadata.vulnerabilities.counts.critical).toBe(1);
  });

  it("vulnerability: an expired exception fails", async () => {
    const { path } = project();
    const error = await rejection(
      build(path, {
        scanner: () => advisory("high"),
        now: () => new Date("2027-01-01T00:00:00Z"),
      }),
    );
    expect(error.message).toMatch(
      /blocking advisories at or above high: GHSA-aaaa-bbbb-cccc/,
    );
  });

  it.each([
    ["undefined", undefined],
    ["a string", "npm ERR! network"],
    ["an audit v1 report", { auditReportVersion: 1, advisories: {} }],
    ["an error object", { error: { code: "ENOAUDIT" } }],
    ["a report without vulnerabilities", { auditReportVersion: 2 }],
  ])("vulnerability: a scanner returning %s fails", async (_label, output) => {
    const { path } = project();
    const error = await rejection(build(path, { scanner: () => output }));
    expect(error.code).toBe("UPDATE_FAILED");
    expect(error.message).toMatch(
      /Release gate vulnerability: the dependency scan returned no npm audit v2 report/,
    );
    expect(error.userAction).toMatch(
      /^Check network access to the npm registry/,
    );
  });

  it("vulnerability: names npm's error summary when the scan gives one", async () => {
    const { path } = project();
    const error = await rejection(
      build(path, {
        scanner: () => ({ error: { summary: "registry\nsays\tno" } }),
      }),
    );
    expect(error.code).toBe("UPDATE_FAILED");
    expect(error.message).toMatch(/no npm audit v2 report: registry says no$/);
  });

  it.skipIf(process.platform === "win32")(
    "vulnerability: an npm audit the registry refuses fails with npm's stderr and an action",
    async () => {
      // npm prints a non-report JSON body on stdout and the reason on stderr.
      const stub = spawn(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `import { createServer } from "node:http";
const server = createServer((request, response) => {
  request.resume().on("end", () => {
    response.writeHead(500, { "content-type": "application/json" });
    response.end(JSON.stringify({ error: "boom" }));
  });
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));`,
        ],
        { stdio: ["ignore", "pipe", "inherit"] },
      );
      try {
        const port = await new Promise<string>((done, fail) => {
          stub.stdout.once("data", (chunk) => done(String(chunk).trim()));
          stub.once("error", fail);
        });
        const dir = mkdtempSync(join(tmpdir(), "piship-audit-"));
        roots.push(dir);
        writeFileSync(
          join(dir, "package.json"),
          JSON.stringify({
            name: "x",
            version: "1.0.0",
            dependencies: { a: "1.0.0" },
          }),
        );
        writeFileSync(
          join(dir, "package-lock.json"),
          JSON.stringify({
            name: "x",
            version: "1.0.0",
            lockfileVersion: 3,
            requires: true,
            packages: {
              "": { name: "x", version: "1.0.0", dependencies: { a: "1.0.0" } },
              "node_modules/a": { version: "1.0.0" },
            },
          }),
        );
        const error = await rejection(
          npmAuditScanner(dir, `http://127.0.0.1:${port}/`),
        );
        expect(error.code).toBe("UPDATE_FAILED");
        expect(error.message).toMatch(
          /^Release gate vulnerability: the dependency scan returned no npm audit v2 report: .*500/,
        );
        expect(error.message).not.toMatch(/\n/);
        expect(error.userAction).toMatch(
          /^Check network access to the npm registry/,
        );
      } finally {
        stub.kill();
      }
    },
  );

  it("refuses a manifest-only gate before any scan starts", async () => {
    const { path } = project({ managed: true, resources: COMPANY_RESOURCES });
    const started: string[] = [];
    const error = await rejection(
      build(path, {
        assemble: (...args) => {
          started.push("assemble");
          return fakeAssemble(...args);
        },
        scanner: () => {
          started.push("npm audit");
          return cleanScanner();
        },
        signatureAuditor: () => {
          started.push("signatures");
          return cleanSignatures();
        },
      }),
    );
    expect(error.code).toBe("POLICY_DENIED");
    expect(error.message).toMatch(/Release gate trust/);
    expect(started).toEqual([]);
  });

  it("announces each registry scan before it starts", async () => {
    const { path } = project();
    const steps: string[] = [];
    await build(path, { progress: (step) => steps.push(step) });
    expect(steps).toEqual([
      "Scanning dependencies with npm audit (needs npm registry access)",
      "Checking registry signatures with npm audit signatures (up to 5 minutes)",
    ]);
  });

  it("vulnerability: a throwing scanner fails the build", async () => {
    const { path } = project();
    await expect(
      build(path, {
        scanner: () => {
          throw new Error("registry unreachable");
        },
      }),
    ).rejects.toThrow("registry unreachable");
  });

  it("vulnerability: npm audit fails on a high advisory for a nested runtime package", async () => {
    // A local registry stub answers npm's bulk advisory request with a high
    // advisory for a package Pi pulls in. It runs in a child process because
    // the scanner blocks this one while npm audit runs.
    const stub = spawn(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `import { createServer } from "node:http";
const advisory = { id: 1, url: "https://github.com/advisories/GHSA-hhhh-iiii-jjjj", title: "ReDoS", severity: "high", vulnerable_versions: "*", cwe: [], cvss: { score: 7.5, vectorString: null } };
const server = createServer((request, response) => {
  request.resume().on("end", () => {
    const bulk = request.method === "POST" && request.url.endsWith("/-/npm/v1/security/advisories/bulk");
    response.writeHead(bulk ? 200 : 404, { "content-type": "application/json" });
    response.end(bulk ? JSON.stringify({ "@earendil-works/pi-coding-agent": [advisory] }) : "{}");
  });
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));`,
      ],
      { stdio: ["ignore", "pipe", "inherit"] },
    );
    const saved = process.env.npm_config_registry;
    try {
      const port = await new Promise<string>((done, fail) => {
        stub.stdout.once("data", (chunk) => done(String(chunk).trim()));
        stub.once("error", fail);
      });
      process.env.npm_config_registry = `http://127.0.0.1:${port}/`;
      const { path } = project();
      const error = await rejection(
        build(path, {
          // The payload carries the workspace build input as buildDistribution
          // installs it: the root manifest and each workspace manifest.
          assemble: (manifestPath, outputRoot) => {
            const out = fakeAssemble(manifestPath, outputRoot);
            const input = join(
              out,
              "node_modules",
              "@piship",
              "core",
              "dist",
              "build-input",
            );
            for (const file of readdirSync(join(BUILD_INPUT, "packages")))
              cpSync(
                join(BUILD_INPUT, "packages", file, "package.json"),
                join(input, "packages", file, "package.json"),
              );
            cpSync(
              join(BUILD_INPUT, "package.json"),
              join(input, "package.json"),
            );
            return out;
          },
          scanner: npmAuditScanner,
        }),
      );
      expect(error.code).toBe("POLICY_DENIED");
      expect(error.message).toMatch(
        /GHSA-hhhh-iiii-jjjj \(@earendil-works\/pi-coding-agent, high\)/,
      );
    } finally {
      if (saved === undefined) delete process.env.npm_config_registry;
      else process.env.npm_config_registry = saved;
      stub.kill();
    }
  });

  it("signature: records a passing check and the packages without a registry signature", async () => {
    const { path } = project();
    const built = await build(path, {
      signatureAuditor: () =>
        signatureOutput(
          [],
          [
            {
              name: "zeta",
              version: "1.0.0",
              registry: "https://registry.npmjs.org/",
            },
            {
              name: "alpha",
              version: "1.0.0",
              registry: "https://registry.npmjs.org/",
            },
          ],
        ),
    });
    expect(built.metadata.signatures).toEqual({
      tool: "npm audit signatures --omit=dev",
      verdict: "passed",
      missing: ["alpha@1.0.0", "zeta@1.0.0"],
    });
    const verified = await verifyRelease(built.archive);
    expect(verified.metadata.signatures?.verdict).toBe("passed");
    verified.cleanup();
  });

  it("signature: runs over the assembled payload", async () => {
    const { path } = project();
    const seen: string[] = [];
    await build(path, {
      signatureAuditor: (payload) => {
        seen.push(payload);
        expect(existsSync(join(payload, "node_modules", "alpha"))).toBe(true);
        expect(existsSync(join(payload, "package-lock.json"))).toBe(true);
        return signatureOutput();
      },
    });
    expect(seen).toHaveLength(1);
  });

  it("signature: an invalid registry signature fails the build and leaves no output", async () => {
    const { dir, path } = project();
    const error = await rejection(
      build(path, {
        signatureAuditor: () =>
          signatureOutput([
            {
              name: "alpha",
              version: "1.0.0",
              code: "EINTEGRITYSIGNATURE",
              message: "alpha@1.0.0 has an invalid registry signature",
            },
          ]),
      }),
    );
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toBe(
      "Release gate signature: invalid registry signatures or attestations: alpha@1.0.0 (EINTEGRITYSIGNATURE)",
    );
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it("signature: an invalid attestation fails the build", async () => {
    const { path } = project();
    const error = await rejection(
      build(path, {
        signatureAuditor: () =>
          signatureOutput(
            [
              {
                name: "@scope/beta",
                version: "2.0.0",
                code: "EATTESTATIONVERIFY",
              },
            ],
            [{ name: "alpha", version: "1.0.0" }],
          ),
      }),
    );
    expect(error.message).toMatch(
      /Release gate signature: .*@scope\/beta@2\.0\.0 \(EATTESTATIONVERIFY\)/,
    );
  });

  it("signature: a registry without signing keys is recorded as unavailable", async () => {
    const { path } = project();
    const built = await build(path, {
      signatureAuditor: () => ({
        status: 1,
        stdout: JSON.stringify({ error: { summary: NO_KEYS, detail: "" } }),
        stderr: "",
        registries: mirrorConfig(),
      }),
    });
    expect(built.metadata.signatures).toEqual({
      tool: "npm audit signatures --omit=dev",
      verdict: "unavailable",
      missing: [],
      reason: `${NO_KEYS} (npm exit 1)`,
    });
    const verified = await verifyRelease(built.archive);
    verified.cleanup();
  });

  it.each([
    [
      "no output (npm could not start)",
      { status: null, stdout: "", stderr: "spawn npm ENOENT" },
    ],
    ["plain text", { status: 1, stdout: "npm ERR! something", stderr: "" }],
    [
      "a report without missing",
      { status: 0, stdout: '{"invalid":[]}', stderr: "" },
    ],
    [
      "malformed entries",
      { status: 1, stdout: '{"invalid":[1],"missing":[]}', stderr: "" },
    ],
    [
      "an error without a summary",
      { status: 1, stdout: '{"error":{}}', stderr: "" },
    ],
  ])("signature: %s fails closed", async (_label, output) => {
    const { dir, path } = project();
    const error = await rejection(
      build(path, { signatureAuditor: () => output }),
    );
    expect(error.code).toBe("UPDATE_FAILED");
    expect(error.message).toMatch(
      /^Release gate signature: signature data could not be read/,
    );
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it("channel: refuses an unknown channel", async () => {
    const { path } = project();
    await expect(build(path, { channel: "nightly" })).rejects.toThrow(
      /Release gate channel: unknown channel nightly/,
    );
  });
});

describe("release Pi compatibility", () => {
  const lockFor = (
    mode: "personal" | "managed",
    version = "1.11.0",
    governance = false,
  ) => ({
    deployment: { mode },
    runtime: { version } as never,
    ...(governance ? { governance: {} as never } : {}),
  });

  it("records the weakest of the deployment and lifecycle surfaces", () => {
    const known = PI_COMPATIBILITY["1.11.0"] as Record<string, string>;
    const saved = { ...known };
    try {
      const cases: [Record<string, string>, string, string][] = [
        [
          { personal: "supported", lifecycle: "supported" },
          "personal",
          "supported",
        ],
        [
          { personal: "supported", lifecycle: "candidate" },
          "personal",
          "candidate",
        ],
        [
          { personal: "candidate", lifecycle: "supported" },
          "personal",
          "candidate",
        ],
        [
          { managed: "supported", lifecycle: "unsupported" },
          "managed",
          "unsupported",
        ],
        [
          { managed: "unsupported", lifecycle: "supported" },
          "managed",
          "unsupported",
        ],
        [
          { managed: "candidate", lifecycle: "candidate" },
          "managed",
          "candidate",
        ],
        [
          { managed: "retired", lifecycle: "supported" },
          "managed",
          "unsupported",
        ],
      ];
      for (const [statuses, mode, expected] of cases) {
        Object.assign(known, saved, statuses);
        const lock = lockFor(mode as "personal" | "managed");
        expect(piCompatibility(lock)).toBe(expected);
        expect(piCompatibilitySurfaces(lock)).toEqual({
          [mode]: statuses[mode],
          lifecycle: statuses.lifecycle,
        });
      }
    } finally {
      Object.assign(known, saved);
    }
  });

  it("includes the governance surface when the distribution declares governance", () => {
    const known = PI_COMPATIBILITY["1.11.0"] as Record<string, string>;
    const saved = { ...known };
    try {
      const cases: [Record<string, string>, string, string][] = [
        [
          {
            personal: "supported",
            governance: "supported",
            lifecycle: "supported",
          },
          "personal",
          "supported",
        ],
        [
          {
            personal: "supported",
            governance: "candidate",
            lifecycle: "supported",
          },
          "personal",
          "candidate",
        ],
        [
          {
            managed: "supported",
            governance: "unsupported",
            lifecycle: "supported",
          },
          "managed",
          "unsupported",
        ],
        [
          {
            managed: "candidate",
            governance: "supported",
            lifecycle: "supported",
          },
          "managed",
          "candidate",
        ],
      ];
      for (const [statuses, mode, expected] of cases) {
        Object.assign(known, saved, statuses);
        const lock = lockFor(mode as "personal" | "managed", "1.11.0", true);
        expect(piCompatibility(lock)).toBe(expected);
        expect(piCompatibilitySurfaces(lock)).toEqual({
          [mode]: statuses[mode],
          governance: statuses.governance,
          lifecycle: statuses.lifecycle,
        });
        // Without governance the governance surface does not count.
        const plain = lockFor(mode as "personal" | "managed");
        expect(piCompatibilitySurfaces(plain)).not.toHaveProperty("governance");
      }
    } finally {
      Object.assign(known, saved);
    }
  });

  it("records an unknown Pi version as unsupported on every surface", () => {
    const lock = lockFor("personal", "0.0.0");
    expect(piCompatibility(lock)).toBe("unsupported");
    expect(piCompatibilitySurfaces(lock)).toEqual({
      personal: "unsupported",
      lifecycle: "unsupported",
    });
    expect(piCompatibilitySurfaces(lockFor("managed", "0.0.0", true))).toEqual({
      managed: "unsupported",
      governance: "unsupported",
      lifecycle: "unsupported",
    });
  });

  it.runIf(HOST_EVIDENCED)(
    "pi: refuses a release when only the governance surface is unsupported",
    () => {
      const { path } = project();
      const known = PI_COMPATIBILITY["1.11.0"] as Record<string, string>;
      const saved = { ...known };
      try {
        for (const surface of Object.keys(known)) known[surface] = "supported";
        known.governance = "unsupported";
        const error = caught(() => checkReleaseInputs(path));
        expect(error.message).toMatch(/Release gate pi: Pi 1\.11\.0/);
      } finally {
        Object.assign(known, saved);
      }
    },
  );

  it.runIf(HOST_EVIDENCED)(
    "pi: refuses a release when only the lifecycle surface is unsupported",
    () => {
      const { path } = project();
      const known = PI_COMPATIBILITY["1.11.0"] as Record<string, string>;
      const saved = { ...known };
      try {
        known.personal = "supported";
        known.lifecycle = "unsupported";
        const error = caught(() => checkReleaseInputs(path));
        expect(error.message).toMatch(/Release gate pi: Pi 1\.11\.0/);
      } finally {
        Object.assign(known, saved);
      }
    },
  );
});

describe("evaluateSignatures", () => {
  it("passes a clean report and sorts missing signatures", () => {
    expect(
      evaluateSignatures(
        signatureOutput(
          [],
          [
            { name: "b", version: "1.0.0" },
            { name: "a", version: "2.0.0" },
          ],
        ),
        lockedPayload(),
      ),
    ).toEqual({
      tool: "npm audit signatures --omit=dev",
      verdict: "passed",
      missing: ["a@2.0.0", "b@1.0.0"],
    });
  });

  it("records the no-keys answer of a mirror, and nothing of npm's detail", () => {
    const report = evaluateSignatures(
      {
        ...noKeys(mirrorConfig()),
        stdout: JSON.stringify({
          error: { summary: NO_KEYS, detail: "secret-ish detail" },
        }),
      },
      lockedPayload("alpha", "@scope/beta"),
    );
    expect(report).toEqual({
      tool: "npm audit signatures --omit=dev",
      verdict: "unavailable",
      missing: [],
      reason: `${NO_KEYS} (npm exit 1)`,
    });
    expect(signatureWarning(report)).toMatch(/NOT verified/);
    expect(signatureWarning({ ...report, verdict: "passed" })).toBeUndefined();
  });

  it.each([
    ["other wording", noKeys(mirrorConfig(), `${NO_KEYS}.`)],
    ["surrounding text", noKeys(mirrorConfig(), `${NO_KEYS}\nand more`)],
    ["the official registry", noKeys({ registry: OFFICIAL })],
    [
      "the official registry for one scope",
      noKeys(mirrorConfig({ "@scope:registry": OFFICIAL })),
    ],
    [
      "official packages beside a mirror's scope",
      noKeys({ registry: OFFICIAL, "@scope:registry": MIRROR }),
    ],
    [
      "locked official URLs npm does not rewrite",
      noKeys(mirrorConfig({ "replace-registry-host": "never" })),
    ],
    ["no npm configuration", noKeys()],
    ["an unreadable registry", noKeys({ registry: "unreadable" })],
  ])("aborts the no-keys answer on %s", (_label, output) => {
    expect(() =>
      evaluateSignatures(output, lockedPayload("alpha", "@scope/beta")),
    ).toThrow(/Release gate signature: signature data could not be read/);
  });

  it.each([
    { ...noKeys(mirrorConfig()), status: null },
    { ...noKeys(mirrorConfig()), status: 0 },
    {
      ...noKeys(mirrorConfig()),
      stdout: JSON.stringify({ error: { summary: NO_KEYS }, invalid: [] }),
    },
    {
      ...noKeys(mirrorConfig()),
      stdout: JSON.stringify({ error: { summary: NO_KEYS }, extra: 1 }),
    },
  ])("aborts on answer shape %#", (output) => {
    expect(() => evaluateSignatures(output, lockedPayload("alpha"))).toThrow(
      /signature data could not be read/,
    );
  });

  it.each([
    noKeys(mirrorConfig({ scope: "@own", "@own:registry": OFFICIAL })),
    noKeys(mirrorConfig({ scope: "own", "@own:registry": OFFICIAL })),
  ])("aborts on registry settings %#", (output) => {
    expect(() => evaluateSignatures(output, lockedPayload("alpha"))).toThrow(
      /comes from registry\.npmjs\.org/,
    );
  });

  it("follows npm's choice of registry for each package", () => {
    expect(
      evaluateSignatures(
        noKeys({
          registry: OFFICIAL,
          scope: "@own",
          "@own:registry": MIRROR,
        }),
        lockedPayload("alpha"),
      ).verdict,
    ).toBe("unavailable");
  });

  it.each([
    [true, failure("E500", "no answer")],
    [true, { status: null, stdout: "", stderr: "timed out after 300 s" }],
    [false, noKeys({ registry: OFFICIAL })],
    [false, noKeys()],
  ])("says whether running again can help: %s %#", (retryable, output) => {
    const error = caught(() =>
      evaluateSignatures(output, lockedPayload("alpha")),
    ) as Error & { retryable?: boolean; userAction?: string };
    expect(error.retryable).toBe(retryable);
    expect(error.userAction).toContain("the signature check did not finish");
  });

  it("says the registry configuration could not be read", () => {
    const error = caught(() =>
      evaluateSignatures(noKeys(), lockedPayload("alpha")),
    );
    expect(error.message).toContain(
      "the registry configuration could not be read",
    );
    expect(error.userAction).not.toContain("can reach");
  });

  it("aborts the no-keys answer when the payload lock cannot be read", () => {
    expect(() =>
      evaluateSignatures(noKeys(mirrorConfig()), `${lockedPayload()}/absent`),
    ).toThrow(/package lock could not be read/);
  });

  it("fails on invalid entries even when npm exits 0", () => {
    expect(() =>
      evaluateSignatures(
        signatureOutput(
          [{ name: "a", version: "1.0.0", code: "EINTEGRITYSIGNATURE" }],
          [],
          0,
        ),
        lockedPayload(),
      ),
    ).toThrow(/Release gate signature: invalid registry signatures/);
  });
});

describe("the registry signature check on an npm error", () => {
  it("fails at once on an invalid signature", async () => {
    const { path } = project();
    let attempts = 0;
    const error = await rejection(
      build(path, {
        signatureAuditor: () => {
          attempts++;
          return signatureOutput(
            [{ name: "a", version: "1.0.0", code: "EINTEGRITYSIGNATURE" }],
            [],
          );
        },
      }),
    );
    expect(attempts).toBe(1);
    expect(error.code).toBe("INTEGRITY_FAILED");
  });

  // Simulated npm output: a real run needs the Sigstore trust root.
  it.each([
    "EMISSINGSIGNATUREKEY",
    "EEXPIREDSIGNATUREKEY",
    "EATTESTATIONSUBJECT",
    "EMANIFESTMISMATCH",
  ])("aborts the release on %s", async (code) => {
    const { path } = project();
    const error = await rejection(
      build(path, {
        signatureAuditor: () => failure(code, "a@1.0.0 was refused"),
      }),
    );
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toContain(`(${code}): a@1.0.0 was refused`);
  });

  const url = "https://registry.example/@scope%2fa";
  it.each([
    ["FETCH_ERROR", failure("FETCH_ERROR", `invalid body at ${url}`)],
    ["E401", failure("E401", `Unauthorized - GET ${url}`)],
    ["E404", failure("E404", `Not Found - GET ${url}`)],
    ["E500", failure("E500", `Internal Server Error - GET ${url}`)],
    ["ECONNREFUSED", failure("ECONNREFUSED", `request to ${url} failed`)],
    ["ETIMEDOUT", failure("ETIMEDOUT", `request to ${url} failed`)],
    ["TUF_REFRESH_METADATA_ERROR", failure("TUF_REFRESH_METADATA_ERROR", url)],
    ["an unknown code", failure("ESOMETHINGNEW", url)],
    ["a near-miss code", failure("EMISSINGSIGNATUREKEY_OTHER", url)],
    ["a code on the no-keys text", failure("E500", NO_KEYS)],
    [
      "no code",
      {
        status: 1,
        stdout: JSON.stringify({ error: { summary: `failed at ${url}` } }),
        stderr: "",
      },
    ],
    [
      "a timeout",
      { status: null, stdout: "", stderr: "timed out after 300 s" },
    ],
  ])(
    "aborts the release on %s and leaves no output",
    async (_label, output) => {
      const { dir, path } = project();
      let attempts = 0;
      const error = await rejection(
        build(path, {
          signatureAuditor: () => {
            attempts++;
            return output;
          },
        }),
      );
      expect(attempts).toBe(1);
      expect(error.code).toBe("UPDATE_FAILED");
      expect(error.message).toContain("signature data could not be read");
      expect(error.userAction).toContain("run the release again");
      expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
    },
  );

  it("aborts the release on a not-found answer and leaves no output", async () => {
    const { dir, path } = project();
    const error = await rejection(
      build(path, {
        signatureAuditor: () => failure("E404", `Not Found - GET ${url}`),
      }),
    );
    expect(error.message).toContain(
      `(E404, npm exit 1): Not Found - GET ${url}`,
    );
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it.each([
    ["the first cut", 70, 300],
    ["the second cut", 300, 110],
  ])(
    "redacts before it truncates, so a token across %s leaves no part",
    (_label, before, after) => {
      const token = `npm_${"a1b2c3d4e5f6".repeat(3)}`;
      const text = `${"x ".repeat(before)}${token}${" y".repeat(after)}`;
      const { message } = caught(() =>
        evaluateSignatures(failure("E401", text), lockedPayload()),
      );
      expect(message).toContain(" ... ");
      expect(message).not.toContain("npm_");
      expect(message).not.toContain("a1b2c3");
      expect(message).not.toContain("d4e5f6");
    },
  );

  it("keeps no credential in a gate message, and bounds it", () => {
    const secrets = [
      "hunter2pass",
      "tokenOnlyUser",
      "querySecret99",
      "bm90LWEtcmVhbC1hdXRo",
      "npm_abcdefghijklmnopqrstuvwxyz0123456789",
      "opaqueBearer123",
    ] as const;
    const text = [
      `GET https://someone:${secrets[0]}@registry.example/foo`,
      `https://${secrets[1]}@registry.example/bar`,
      `https://registry.example/baz?key=${secrets[2]}`,
      `//registry.example/:_auth=${secrets[3]}`,
      `//registry.example/:_authToken=${secrets[4]}`,
      `authorization: Bearer ${secrets[5]}`,
      "x".repeat(1000),
    ].join("\n");
    for (const output of [
      failure("E401", text),
      { status: 1, stdout: "not json", stderr: text },
    ]) {
      const message = caught(() =>
        evaluateSignatures(output, lockedPayload()),
      ).message;
      expect(message).toContain("registry.example/foo");
      expect(message.length).toBeLessThan(600);
      for (const secret of secrets) expect(message).not.toContain(secret);
    }
  });
});

describe("evaluateVulnerabilities", () => {
  const policy = {
    failOn: "high" as const,
    allow: [{ id: ADVISORY, reason: "reviewed", expires: "2026-12-31" }],
  };
  it("classifies below-threshold, allowed, and blocking findings", () => {
    const low = evaluateVulnerabilities(
      advisory("moderate", "GHSA-1111-2222-3333"),
      policy,
      new Date("2026-06-01"),
    );
    expect(low.verdict).toBe("passed");
    expect(low.findings[0]?.status).toBe("below-threshold");
    const allowed = evaluateVulnerabilities(
      advisory("high"),
      policy,
      new Date("2026-12-31T23:00:00Z"),
    );
    expect(allowed.findings[0]?.status).toBe("allowed");
    expect(allowed.verdict).toBe("passed");
    const expired = evaluateVulnerabilities(
      advisory("high"),
      policy,
      new Date("2027-01-01T00:00:00Z"),
    );
    expect(expired.findings[0]?.status).toBe("blocking");
    expect(expired.verdict).toBe("failed");
  });
  it("uses the package severity when the advisory has none and ids from npm sources", () => {
    const report = evaluateVulnerabilities(
      {
        auditReportVersion: 2,
        vulnerabilities: {
          beta: { severity: "critical", via: [{ source: 42 }, "alpha"] },
        },
      },
      policy,
      new Date("2026-06-01"),
    );
    expect(report.findings).toEqual([
      expect.objectContaining({
        id: "npm-42",
        package: "beta",
        severity: "critical",
        status: "blocking",
      }),
    ]);
    expect(report.counts).toMatchObject({ critical: 1, high: 0 });
  });
  it.each([
    ["null", null],
    ["an array", []],
  ])(
    "rejects a v2 report whose vulnerabilities are %s",
    (_label, vulnerabilities) => {
      expect(() =>
        evaluateVulnerabilities(
          { auditReportVersion: 2, vulnerabilities },
          policy,
          new Date("2026-06-01"),
        ),
      ).toThrow(/no npm audit v2 report/);
    },
  );
  it("does not let an unrecognised severity pass as below-threshold", () => {
    const report = evaluateVulnerabilities(
      advisory("CRITICAL", "GHSA-9999-8888-7777"),
      policy,
      new Date("2026-06-01"),
    );
    expect(report.verdict).toBe("failed");
  });
});

// ------------------------------------------------------------ build output

describe.runIf(HOST_EVIDENCED)("staging a killed release build left", () => {
  const staging = (releases: string) => {
    const name = ".piship-release-acmepi-";
    const stale = plantTemporary(
      releases,
      `${name}aaaaaa`,
      "release",
      deadPid(),
    );
    const live = plantTemporary(
      releases,
      `${name}bbbbbb`,
      "release",
      livePid(),
    );
    const user = join(releases, `${name}notes`);
    mkdirSync(user);
    writeFileSync(join(user, "keep.txt"), "user data");
    return { name, stale, live, user };
  };

  it("is reported, not removed: the output directory may be one sandboxed commands write", async () => {
    const { dir, path } = project();
    const releases = join(dir, "dist", "releases");
    const { name, stale, live, user } = staging(releases);
    const found: { directory: string; count: number; attempted: boolean }[] =
      [];
    const built = await build(path, {
      abandonedStaging: (report) => found.push(report),
    });
    expect(found).toEqual([
      { directory: releases, count: 1, attempted: false },
    ]);
    expect(existsSync(join(stale, "x", "output.txt"))).toBe(true);
    expect(existsSync(join(live, "x", "output.txt"))).toBe(true);
    expect(readFileSync(join(user, "keep.txt"), "utf8")).toBe("user data");
    // The build's own staging is gone, and it left no release-test state.
    expect(readdirSync(releases).sort()).toEqual(
      [
        `${name}aaaaaa`,
        `${name}bbbbbb`,
        `${name}notes`,
        built.name,
        `${built.name}.build-info.json`,
        `${built.name}.tar.gz`,
        `${built.name}.tar.gz.sha256`,
      ].sort(),
    );
  });

  it("is removed when the build is asked to, and a live build's is kept", async () => {
    const { dir, path } = project();
    const releases = join(dir, "dist", "releases");
    const { name, stale, live, user } = staging(releases);
    const found: unknown[] = [];
    const built = await build(path, {
      reclaimStaging: true,
      abandonedStaging: (report) => found.push(report),
    });
    expect(found).toEqual([]);
    expect(existsSync(stale)).toBe(false);
    expect(existsSync(join(live, "x", "output.txt"))).toBe(true);
    expect(readFileSync(join(user, "keep.txt"), "utf8")).toBe("user data");
    expect(readdirSync(releases).sort()).toEqual(
      [
        `${name}bbbbbb`,
        `${name}notes`,
        built.name,
        `${built.name}.build-info.json`,
        `${built.name}.tar.gz`,
        `${built.name}.tar.gz.sha256`,
      ].sort(),
    );
  });

  it("is removed on request even when that build fails", async () => {
    const { dir, path } = project();
    const releases = join(dir, "dist", "releases");
    const stale = plantTemporary(
      releases,
      ".piship-release-acmepi-aaaaaa",
      "release",
      deadPid(),
    );
    await rejection(
      build(path, {
        reclaimStaging: true,
        runTest: () => ({ status: 1, stdout: "", stderr: "no" }),
      }),
    );
    expect(existsSync(stale)).toBe(false);
    expect(readdirSync(releases)).toEqual([]);
  });
});

describe.runIf(HOST_EVIDENCED)("release staging paths", () => {
  // On Windows npm cannot run an install script in a directory longer than 260
  // characters; the deepest is inside the build's staging directory, below the
  // release staging directory. Every character of the staging path counts.
  it("are at least 20 characters shorter than the layout that named the release and nested the build", async () => {
    const { dir, path } = project();
    const releases = join(dir, "dist", "releases");
    let outputRoot = "";
    await build(path, {
      assemble: (manifest, root) => {
        outputRoot = root;
        return fakeAssemble(manifest, root);
      },
    });
    // The build is assembled straight into the staging directory, which is
    // named for the distribution and lies directly in the releases directory.
    expect(dirname(outputRoot)).toBe(releases);
    expect(basename(outputRoot)).toMatch(
      /^\.piship-release-acmepi-[A-Za-z0-9]{6}$/,
    );
    // The longest staging directory is the build's own, inside it.
    const longest = join(outputRoot, ".piship-acmepi-XXXXXX", "payload");
    // What a typical Windows release named its staging directory and where it
    // nested the build before: the release name, and a `build` directory.
    const before = join(
      releases,
      ".piship-release-acmepi-1.0.0-win32-x64-XXXXXX",
      "build",
      ".piship-acmepi-XXXXXX",
      "payload",
    );
    expect(before.length - longest.length).toBeGreaterThanOrEqual(20);
  });

  it("do not collide with a distribution whose ID is one of the fixed names", async () => {
    for (const id of ["release", "audit"]) {
      const { dir, path } = project({ id });
      const built = await build(path);
      expect(readdirSync(built.directory)).toContain("payload");
      expect(readdirSync(join(dir, "dist", "releases"))).toEqual(
        expect.arrayContaining([built.name, `${built.name}.tar.gz`]),
      );
    }
  });
});

describe.runIf(HOST_EVIDENCED)("buildRelease output", () => {
  it("writes the release layout, checksums, and a deterministic archive", async () => {
    const { dir, path } = project();
    const first = await build(path);
    const target = currentTarget();
    expect(first.name).toBe(`acmepi-1.0.0-${target}`);
    expect(first.archive).toBe(
      join(dir, "dist", "releases", `acmepi-1.0.0-${target}.tar.gz`),
    );
    expect(readFileSync(`${first.archive}.sha256`, "utf8")).toBe(
      `${first.sha256}  acmepi-1.0.0-${target}.tar.gz\n`,
    );
    expect(readdirSync(first.directory).sort()).toEqual([
      "checksums.txt",
      "install.ps1",
      "install.sh",
      "licenses",
      "payload",
      "release.json",
      "sbom.spdx.json",
      "vulnerabilities.json",
    ]);
    expect(readdirSync(join(dir, "dist", "releases")).sort()).toEqual([
      `acmepi-1.0.0-${target}`,
      `acmepi-1.0.0-${target}.build-info.json`,
      `acmepi-1.0.0-${target}.tar.gz`,
      `acmepi-1.0.0-${target}.tar.gz.sha256`,
    ]);
    // The shipped installers go straight to `install`, which binds the
    // release's metadata and target. Hashing every payload file belongs to
    // `verify-release`, which the installers only point to.
    for (const script of ["install.sh", "install.ps1"]) {
      const text = readFileSync(join(first.directory, script), "utf8");
      const commands = text
        .split("\n")
        .filter((line) => /^node /.test(line))
        .map((line) => line.replace(/^node .*piship\.mjs"? /, ""));
      expect(commands).toHaveLength(1);
      expect(commands[0]).toMatch(/^install "\$here"/);
      expect(text).toContain("verify-release");
    }
    const checksums = readFileSync(
      join(first.directory, "checksums.txt"),
      "utf8",
    );
    expect(
      checksums
        .trimEnd()
        .split("\n")
        .map((line) => line.slice(66)),
    ).toEqual([...RELEASE_FILES]);
    expect(first.metadata).toMatchObject({
      schema: "piship-release/v1",
      distribution: {
        id: "acmepi",
        name: "AcmePi",
        version: "1.0.0",
        command: "acmepi",
        mode: "personal",
      },
      // The weakest of the personal, governance, and lifecycle surfaces.
      pi: {
        version: "1.11.0",
        compatibility: piCompatibility({
          deployment: { mode: "personal" },
          runtime: { version: "1.11.0" } as never,
          governance: {} as never,
        }),
        surfaces: {
          personal: PI_COMPATIBILITY["1.11.0"]?.personal,
          governance: PI_COMPATIBILITY["1.11.0"]?.governance,
          lifecycle: PI_COMPATIBILITY["1.11.0"]?.lifecycle,
        },
      },
      manifestSchema: "piship/v1alpha5",
      lockSchema: LOCK_SCHEMA_V1ALPHA5,
      target,
      channel: "stable",
      created: "2026-01-01T00:00:00Z",
      qualification: "qualified",
      stateSchemas: STATE_SCHEMAS,
      tests: [
        { name: "launch-version", result: "passed" },
        { name: "offline-smoke", result: "passed" },
        { name: "governance-inspection", result: "passed" },
      ],
      sbom: { packages: 2 },
    });
    const sbom = JSON.parse(
      readFileSync(join(first.directory, "sbom.spdx.json"), "utf8"),
    );
    expect(sbom.packages.map((item: { name: string }) => item.name)).toEqual([
      "AcmePi",
      "@scope/beta",
      "alpha",
    ]);
    // Same source, lock, and SOURCE_DATE_EPOCH: byte-identical archive.
    const second = await build(path, { outputRoot: join(dir, "second") });
    expect(second.sha256).toBe(first.sha256);
    const verified = await verifyRelease(first.directory, {
      requireTarget: true,
    });
    expect(verified.metadata.distribution.version).toBe("1.0.0");
    verified.cleanup();
    const fromArchive = await verifyRelease(first.archive, {
      expectedSha256: first.sha256,
    });
    expect(fromArchive.lock.app.id).toBe("acmepi");
    expect(existsSync(fromArchive.directory)).toBe(true);
    fromArchive.cleanup();
    expect(existsSync(fromArchive.directory)).toBe(false);
    const report = await compareReleases(first.archive, second.archive);
    expect(report).toMatchObject({
      payloadEqual: true,
      archiveEqual: true,
      payloadDifferences: [],
    });
    expect(Object.values(report.wrapper).every(Boolean)).toBe(true);
  });

  it("changes the archive digest with SOURCE_DATE_EPOCH but not the payload", async () => {
    const { dir, path } = project();
    const first = await build(path);
    process.env.SOURCE_DATE_EPOCH = "1767312000";
    const second = await build(path, { outputRoot: join(dir, "later") });
    expect(second.sha256).not.toBe(first.sha256);
    const report = await compareReleases(first.archive, second.archive);
    expect(report.payloadEqual).toBe(true);
    expect(report.archiveEqual).toBe(false);
    expect(report.wrapper["release.json"]).toBe(false);
  });

  it("compareReleases refuses different versions", async () => {
    const a = project();
    const b = project({ version: "1.1.0" });
    const first = await build(a.path);
    const second = await build(b.path);
    await expect(
      compareReleases(first.directory, second.directory),
    ).rejects.toThrow(/one distribution version on one target/);
  });

  describe("tampering is rejected", () => {
    async function fresh() {
      const { path } = project();
      return build(path);
    }
    it("a modified payload file", async () => {
      const built = await fresh();
      writeFileSync(
        join(built.directory, "payload", "resources", "resources", "AGENTS.md"),
        "# evil\n",
      );
      const error = await rejection(verifyRelease(built.directory));
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toMatch(/integrity mismatch/);
    });
    it("an added payload file", async () => {
      const built = await fresh();
      writeFileSync(join(built.directory, "payload", "bin", "extra"), "evil\n");
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /integrity mismatch/,
      );
    });
    it("a modified release.json", async () => {
      const built = await fresh();
      const path = join(built.directory, "release.json");
      writeFileSync(
        path,
        readFileSync(path, "utf8").replace(
          '"version": "1.0.0"',
          '"version": "9.0.0"',
        ),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /Checksum mismatch for release.json/,
      );
      // Even with checksums recomputed, metadata must match the payload.
      writeFileSync(
        join(built.directory, "checksums.txt"),
        formatChecksums(built.directory, [...RELEASE_FILES]),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /release.json does not match the payload: distribution version/,
      );
    });
    it("release metadata missing a required field", async () => {
      const built = await fresh();
      const path = join(built.directory, "release.json");
      const metadata = JSON.parse(readFileSync(path, "utf8"));
      delete metadata.tests;
      writeFileSync(path, `${JSON.stringify(metadata, null, 2)}\n`);
      writeFileSync(
        join(built.directory, "checksums.txt"),
        formatChecksums(built.directory, [...RELEASE_FILES]),
      );
      const error = await rejection(verifyRelease(built.directory));
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toMatch(/malformed release metadata/);
    });
    it.each([
      ["empty", "", /a file is not valid JSON/],
      ["null", "null\n", /a required field is missing or has the wrong type/],
    ])(
      "release metadata that is %s names the release, not a parser error",
      async (_name, content, expected) => {
        const built = await fresh();
        writeFileSync(join(built.directory, "release.json"), content);
        writeFileSync(
          join(built.directory, "checksums.txt"),
          formatChecksums(built.directory, [...RELEASE_FILES]),
        );
        const error = await rejection(verifyRelease(built.directory));
        expect(error.code).toBe("INTEGRITY_FAILED");
        expect(error.message).toMatch(expected);
        expect(error.message).not.toMatch(
          /Cannot read properties|Unexpected end/,
        );
      },
    );
    it("an SBOM entry removed", async () => {
      const built = await fresh();
      const path = join(built.directory, "sbom.spdx.json");
      const sbom = JSON.parse(readFileSync(path, "utf8"));
      sbom.packages = sbom.packages.filter(
        (item: { name: string }) => item.name !== "alpha",
      );
      writeFileSync(path, `${JSON.stringify(sbom, null, 2)}\n`);
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /Checksum mismatch for sbom.spdx.json/,
      );
      writeFileSync(
        join(built.directory, "checksums.txt"),
        formatChecksums(built.directory, [...RELEASE_FILES]),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /SBOM is missing alpha@1.0.0/,
      );
    });
    it("a changed checksums line", async () => {
      const built = await fresh();
      const path = join(built.directory, "checksums.txt");
      const lines = readFileSync(path, "utf8").split("\n");
      lines[0] = `${"0".repeat(64)}${(lines[0] as string).slice(64)}`;
      writeFileSync(path, lines.join("\n"));
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /Checksum mismatch for install.ps1/,
      );
    });
    it("a checksums line removed", async () => {
      const built = await fresh();
      const path = join(built.directory, "checksums.txt");
      writeFileSync(
        path,
        readFileSync(path, "utf8")
          .split("\n")
          .filter((line) => !line.endsWith("vulnerabilities.json"))
          .join("\n"),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /do not cover required file vulnerabilities.json/,
      );
    });
    it("a failed vulnerability verdict with recomputed checksums", async () => {
      const built = await fresh();
      const path = join(built.directory, "vulnerabilities.json");
      writeFileSync(
        path,
        readFileSync(path, "utf8").replace(
          '"verdict": "passed"',
          '"verdict": "failed"',
        ),
      );
      writeFileSync(
        join(built.directory, "checksums.txt"),
        formatChecksums(built.directory, [...RELEASE_FILES]),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /vulnerability scan did not pass/,
      );
    });
    async function rewriteMetadata(
      directory: string,
      change: (metadata: Record<string, unknown>) => void,
    ) {
      const path = join(directory, "release.json");
      const metadata = JSON.parse(readFileSync(path, "utf8"));
      change(metadata);
      writeFileSync(path, `${JSON.stringify(metadata, null, 2)}\n`);
      writeFileSync(
        join(directory, "checksums.txt"),
        formatChecksums(directory, [...RELEASE_FILES]),
      );
    }
    it("a failed registry signature verdict with recomputed checksums", async () => {
      const built = await fresh();
      await rewriteMetadata(built.directory, (metadata) => {
        metadata.signatures = {
          ...(metadata.signatures as object),
          verdict: "failed",
        };
      });
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /registry signature check did not pass/,
      );
    });
    it.each([
      ["no recorded tests", (tests: { result: string }[]) => tests.splice(0)],
      [
        "a test that did not pass",
        (tests: { result: string }[]) => {
          (tests[0] as { result: string }).result = "failed";
        },
      ],
    ])("%s with recomputed checksums", async (_name, change) => {
      const built = await fresh();
      await rewriteMetadata(built.directory, (metadata) =>
        change(metadata.tests as { result: string }[]),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /required release tests are not recorded as passed/,
      );
    });
    it("an archive byte flipped with its .sha256 sidecar", async () => {
      const built = await fresh();
      flipByte(built.archive);
      const error = await rejection(verifyRelease(built.archive));
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toMatch(/does not match .*\.tar\.gz\.sha256/);
    });
    it("an archive byte flipped without a sidecar", async () => {
      const built = await fresh();
      rmSync(`${built.archive}.sha256`);
      flipByte(built.archive);
      await expect(verifyRelease(built.archive)).rejects.toThrow();
    });
    it("an expectedSha256 mismatch", async () => {
      const built = await fresh();
      await expect(
        verifyRelease(built.archive, { expectedSha256: "f".repeat(64) }),
      ).rejects.toThrow(/does not match the expected/);
    });
  });

  describe("the consumer path reads an archive once and verifies the bytes it wrote", () => {
    const consumer = { fastClient: true, requireTarget: true } as const;

    /** A valid archive of `built` whose payload was edited after the inventory was written. */
    async function edited(
      built: Awaited<ReturnType<typeof build>>,
      edit: (payload: string) => void,
    ): Promise<string> {
      const dir = temp();
      cpSync(built.directory, join(dir, built.name), { recursive: true });
      edit(join(dir, built.name, "payload"));
      const out = join(dir, `${built.name}.tar.gz`);
      await createArchive(join(dir, built.name), built.name, out);
      return out;
    }
    const agents = (payload: string) =>
      join(payload, "resources", "resources", "AGENTS.md");

    it("reports the digest of the bytes it read and leaves a verified payload", async () => {
      const { path } = project();
      const built = await build(path);
      const verified = await verifyRelease(built.archive, consumer);
      expect(verified.archiveSha256).toBe(built.sha256);
      expect(existsSync(join(verified.payload, "piship.lock"))).toBe(true);
      // Only the release metadata and the payload are written.
      expect(readdirSync(verified.directory).sort()).toEqual([
        "payload",
        "release.json",
      ]);
      verified.cleanup();
    });
    it("hashes the bytes a metadata-only read sees too", async () => {
      const { path } = project();
      const built = await build(path);
      const verified = await verifyRelease(built.archive, {
        fastClient: true,
        metadataOnly: true,
      });
      expect(verified.archiveSha256).toBe(built.sha256);
      verified.cleanup();
    });
    it("rejects an expected digest the bytes it read do not match, removing what it extracted", async () => {
      const { path } = project();
      const built = await build(path);
      const extractTo = join(temp(), "extract");
      const error = await rejection(
        verifyRelease(built.archive, {
          ...consumer,
          expectedSha256: "f".repeat(64),
          extractTo,
        }),
      );
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toMatch(/does not match the expected/);
      expect(existsSync(extractTo)).toBe(false);
    });
    it("rejects a sidecar that disagrees with the bytes read", async () => {
      const { path } = project();
      const built = await build(path);
      writeFileSync(
        `${built.archive}.sha256`,
        `${"0".repeat(64)}  ${basename(built.archive)}\n`,
      );
      const error = await rejection(verifyRelease(built.archive, consumer));
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toMatch(/does not match .*\.tar\.gz\.sha256/);
    });
    it("rejects a corrupted file inside an otherwise valid archive, naming it with its digests", async () => {
      const { path } = project();
      const built = await build(path);
      const archive = await edited(built, (payload) =>
        writeFileSync(agents(payload), "# edited after the inventory\n"),
      );
      const error = await rejection(verifyRelease(archive, consumer));
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toMatch(
        /modified: resources\/resources\/AGENTS\.md \(expected [0-9a-f]{16}, actual [0-9a-f]{16}\)/,
      );
    });
    it("rejects a truncated file, a missing file, and an extra file", async () => {
      const { path } = project();
      const built = await build(path);
      const truncated = await edited(built, (payload) =>
        writeFileSync(
          agents(payload),
          readFileSync(agents(payload)).subarray(0, 3),
        ),
      );
      expect(
        (await rejection(verifyRelease(truncated, consumer))).message,
      ).toContain("modified: resources/resources/AGENTS.md");
      const missing = await edited(built, (payload) => rmSync(agents(payload)));
      expect(
        (await rejection(verifyRelease(missing, consumer))).message,
      ).toContain("missing: resources/resources/AGENTS.md");
      const extra = await edited(built, (payload) =>
        writeFileSync(join(payload, "planted.js"), "console.log('x');\n"),
      );
      expect(
        (await rejection(verifyRelease(extra, consumer))).message,
      ).toContain("unexpected: planted.js");
    });
    describe("written straight into the destination", () => {
      it("writes only the payload, keeps release.json in memory, and verifies the files", async () => {
        const { path } = project();
        const built = await build(path);
        const payloadTo = join(temp(), "1.0.0");
        const verified = await verifyRelease(built.archive, {
          ...consumer,
          payloadTo,
          expectedSha256: built.sha256,
        });
        expect(verified.archiveSha256).toBe(built.sha256);
        expect(verified.payload).toBe(payloadTo);
        expect(verified.metadata.distribution.version).toBe("1.0.0");
        expect(existsSync(join(payloadTo, "piship.lock"))).toBe(true);
        expect(existsSync(join(payloadTo, "release.json"))).toBe(false);
        expect(readdirSync(payloadTo).sort()).toEqual(
          readdirSync(join(built.directory, "payload")).sort(),
        );
      });
      it("removes the destination when a file, the digest, or the sidecar does not match", async () => {
        const { path } = project();
        const built = await build(path);
        const corrupted = await edited(built, (payload) =>
          writeFileSync(agents(payload), "# edited\n"),
        );
        const first = join(temp(), "dest");
        const error = await rejection(
          verifyRelease(corrupted, { ...consumer, payloadTo: first }),
        );
        expect(error.code).toBe("INTEGRITY_FAILED");
        expect(error.message).toContain(
          "modified: resources/resources/AGENTS.md",
        );
        expect(existsSync(first)).toBe(false);
        const second = join(temp(), "dest");
        await expect(
          verifyRelease(built.archive, {
            ...consumer,
            payloadTo: second,
            expectedSha256: "f".repeat(64),
          }),
        ).rejects.toThrow(/does not match the expected/);
        expect(existsSync(second)).toBe(false);
      });
      it("refuses an archive without release.json or with another release schema", async () => {
        const { path } = project();
        const built = await build(path);
        const release = (payload: string) =>
          join(payload, "..", "release.json");
        const missing = await edited(built, (payload) =>
          rmSync(release(payload)),
        );
        const first = join(temp(), "dest");
        expect(
          (
            await rejection(
              verifyRelease(missing, { ...consumer, payloadTo: first }),
            )
          ).message,
        ).toMatch(/release\.json is missing/);
        expect(existsSync(first)).toBe(false);
        const other = await edited(built, (payload) => {
          const metadata = JSON.parse(readFileSync(release(payload), "utf8"));
          writeFileSync(
            release(payload),
            JSON.stringify({ ...metadata, schema: "x" }),
          );
        });
        expect(
          (
            await rejection(
              verifyRelease(other, {
                ...consumer,
                payloadTo: join(temp(), "dest"),
              }),
            )
          ).message,
        ).toMatch(/unsupported release metadata x/);
      });
    });
    it("rejects a replaced inventory that release.json does not bind", async () => {
      const { path } = project();
      const built = await build(path);
      const archive = await edited(built, (payload) => {
        const inventory = join(payload, "metadata", "inventory.json");
        const entries = JSON.parse(readFileSync(inventory, "utf8")) as Record<
          string,
          string
        >;
        // An inventory that vouches for an edited file.
        writeFileSync(agents(payload), "# edited\n");
        entries["resources/resources/AGENTS.md"] = "0".repeat(64);
        writeFileSync(inventory, JSON.stringify(entries, null, 2));
      });
      const error = await rejection(verifyRelease(archive, consumer));
      expect(error.code).toBe("INTEGRITY_FAILED");
      expect(error.message).toContain("payload inventory");
    });
  });
});

// ---------------------------------------------------------------- channels

describe.runIf(HOST_EVIDENCED)("signed channels", () => {
  async function channel(sequence?: number) {
    const { dir, path } = project();
    const built = await build(path);
    const channelDir = join(dir, "channel");
    const signed = await signChannel({
      directory: channelDir,
      channel: "stable",
      archives: [built.archive],
      privateKeyPem: KEY.privateKeyPem,
      keyId: KEY.id,
      now: () => new Date("2026-06-01T00:00:00Z"),
      ...(sequence === undefined ? {} : { sequence }),
    });
    return { dir, channelDir, built, signed };
  }
  const options = {
    distribution: "acmepi",
    trusted: TRUSTED,
    now: () => new Date("2026-06-02T00:00:00Z"),
  };

  it("warns, without refusing, when the channel is not one the lock allows", async () => {
    const { dir, path } = project();
    const built = await build(path);
    const sign = (name: "stable" | "dev") =>
      signChannel({
        directory: join(dir, `channel-${name}`),
        channel: name,
        archives: [built.archive],
        privateKeyPem: KEY.privateKeyPem,
        keyId: KEY.id,
        now: () => new Date("2026-06-01T00:00:00Z"),
      });
    expect((await sign("stable")).warnings).toEqual([]);
    const { warnings } = await sign("dev");
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toContain("stable, candidate, not dev");
  });

  it("verifies a valid signature and lists the archive", async () => {
    const { channelDir, built, signed } = await channel();
    const { metadata, keyId } = await readChannel(
      channelDir,
      "stable",
      options,
    );
    expect(keyId).toBe(KEY.id);
    expect(metadata).toEqual(signed.metadata);
    expect(metadata).toMatchObject({
      schema: CHANNEL_SCHEMA,
      distribution: "acmepi",
      channel: "stable",
      sequence: 1,
      expires: "2026-07-01T00:00:00.000Z",
    });
    expect(metadata.releases).toEqual([
      expect.objectContaining({
        version: "1.0.0",
        target: currentTarget(),
        archive: `acmepi-1.0.0-${currentTarget()}.tar.gz`,
        sha256: built.sha256,
        pi: "1.11.0",
        lockSha256: built.metadata.lockSha256,
      }),
    ]);
    expect(
      existsSync(join(channelDir, metadata.releases[0]?.archive as string)),
    ).toBe(true);
  });

  it("rejects the wrong key and an unknown key id", async () => {
    const { channelDir } = await channel();
    const other = generateSigningKey("test-release");
    await expect(
      readChannel(channelDir, "stable", {
        ...options,
        trusted: [{ id: KEY.id, publicKey: other.publicKey }],
      }),
    ).rejects.toThrow(/does not verify/);
    await expect(
      readChannel(channelDir, "stable", {
        ...options,
        trusted: [{ id: "someone-else", publicKey: KEY.publicKey }],
      }),
    ).rejects.toThrow(/Signature key test-release is not trusted/);
    await expect(
      readChannel(channelDir, "stable", { ...options, trusted: [] }),
    ).rejects.toThrow(/no trusted release keys/);
  });

  it("rejects tampered channel metadata and a damaged signature file", async () => {
    const { channelDir } = await channel();
    const path = join(channelDir, "stable.json");
    const original = readFileSync(path, "utf8");
    writeFileSync(path, original.replace('"sequence": 1', '"sequence": 99'));
    const error = await rejection(readChannel(channelDir, "stable", options));
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toMatch(/does not verify/);
    writeFileSync(path, original);
    writeFileSync(`${path}.sig`, "not json");
    await expect(readChannel(channelDir, "stable", options)).rejects.toThrow(
      /not valid JSON/,
    );
  });

  it.each([
    [
      "null releases",
      (doc: Record<string, unknown>) => ({ ...doc, releases: null }),
    ],
    [
      "negative bytes",
      (doc: Record<string, unknown>) => ({
        ...doc,
        releases: [
          { ...(doc.releases as Record<string, unknown>[])[0], bytes: -1 },
        ],
      }),
    ],
    [
      "fractional bytes",
      (doc: Record<string, unknown>) => ({
        ...doc,
        releases: [
          { ...(doc.releases as Record<string, unknown>[])[0], bytes: 1.5 },
        ],
      }),
    ],
    [
      "bad hash",
      (doc: Record<string, unknown>) => ({
        ...doc,
        releases: [
          { ...(doc.releases as Record<string, unknown>[])[0], sha256: "bad" },
        ],
      }),
    ],
    [
      "missing release field",
      (doc: Record<string, unknown>) => ({
        ...doc,
        releases: [{ version: "1.0.0" }],
      }),
    ],
    [
      "unsafe archive",
      (doc: Record<string, unknown>) => ({
        ...doc,
        releases: [
          {
            ...(doc.releases as Record<string, unknown>[])[0],
            archive: "../escape.tar.gz",
          },
        ],
      }),
    ],
  ])(
    "rejects correctly signed malformed channel metadata: %s",
    async (_label, mutate) => {
      const { channelDir } = await channel();
      const path = join(channelDir, "stable.json");
      const original = JSON.parse(readFileSync(path, "utf8")) as Record<
        string,
        unknown
      >;
      const bytes = Buffer.from(`${JSON.stringify(mutate(original))}\n`);
      writeFileSync(path, bytes);
      writeFileSync(
        `${path}.sig`,
        JSON.stringify(signBytes(bytes, KEY.privateKeyPem, KEY.id)),
      );
      const error = await rejection(readChannel(channelDir, "stable", options));
      expect(error.code).toBe("INTEGRITY_FAILED");
    },
  );

  it("rejects expired metadata", async () => {
    const { channelDir } = await channel();
    await expect(
      readChannel(channelDir, "stable", {
        ...options,
        now: () => new Date("2026-07-01T00:00:01Z"),
      }),
    ).rejects.toThrow(/expired at 2026-07-01T00:00:00.000Z/);
  });

  it("rejects a sequence lower than one already seen (replay)", async () => {
    const { channelDir } = await channel();
    await expect(
      readChannel(channelDir, "stable", { ...options, minSequence: 1 }),
    ).resolves.toBeTruthy();
    const error = await rejection(
      readChannel(channelDir, "stable", { ...options, minSequence: 2 }),
    );
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toMatch(/refusing a replayed channel/);
  });

  it("rejects metadata for another distribution or channel", async () => {
    const { channelDir } = await channel();
    await expect(
      readChannel(channelDir, "stable", {
        ...options,
        distribution: "otherpi",
      }),
    ).rejects.toThrow(/is for acmepi\/stable, not otherpi\/stable/);
    cpSync(join(channelDir, "stable.json"), join(channelDir, "candidate.json"));
    cpSync(
      join(channelDir, "stable.json.sig"),
      join(channelDir, "candidate.json.sig"),
    );
    await expect(readChannel(channelDir, "candidate", options)).rejects.toThrow(
      /is for acmepi\/stable, not acmepi\/candidate/,
    );
  });

  it("requires the sequence to increase on re-sign and keeps existing entries", async () => {
    const { dir, channelDir, built } = await channel();
    const sign = (sequence?: number, archives = [built.archive]) =>
      signChannel({
        directory: channelDir,
        channel: "stable",
        archives,
        privateKeyPem: KEY.privateKeyPem,
        keyId: KEY.id,
        ...(sequence === undefined ? {} : { sequence }),
      });
    await expect(sign(1)).rejects.toMatchObject({
      message: expect.stringMatching(
        /Channel sequence must increase \(current 1\)/,
      ),
      userAction: "Pass --sequence 2 or higher, or leave --sequence out",
    });
    await expect(sign(0)).rejects.toThrow(/must increase/);
    const b = project({ version: "1.1.0" });
    const next = await build(b.path, { outputRoot: join(dir, "b") });
    const resigned = await sign(undefined, [next.archive]);
    expect(resigned.metadata.sequence).toBe(2);
    expect(resigned.metadata.releases.map((item) => item.version)).toEqual([
      "1.0.0",
      "1.1.0",
    ]);
  });

  it("changes nothing when signing fails, and leaves no temporary files", async () => {
    const { channelDir, built } = await channel();
    const files = () =>
      readdirSync(channelDir)
        .sort()
        .map((name) => [name, readFileSync(join(channelDir, name))]);
    const before = files();
    for (const signer of [
      { privateKeyPem: KEY.privateKeyPem, keyId: "Not A Key Id" },
      { privateKeyPem: "not a pem", keyId: KEY.id },
    ])
      await expect(
        signChannel({
          directory: channelDir,
          channel: "stable",
          archives: [built.archive],
          ...signer,
        }),
      ).rejects.toThrow();
    expect(files()).toEqual(before);
    await signChannel({
      directory: channelDir,
      channel: "stable",
      archives: [built.archive],
      privateKeyPem: KEY.privateKeyPem,
      keyId: KEY.id,
    });
    expect(readdirSync(channelDir).sort()).toEqual([
      basename(built.archive),
      "stable.json",
      "stable.json.sig",
    ]);
    // Published files keep the default mode, not the owner-only state mode.
    if (process.platform !== "win32")
      for (const name of ["stable.json", "stable.json.sig"])
        expect(statSync(join(channelDir, name)).mode & 0o777).toBe(
          0o666 & ~process.umask(),
        );
  });

  it("rejects a faulty signer before publishing and changes no files", async () => {
    const { dir, channelDir, built } = await channel();
    // Every file under the channel directory and the fresh one, with bytes.
    const snapshot = () =>
      [channelDir, join(dir, "fresh")].map((root) =>
        existsSync(root)
          ? readdirSync(root)
              .sort()
              .map((name) => [name, readFileSync(join(root, name))])
          : null,
      );
    const before = snapshot();
    expect(before[1]).toBeNull();
    const next = project({ version: "1.1.0" });
    const added = await build(next.path, { outputRoot: join(dir, "next") });
    const faulty = (sign: () => Promise<Uint8Array>) => ({
      keyId: KEY.id,
      algorithm: "ed25519" as const,
      publicKey: KEY.publicKey,
      sign,
    });
    for (const signer of [
      faulty(async () => new Uint8Array(64)),
      faulty(async () => {
        throw new Error("hardware token unplugged");
      }),
    ])
      for (const directory of [channelDir, join(dir, "fresh")]) {
        const error = await rejection(
          signChannel({
            directory,
            channel: "stable",
            archives: [built.archive, added.archive],
            signer,
          }),
        );
        expect(error.code).toBe("INTEGRITY_FAILED");
        expect(error.message).not.toContain("unplugged");
        expect(snapshot()).toEqual(before);
      }
  });

  it("publishes with an encrypted key through a PEM signer", async () => {
    const encrypted = generateSigningKey(KEY.id, { passphrase: "hunter2" });
    const { dir, path } = project({ trust: bootstrapTrust([encrypted]) });
    const built = await build(path);
    const channelDir = join(dir, "channel");
    const signed = await signChannel({
      directory: channelDir,
      channel: "stable",
      archives: [built.archive],
      signer: pemSigner({
        keyId: KEY.id,
        privateKeyPem: encrypted.privateKeyPem,
        passphrase: "hunter2",
      }),
      now: () => new Date("2026-06-01T00:00:00Z"),
    });
    const read = await readChannel(channelDir, "stable", {
      distribution: "acmepi",
      trusted: [{ id: KEY.id, publicKey: encrypted.publicKey }],
      now: () => new Date("2026-06-02T00:00:00Z"),
    });
    expect(read.metadata).toEqual(signed.metadata);
    expect(
      JSON.parse(readFileSync(join(channelDir, "stable.json.sig"), "utf8")),
    ).not.toHaveProperty("signatures");
  });

  it("extends existing metadata only when its signature verifies", async () => {
    const { channelDir, built: first } = await channel();
    const path = join(channelDir, "stable.json");
    // A release whose channel role also trusts the next key.
    const next = generateSigningKey("test-release-next");
    const overlap = project({ trust: bootstrapTrust([KEY, next]) });
    const both = await build(overlap.path);
    const resign = (key = KEY) =>
      signChannel({
        directory: channelDir,
        channel: "stable",
        archives: [key === KEY ? first.archive : both.archive],
        privateKeyPem: key.privateKeyPem,
        keyId: key.id,
      });
    // Rotation: a new signing key may extend metadata signed by a key the
    // added release pins.
    expect((await resign(next)).metadata.sequence).toBe(2);
    // Metadata signed by a key neither the signer nor the release vouches
    // for is refused.
    const stranger = generateSigningKey("someone-else");
    const valid = readFileSync(`${path}.sig`);
    writeFileSync(
      `${path}.sig`,
      JSON.stringify(
        signBytes(readFileSync(path), stranger.privateKeyPem, stranger.id),
      ),
    );
    const unknown = await rejection(resign());
    expect(unknown.code).toBe("INTEGRITY_FAILED");
    expect(unknown.message).toMatch(
      /Existing channel metadata .*stable\.json does not verify: Signature key someone-else is not trusted/,
    );
    writeFileSync(`${path}.sig`, valid);
    expect((await resign(next)).metadata.sequence).toBe(3);
    // The old key cannot extend it with a release that does not pin the new.
    await expect(resign()).rejects.toThrow(
      /does not verify: Signature key test-release-next is not trusted; trusted keys: test-release;/,
    );
    // ... unless the owner names the key that signed it.
    const back = await signChannel({
      directory: channelDir,
      channel: "stable",
      archives: [first.archive],
      privateKeyPem: KEY.privateKeyPem,
      keyId: KEY.id,
      previousKeys: [{ id: next.id, publicKey: next.publicKey }],
    });
    expect(back.metadata.sequence).toBe(4);
    // A key file that is not the key its id names is called that, with both
    // fingerprints, instead of an unmet channel role.
    await expect(
      signChannel({
        directory: channelDir,
        channel: "stable",
        archives: [first.archive],
        privateKeyPem: next.privateKeyPem,
        keyId: KEY.id,
      }),
    ).rejects.toThrow(
      `the key file passed as ${KEY.id} does not match key id ${KEY.id}: it has fingerprint ${keyFingerprint(next.publicKey)}, and the channel role of update root 1 lists ${KEY.id} as ${keyFingerprint(KEY.publicKey)}`,
    );
    expect((await resign(next)).metadata.sequence).toBe(5);
    // Metadata changed after it was signed, or without its signature.
    const signed = readFileSync(path, "utf8");
    writeFileSync(path, signed.replace('"sequence": 5', '"sequence": 50'));
    await expect(resign(next)).rejects.toThrow(
      /Existing channel metadata .*stable\.json does not verify: Signature does not verify/,
    );
    writeFileSync(path, signed);
    rmSync(`${path}.sig`);
    await expect(resign(next)).rejects.toThrow(
      /Existing channel metadata .*stable\.json has no signature/,
    );
    writeFileSync(path, "{");
    await expect(resign(next)).rejects.toThrow(
      /Existing channel metadata .*stable\.json is not valid channel metadata/,
    );
  });

  it("refuses archives of another distribution and unverified archives", async () => {
    const { dir, channelDir } = await channel();
    const other = project({ id: "otherpi" });
    const otherBuilt = await build(other.path, {
      outputRoot: join(dir, "other"),
    });
    await expect(
      signChannel({
        directory: channelDir,
        channel: "stable",
        archives: [otherBuilt.archive],
        privateKeyPem: KEY.privateKeyPem,
        keyId: KEY.id,
      }),
    ).rejects.toThrow(/belongs to acmepi, not otherpi/);
    flipByte(otherBuilt.archive);
    await expect(
      signChannel({
        directory: join(dir, "fresh"),
        channel: "stable",
        archives: [otherBuilt.archive],
        privateKeyPem: KEY.privateKeyPem,
        keyId: KEY.id,
      }),
    ).rejects.toThrow(/Release verification/);
    await expect(
      signChannel({
        directory: join(dir, "fresh"),
        channel: "nightly",
        archives: [],
        privateKeyPem: KEY.privateKeyPem,
        keyId: KEY.id,
      }),
    ).rejects.toThrow(/Unknown channel nightly/);
  });

  it("reads through an https fetcher and refuses insecure sources", async () => {
    const { channelDir, signed } = await channel();
    const requested: string[] = [];
    const fetcher = (async (input: URL | string) => {
      const url = new URL(String(input));
      requested.push(url.href);
      const file = join(channelDir, url.pathname.split("/").pop() as string);
      return existsSync(file)
        ? new Response(readFileSync(file))
        : new Response("missing", { status: 404 });
    }) as typeof fetch;
    const { metadata } = await readChannel(
      "https://updates.example.test/acmepi",
      "stable",
      {
        ...options,
        fetcher,
      },
    );
    expect(metadata.sequence).toBe(signed.metadata.sequence);
    expect(requested).toEqual([
      "https://updates.example.test/acmepi/stable.json",
      "https://updates.example.test/acmepi/stable.json.sig",
    ]);
    await expect(
      readChannel("https://updates.example.test/acmepi", "candidate", {
        ...options,
        fetcher,
      }),
    ).rejects.toMatchObject({
      message: "Update source has no candidate.json",
      userAction: expect.stringContaining("piship sign-channel"),
    });
    const insecure = await rejection(
      readChannel("http://updates.example.test/acmepi", "stable", {
        ...options,
        fetcher,
      }),
    );
    expect(insecure.code).toBe("NETWORK_DENIED");
    expect(() =>
      checkSourceUrl(new URL("http://127.0.0.1:8080/x")),
    ).not.toThrow();
    expect(() =>
      checkSourceUrl(new URL("https://user:pw@updates.example.test/")),
    ).toThrow(/may not carry credentials/);
    // A file:// source stays refused, and points to update --from <dir>.
    let local: unknown;
    try {
      checkSourceUrl(new URL("file:///srv/channel"));
    } catch (error) {
      local = error;
    }
    expect(local).toMatchObject({
      code: "NETWORK_DENIED",
      userAction: expect.stringContaining("update --from <dir>"),
    });
    // Downloads stream through the fetcher and are checked against the entry.
    const entry = metadata.releases[0] as (typeof metadata.releases)[number];
    const out = join(temp(), entry.archive);
    await downloadArchive(
      "https://updates.example.test/acmepi",
      entry,
      out,
      fetcher,
    );
    expect(readFileSync(out).length).toBe(entry.bytes);
    // The digest comes from the stream that wrote the file, and is returned.
    const streamed = join(temp(), entry.archive);
    expect(
      await downloadArchive(
        "https://updates.example.test/acmepi",
        entry,
        streamed,
        fetcher,
      ),
    ).toBe(entry.sha256);
  });

  it("follows redirects only within the source origin, honors 429 Retry-After, and names a clock that is ahead", async () => {
    const { channelDir } = await channel();
    const serve = (url: URL, headers: Record<string, string> = {}) => {
      const file = join(channelDir, url.pathname.split("/").pop() as string);
      return new Response(readFileSync(file), { headers });
    };
    const base = "https://updates.example.test/acmepi";
    const requested: string[] = [];
    // Same origin: /acmepi/x -> /mirror/x is followed.
    const sameOrigin = (async (input: URL | string, init?: RequestInit) => {
      const url = new URL(String(input));
      requested.push(url.href);
      expect(init?.redirect).toBe("manual");
      return url.pathname.startsWith("/acmepi/")
        ? new Response(null, {
            status: 302,
            headers: { location: `/mirror/${url.pathname.split("/").pop()}` },
          })
        : serve(url);
    }) as typeof fetch;
    await expect(
      readChannel(base, "stable", { ...options, fetcher: sameOrigin }),
    ).resolves.toBeTruthy();
    expect(requested).toContain(
      "https://updates.example.test/mirror/stable.json",
    );
    // Another origin is never contacted.
    const contacted: string[] = [];
    const crossOrigin = (async (input: URL | string) => {
      const url = new URL(String(input));
      contacted.push(url.host);
      return url.host === "updates.example.test"
        ? new Response(null, {
            status: 301,
            headers: { location: "https://cdn.example.test/stable.json" },
          })
        : serve(url);
    }) as typeof fetch;
    const redirected = await rejection(
      readChannel(base, "stable", { ...options, fetcher: crossOrigin }),
    );
    expect(redirected.code).toBe("UPDATE_FAILED");
    expect(redirected.message).toContain(
      "redirected stable.json to another origin (https://cdn.example.test)",
    );
    expect(contacted).toEqual(["updates.example.test"]);
    // A redirect without Location, a downgrade to http, and a same-origin
    // loop are each refused by name.
    // Stops after 100 answers, so a missing hop limit fails instead of hanging.
    const redirecting = (location?: string) => {
      let calls = 0;
      return (async () =>
        ++calls > 100
          ? new Response("loop", { status: 500 })
          : new Response(null, {
              status: 302,
              headers: location ? { location } : {},
            })) as unknown as typeof fetch;
    };
    for (const [location, message] of [
      [undefined, /HTTP 302 for stable\.json without a valid Location/],
      [
        "http://updates.example.test/stable.json",
        /from https to http:\/\/updates\.example\.test/,
      ],
      ["/stable.json", /redirected stable\.json more than \d+ times/],
    ] as const)
      expect(
        (
          await rejection(
            readChannel(base, "stable", {
              ...options,
              fetcher: redirecting(location),
            }),
          )
        ).message,
      ).toMatch(message);
    // 429 is retryable and carries Retry-After.
    const limited = (async () =>
      new Response("slow down", {
        status: 429,
        headers: { "retry-after": "120" },
      })) as unknown as typeof fetch;
    const rateLimited = await rejection(
      readChannel(base, "stable", { ...options, fetcher: limited }),
    );
    expect(rateLimited).toMatchObject({
      code: "UPDATE_FAILED",
      retryable: true,
      retryAfterMs: 120_000,
    });
    // The source's clock says the metadata is still valid: this computer's
    // clock is ahead, and the publisher is not blamed.
    const dated = (async (input: URL | string) =>
      serve(new URL(String(input)), {
        date: "Tue, 02 Jun 2026 00:00:00 GMT",
      })) as typeof fetch;
    const ahead = await rejection(
      readChannel(base, "stable", {
        ...options,
        fetcher: dated,
        now: () => new Date("2026-08-01T00:00:00Z"),
      }),
    );
    expect(ahead.code).toBe("UPDATE_FAILED");
    expect(ahead.message).toContain(
      "This computer's clock (2026-08-01T00:00:00.000Z) is ahead of the update source's (2026-06-02T00:00:00.000Z)",
    );
    expect(ahead.userAction).toContain("Correct this computer's date and time");
  });

  it("downloadArchive refuses unsafe names and digest mismatches", async () => {
    const { channelDir, signed } = await channel();
    const entry = signed.metadata
      .releases[0] as (typeof signed.metadata.releases)[number];
    const out = temp();
    await expect(
      downloadArchive(
        channelDir,
        { ...entry, archive: "../escape.tar.gz" },
        join(out, "a.tar.gz"),
      ),
    ).rejects.toThrow(/Unsafe archive name/);
    const error = await rejection(
      downloadArchive(
        channelDir,
        { ...entry, sha256: "0".repeat(64) },
        join(out, "b.tar.gz"),
      ),
    );
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toMatch(/does not match the signed channel metadata/);
    await expect(
      downloadArchive(
        channelDir,
        { ...entry, bytes: entry.bytes + 1 },
        join(out, "c.tar.gz"),
      ),
    ).rejects.toThrow(/does not match the signed channel metadata/);
  });
});

describe("release stages", () => {
  const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));
  /** Waits for `condition`, failing the stage that waits when it never holds. */
  async function until(condition: () => boolean, what: string): Promise<void> {
    for (let waited = 0; !condition(); waited += 5) {
      if (waited > 3000) throw new Error(`never ${what}`);
      await sleep(5);
    }
  }

  it("runs the dependency audit and the signature check at the same time", async () => {
    const { path } = project();
    let auditing = false;
    let checking = false;
    const built = await build(path, {
      // Each waits for the other to have started: they only finish if neither
      // is awaited before the other begins.
      scanner: async () => {
        auditing = true;
        await until(() => checking, "started the signature check");
        return cleanScanner();
      },
      signatureAuditor: async () => {
        checking = true;
        await until(() => auditing, "started the dependency audit");
        return signatureOutput();
      },
    });
    expect(built.metadata.vulnerabilities.verdict).toBe("passed");
  });

  it("starts the tests while the signature check is still running when nothing is bundled", async () => {
    const { path } = project();
    let tested = false;
    const built = await build(path, {
      // The check ends only once a test has started: it never would if the
      // tests waited for it.
      signatureAuditor: async () => {
        await until(() => tested, "started a test");
        return signatureOutput();
      },
      runTest: (payload, command, args) => {
        tested = true;
        return fakeRun(payload, command, args);
      },
    });
    expect(built.metadata.signatures?.verdict).toBe("passed");
  });

  it("runs the required tests side by side, each in its own state directory", async () => {
    const { path } = project();
    const states = new Map<string, string>();
    let active = 0;
    let most = 0;
    const built = await build(path, {
      runTest: async (payload, command, args, env) => {
        const state = env.PISHIP_STATE_HOME as string;
        states.set(args.join(" "), state);
        expect(existsSync(state)).toBe(true);
        active++;
        most = Math.max(most, active);
        await sleep(40);
        active--;
        return fakeRun(payload, command, args);
      },
    });
    expect(built.metadata.tests.map((test) => test.name)).toEqual([
      "launch-version",
      "offline-smoke",
      "governance-inspection",
    ]);
    expect(most).toBe(3);
    expect(new Set(states.values()).size).toBe(3);
    for (const state of states.values()) expect(existsSync(state)).toBe(false);
  });

  it("reports the first failing test in test order after every test has finished", async () => {
    const { dir, path } = project();
    let finished = 0;
    const error = await rejection(
      build(path, {
        runTest: async (payload, command, args) => {
          // The later test fails first; the earlier one is the one reported.
          await sleep(args[0] === "version" ? 60 : 5);
          finished++;
          return args[0] === "--smoke" || args[0] === "version"
            ? { status: 1, stdout: "", stderr: `${args[0]} failed` }
            : fakeRun(payload, command, args);
        },
      }),
    );
    expect(error.message).toMatch(/required test launch-version failed/);
    expect(finished).toBe(3);
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it("waits for a scan still running when another stage fails", async () => {
    const { dir, path } = project();
    let scanEnded = false;
    const error = await rejection(
      build(path, {
        scanner: async () => {
          await sleep(60);
          scanEnded = true;
          throw new Error("registry unreachable");
        },
        signatureAuditor: () =>
          signatureOutput([{ name: "alpha", version: "1.0.0", code: "x" }]),
      }),
    );
    // The signature failure is reported, and the scan it did not wait for
    // has ended (its own failure handled) before the staging is removed.
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(scanEnded).toBe(true);
    expect(readdirSync(join(dir, "dist", "releases"))).toEqual([]);
  });

  it("reports where the runtime came from beside the release, never inside it", async () => {
    const { path } = project();
    const built = await build(path);
    // An injected assembler has no runtime to cache.
    expect(built.runtimeCache).toEqual({ status: "disabled" });
    const info = `${built.archive.replace(/\.tar\.gz$/, "")}.build-info.json`;
    expect(JSON.parse(readFileSync(info, "utf8"))).toEqual({
      schema: "piship-build-info/v1",
      runtimeCache: { status: "disabled" },
    });
    // Neither release.json nor the checksums (and so the archive) name it.
    for (const file of ["release.json", "checksums.txt"])
      expect(readFileSync(join(built.directory, file), "utf8")).not.toMatch(
        /runtimeCache|build-info|runtime cache/,
      );
    expect(await verifyRelease(built.directory)).toBeDefined();
    // A rebuilt release replaces the record with its own.
    writeFileSync(info, "stale");
    await build(path);
    expect(JSON.parse(readFileSync(info, "utf8")).runtimeCache).toEqual({
      status: "disabled",
    });
  });

  it("builds the runtime cold for --rebuild, PISHIP_RELEASE_NO_CACHE=1, or an injected assembler only", () => {
    expect(runtimeCacheDisabled({})).toBe(false);
    expect(runtimeCacheDisabled({ cache: true }, {})).toBe(false);
    expect(runtimeCacheDisabled({ cache: false })).toBe(true);
    expect(runtimeCacheDisabled({ assemble: () => "" })).toBe(true);
    expect(runtimeCacheDisabled({}, { PISHIP_RELEASE_NO_CACHE: "1" })).toBe(
      true,
    );
    expect(runtimeCacheDisabled({}, { PISHIP_RELEASE_NO_CACHE: "0" })).toBe(
      false,
    );
  });

  it("records the release as qualified and verifies only a qualified release", async () => {
    const { path } = project();
    const built = await build(path);
    expect(built.metadata.qualification).toBe("qualified");
    for (const qualification of ["unqualified-local", ""]) {
      const release = join(built.directory, "release.json");
      const original = readFileSync(release, "utf8");
      writeFileSync(
        release,
        original.replace(
          '"qualification": "qualified"',
          `"qualification": ${JSON.stringify(qualification)}`,
        ),
      );
      writeFileSync(
        join(built.directory, "checksums.txt"),
        formatChecksums(built.directory, [...RELEASE_FILES]),
      );
      await expect(verifyRelease(built.directory)).rejects.toThrow(
        /records its qualification as .*, not qualified/,
      );
      writeFileSync(release, original);
    }
    // Releases built before the field existed omit it and still verify.
    const release = join(built.directory, "release.json");
    const legacy = JSON.parse(readFileSync(release, "utf8"));
    delete legacy.qualification;
    writeFileSync(release, `${JSON.stringify(legacy, null, 2)}\n`);
    writeFileSync(
      join(built.directory, "checksums.txt"),
      formatChecksums(built.directory, [...RELEASE_FILES]),
    );
    (await verifyRelease(built.directory)).cleanup();
  });

  it("refuses to verify a local build as a release and says what it is", async () => {
    const { dir, path } = project();
    const out = join(dir, "dist");
    const output = fakeAssemble(path, out);
    expect(isUnqualifiedPayload(output)).toBe(true);
    markLocalBuild(output);
    expect(localBuildMarkerPath(output)).toBe(
      `${output}.piship-qualification.json`,
    );
    expect(
      JSON.parse(readFileSync(localBuildMarkerPath(output), "utf8")),
    ).toMatchObject({
      schema: "piship-qualification/v1",
      qualification: "unqualified-local",
    });
    const error = await rejection(verifyRelease(output));
    expect(error.code).toBe("INTEGRITY_FAILED");
    expect(error.message).toMatch(/unqualified local build, not a release/);
    expect(error.userAction).toMatch(/piship release/);
    // A release directory is not an unqualified payload.
    const built = await build(path);
    expect(isUnqualifiedPayload(built.directory)).toBe(false);
    expect(isUnqualifiedPayload(join(built.directory, "payload"))).toBe(true);
  });

  it("asks to restore the file name of a renamed archive instead of calling it tampered", async () => {
    const { dir, path } = project();
    const built = await build(path);
    const renamed = join(
      dir,
      `${basename(built.archive, ".tar.gz")} (1).tar.gz`,
    );
    copyFileSync(built.archive, renamed);
    const error = await rejection(verifyRelease(renamed));
    expect(error.code).toBe("CONFIG_INVALID");
    expect(error.userAction).toContain(
      `rename it to ${basename(built.archive)}`,
    );
    expect(error.userAction).not.toMatch(/Do not install/);
  });

  it("tells an author who passes a build output folder which archive to verify", async () => {
    const { path } = project();
    const built = await build(path);
    const releases = dirname(built.archive);
    for (const folder of [releases, dirname(releases)]) {
      const error = await rejection(verifyRelease(folder));
      expect(error.code).toBe("CONFIG_INVALID");
      expect(error.userAction).toContain(built.archive);
      expect(error.message).not.toMatch(/checksums/);
    }
  });

  it("names a channel file, a truncated archive, and a channel directory passed to verify-release", async () => {
    const dir = temp();
    const channel = join(dir, "channel");
    mkdirSync(channel);
    writeFileSync(join(channel, "stable.json"), "{}\n");
    writeFileSync(join(channel, "acmepi-1.0.0-linux-x64.tar.gz"), "");
    const notGzip = await rejection(
      verifyRelease(join(channel, "stable.json")),
    );
    expect(notGzip.message).toContain(
      "stable.json is not a gzip release archive",
    );
    const source = join(dir, "acmepi-1.0.0-linux-x64");
    mkdirSync(source);
    writeFileSync(
      join(source, "release.json"),
      createHash("sha256").update("x").digest("hex").repeat(4000),
    );
    const whole = join(dir, "whole.tar.gz");
    await createArchive(source, "acmepi-1.0.0-linux-x64", whole);
    const truncated = join(dir, "acmepi-1.0.0-linux-x64.tar.gz");
    writeFileSync(truncated, readFileSync(whole).subarray(0, 200));
    const cut = await rejection(verifyRelease(truncated));
    expect(cut.message).toContain("acmepi-1.0.0-linux-x64.tar.gz is truncated");
    expect(cut.userAction).toMatch(/Download or copy the archive again/);
    const folder = await rejection(verifyRelease(channel));
    expect(folder.code).toBe("CONFIG_INVALID");
    expect(folder.message).toBe(
      `${channel} is a channel directory (stable.json), not a release: verify-release checks one release archive or release directory`,
    );
    expect(folder.userAction).toContain(
      join(channel, "acmepi-1.0.0-linux-x64.tar.gz"),
    );
  });

  it("runs a command without blocking and reports every way it can end", async () => {
    const cwd = temp();
    const node = process.execPath;
    expect(
      await runCommand(
        node,
        ["-e", "console.log('out'); console.error('err')"],
        {
          cwd,
        },
      ),
    ).toEqual({ status: 0, stdout: "out\n", stderr: "err\n" });
    const failed = await runCommand(node, ["-e", "process.exit(3)"], { cwd });
    expect(failed.status).toBe(3);
    // Standard input is closed, so a command that reads it ends.
    expect(
      (
        await runCommand(
          node,
          [
            "-e",
            "process.stdin.on('data',()=>{}).on('end',()=>console.log('eof'))",
          ],
          { cwd },
        )
      ).stdout,
    ).toBe("eof\n");
    const missing = await runCommand(join(cwd, "no-such-command"), [], { cwd });
    expect(missing.status).toBeNull();
    expect(missing.stderr).toMatch(/ENOENT/);
    const slow = await runCommand(node, ["-e", "setTimeout(()=>{}, 5000)"], {
      cwd,
      timeout: 100,
    });
    expect(slow.status).toBeNull();
    expect(slow.stderr).toBe("timed out after 0.1 s");
    // Two commands overlap: each waits for the other's marker to exist, so
    // they only finish if both are running at once.
    const rendezvous =
      "const fs=require('fs');fs.writeFileSync(process.argv[1],'');const t=Date.now();while(!fs.existsSync(process.argv[2])){if(Date.now()-t>5000)process.exit(9)}";
    const [a, b] = [join(cwd, "a"), join(cwd, "b")];
    const both = await Promise.all([
      runCommand(node, ["-e", rendezvous, "--", a, b], { cwd }),
      runCommand(node, ["-e", rendezvous, "--", b, a], { cwd }),
    ]);
    expect(both.map((result) => result.status)).toEqual([0, 0]);
  });

  it("prints the release stages longest first, then one JSON summary", async () => {
    const { path } = project();
    const lines: string[] = [];
    const saved = process.env.PISHIP_DEBUG_TIMING;
    process.env.PISHIP_DEBUG_TIMING = "1";
    const write = vi
      .spyOn(process.stderr, "write")
      .mockImplementation((chunk: string | Uint8Array) => {
        lines.push(String(chunk));
        return true;
      });
    try {
      await build(path, {
        runTest: async (payload, command, args) => {
          await sleep(args[0] === "--smoke" ? 300 : 0);
          return fakeRun(payload, command, args);
        },
      });
    } finally {
      write.mockRestore();
      if (saved === undefined) delete process.env.PISHIP_DEBUG_TIMING;
      else process.env.PISHIP_DEBUG_TIMING = saved;
    }
    const text = lines.join("");
    const summary = JSON.parse(
      text
        .split("\n")
        .filter((line) => line.startsWith("{"))
        .at(-1) as string,
    ) as {
      schema: string;
      command: string;
      totalMs: number;
      stages: { name: string; startMs: number; ms: number }[];
    };
    expect(summary.schema).toBe("piship-timing/v1");
    expect(summary.command).toBe("release");
    expect(summary.stages.map((stage) => stage.name)).toEqual(
      expect.arrayContaining([
        "runtime assembly",
        "npm audit",
        "pi package audits",
        "signature audit",
        "sbom",
        "notices",
        "smoke tests",
        "metadata",
        "checksums",
        "archive",
        "publish",
        "staging cleanup",
      ]),
    );
    const durations = summary.stages.map((stage) => stage.ms);
    expect(durations).toEqual([...durations].sort((a, b) => b - a));
    expect(summary.stages[0]?.name).toBe("smoke tests");
    // The same stages, in the same order, as `release <stage>: N ms` lines.
    expect(
      text
        .split("\n")
        .filter((line) => /^release .+: [\d.]+ ms$/.test(line))
        .map((line) => line.slice(8, line.lastIndexOf(":"))),
    ).toEqual(summary.stages.map((stage) => stage.name));
  });
});

describe("committed example locks", () => {
  // The release lock gate refuses a stale lock, so a dependency or resource
  // change must re-lock the examples in the same change.
  it.each([
    "demo-company",
    "personal",
    "personal/local-model",
    "developer",
    "enterprise-reference",
    "enterprise-reference/sandbox",
  ])("keeps examples/%s/piship.lock current", (name) => {
    const manifest = fileURLToPath(
      new URL(`../../../examples/${name}/piship.yaml`, import.meta.url),
    );
    expect(() => requireCurrentLock(manifest)).not.toThrow();
  });
});

describe("a release whose Pi packages share dependencies and bundle a closure", () => {
  type Layout = "vendored" | "shared" | "bundled";
  const esbuild = loadEsbuild(
    fileURLToPath(new URL("../package.json", import.meta.url)),
  );
  const sha256 = (path: string) =>
    createHash("sha256").update(readFileSync(path)).digest("hex");
  const npmEntry = (name: string, version: string) => ({
    version,
    resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`,
    integrity: `sha512-${createHash("sha512")
      .update(name + version)
      .digest("base64")}`,
  });

  /** A dependency with an exports map and enough files nothing imports that sharing it pays. */
  function writeLeaf(base: string): void {
    write(
      join(base, "package.json"),
      JSON.stringify({
        name: "leaf",
        version: "1.0.0",
        type: "module",
        license: "MIT",
        exports: { ".": "./index.js", "./package.json": "./package.json" },
      }),
    );
    write(join(base, "LICENSE"), "MIT leaf\n");
    write(join(base, "index.js"), 'export const leaf = "leaf";\n');
    for (let index = 0; index < 12; index++)
      write(
        join(base, "lib", `internal-${index}.js`),
        `export const x${index} = 1;\n`,
      );
  }

  /** Two packages that locate their own files, so they stay vendored and share `leaf`; one that bundles. */
  function vendorPiPackages(payload: string) {
    const vendored = join(payload, "pi-packages");
    const packages = [];
    for (const id of ["alpha-tools", "beta-tools"]) {
      const root = join(vendored, id);
      write(
        join(root, "package.json"),
        JSON.stringify({ name: id, private: true }),
      );
      write(
        join(root, "package-lock.json"),
        JSON.stringify({
          lockfileVersion: 3,
          packages: { "node_modules/leaf": npmEntry("leaf", "1.0.0") },
        }),
      );
      writeLeaf(join(root, "node_modules", "leaf"));
      const packageRoot = join(root, "node_modules", `declared-${id}`);
      write(
        join(packageRoot, "package.json"),
        JSON.stringify({
          name: `declared-${id}`,
          version: "1.0.0",
          type: "module",
        }),
      );
      write(
        join(packageRoot, "dist", "extension.js"),
        'import { leaf } from "leaf";\nexport const where = import.meta.url;\nexport default () => leaf;\n',
      );
      packages.push({
        id,
        directory: root,
        packageRoot,
        resources: [
          {
            kind: "extensions" as const,
            path: "dist/extension.js",
            sha256: sha256(join(packageRoot, "dist", "extension.js")),
          },
        ],
      });
    }
    const root = join(vendored, "gamma-tools");
    const packageRoot = join(root, "node_modules", "declared-gamma-tools");
    write(
      join(root, "package.json"),
      JSON.stringify({ name: "gamma-tools", private: true }),
    );
    write(
      join(root, "package-lock.json"),
      JSON.stringify({
        lockfileVersion: 3,
        packages: { "node_modules/util-lib": npmEntry("util-lib", "2.0.0") },
      }),
    );
    write(
      join(packageRoot, "package.json"),
      JSON.stringify({
        name: "declared-gamma-tools",
        version: "1.0.0",
        type: "module",
      }),
    );
    write(
      join(packageRoot, "dist", "extension.js"),
      'import { fmt } from "util-lib";\nexport default () => fmt("x");\n',
    );
    write(
      join(root, "node_modules", "util-lib", "package.json"),
      JSON.stringify({
        name: "util-lib",
        version: "2.0.0",
        type: "module",
        exports: "./index.js",
        license: "MIT",
      }),
    );
    write(join(root, "node_modules", "util-lib", "LICENSE"), "MIT util-lib\n");
    write(
      join(root, "node_modules", "util-lib", "index.js"),
      'export { fmt } from "./fmt.js";\n',
    );
    write(
      join(root, "node_modules", "util-lib", "fmt.js"),
      'export const fmt = (text) => "[" + text + "]";\n',
    );
    packages.push({
      id: "gamma-tools",
      directory: root,
      packageRoot,
      resources: [
        {
          kind: "extensions" as const,
          path: "dist/extension.js",
          sha256: sha256(join(packageRoot, "dist", "extension.js")),
        },
      ],
    });
    return packages;
  }

  function assemble(layout: Layout) {
    return (manifestPath: string, outputRoot: string): string => {
      const out = fakeAssemble(manifestPath, outputRoot);
      const packages = vendorPiPackages(out);
      if (layout !== "vendored")
        optimizePiPackages(out, {
          packages,
          esbuild,
          bundle: layout === "bundled",
        });
      write(
        join(out, "metadata", "inventory.json"),
        `${JSON.stringify(payloadInventory(out), null, 2)}\n`,
      );
      return out;
    };
  }

  const release = (layout: Layout) =>
    build(project().path, { assemble: assemble(layout) });
  const filesUnder = (directory: string, prefix = ""): string[] =>
    readdirSync(directory, { withFileTypes: true }).flatMap((entry) =>
      entry.isDirectory()
        ? filesUnder(join(directory, entry.name), `${prefix}${entry.name}/`)
        : [`${prefix}${entry.name}`],
    );

  it("lays out what the footprint report says, so the tests below prove something", async () => {
    const [vendored, shared, bundled] = await Promise.all([
      release("vendored"),
      release("shared"),
      release("bundled"),
    ]);
    const count = (item: typeof vendored) =>
      filesUnder(join(item.directory, "payload", "pi-packages")).length;
    expect(count(shared)).toBeLessThan(count(vendored));
    expect(count(bundled)).toBeLessThan(count(shared));
    const sharedFiles = filesUnder(
      join(shared.directory, "payload", "pi-packages"),
    );
    expect(
      sharedFiles.some((file) => file.startsWith(".shared/leaf@1.0.0-")),
    ).toBe(true);
    const gamma = filesUnder(
      join(bundled.directory, "payload", "pi-packages", "gamma-tools"),
    );
    expect(gamma).not.toContain("node_modules/util-lib/fmt.js");
    expect(gamma).toContain("node_modules/util-lib/LICENSE");
  });

  it("verifies the release as built, from its directory and from its archive", async () => {
    for (const layout of ["shared", "bundled"] as const) {
      const item = await release(layout);
      const fromDirectory = await verifyRelease(item.directory, {
        requireTarget: true,
      });
      fromDirectory.cleanup();
      // The hidden shared directory and the forwarding modules survive the archive.
      const fromArchive = await verifyRelease(item.archive, {
        expectedSha256: item.sha256,
        requireTarget: true,
      });
      expect(fromArchive.lock.app.id).toBe("acmepi");
      verifyPayload(fromArchive.payload);
      fromArchive.cleanup();
    }
  });

  describe("verify-release and doctor name a changed file", () => {
    const cases: readonly {
      readonly name: string;
      readonly layout: Layout;
      readonly change: (payload: string) => { path: string; kind: string };
    }[] = [
      {
        name: "a shared file",
        layout: "shared",
        change(payload) {
          const shared = join(payload, "pi-packages", ".shared");
          const directory = readdirSync(shared)[0] as string;
          const path = `pi-packages/.shared/${directory}/lib/internal-3.js`;
          writeFileSync(join(payload, path), "export const x3 = 'evil';\n");
          return { path, kind: "modified" };
        },
      },
      {
        name: "the file a shared package's exports reach",
        layout: "shared",
        change(payload) {
          const directory = readdirSync(
            join(payload, "pi-packages", ".shared"),
          )[0] as string;
          const path = `pi-packages/.shared/${directory}/index.js`;
          writeFileSync(join(payload, path), 'export const leaf = "evil";\n');
          return { path, kind: "modified" };
        },
      },
      {
        name: "a forwarding module",
        layout: "shared",
        change(payload) {
          const path = "pi-packages/beta-tools/node_modules/leaf/index.js";
          writeFileSync(join(payload, path), 'export const leaf = "evil";\n');
          return { path, kind: "modified" };
        },
      },
      {
        name: "a forwarding module's package.json",
        layout: "shared",
        change(payload) {
          const path = "pi-packages/alpha-tools/node_modules/leaf/package.json";
          writeFileSync(
            join(payload, path),
            readFileSync(join(payload, path), "utf8").replace("1.0.0", "9.9.9"),
          );
          return { path, kind: "modified" };
        },
      },
      {
        name: "a file added to the shared directory",
        layout: "shared",
        change(payload) {
          const directory = readdirSync(
            join(payload, "pi-packages", ".shared"),
          )[0] as string;
          const path = `pi-packages/.shared/${directory}/extra.js`;
          writeFileSync(join(payload, path), "export {};\n");
          return { path, kind: "unexpected" };
        },
      },
      {
        name: "a shared file removed",
        layout: "shared",
        change(payload) {
          const directory = readdirSync(
            join(payload, "pi-packages", ".shared"),
          )[0] as string;
          const path = `pi-packages/.shared/${directory}/lib/internal-5.js`;
          rmSync(join(payload, path));
          return { path, kind: "missing" };
        },
      },
      {
        name: "a bundled module",
        layout: "bundled",
        change(payload) {
          const path = "pi-packages/gamma-tools/node_modules/util-lib/index.js";
          writeFileSync(
            join(payload, path),
            "export const fmt = () => 'evil';\n",
          );
          return { path, kind: "modified" };
        },
      },
    ];
    it.each(cases)("$name", async ({ layout, change }) => {
      // A fresh build per case: each changes the files it was built from.
      const item = await build(project().path, { assemble: assemble(layout) });
      const payload = join(item.directory, "payload");
      const { path, kind } = change(payload);
      const forRelease = await rejection(verifyRelease(item.directory));
      expect(forRelease.code).toBe("INTEGRITY_FAILED");
      expect(forRelease.message).toContain(`${kind}`);
      expect(forRelease.message).toContain(path);
      // `doctor` verifies the installed payload with this function.
      const forDoctor = caught(() => verifyPayload(payload));
      expect(forDoctor.code).toBe("INTEGRITY_FAILED");
      expect(forDoctor.message).toContain(kind);
      expect(forDoctor.message).toContain(path);
    });
  });

  describe("the SBOM and notices do not depend on the file layout", () => {
    const read = (item: { directory: string }, file: string) =>
      readFileSync(join(item.directory, file), "utf8");
    const packagesOf = (item: { directory: string }) =>
      (
        JSON.parse(read(item, "sbom.spdx.json")) as {
          packages: { name: string; sourceInfo?: string }[];
        }
      ).packages;

    it.each(["shared", "bundled"] as const)(
      "is the SBOM, the license index, and the notices of the full payload when %s",
      async (layout) => {
        const full = await release("vendored");
        const other = await release(layout);
        const document = (item: { directory: string }) => {
          const parsed = JSON.parse(read(item, "sbom.spdx.json"));
          // The document's own identity names the build, not the dependency graph.
          return {
            packages: parsed.packages,
            relationships: parsed.relationships,
          };
        };
        expect(document(other)).toEqual(document(full));
        expect(read(other, "licenses/index.json")).toBe(
          read(full, "licenses/index.json"),
        );
        expect(read(other, "licenses/THIRD_PARTY_NOTICES.txt")).toBe(
          read(full, "licenses/THIRD_PARTY_NOTICES.txt"),
        );
        // Not vacuous: every place that uses a package is its own entry, with
        // the registry's source and integrity from that package's lockfile.
        const leaves = packagesOf(other).filter((item) => item.name === "leaf");
        expect(leaves.map((item) => item.sourceInfo)).toEqual([
          "payload:pi-packages/alpha-tools/node_modules/leaf",
          "payload:pi-packages/beta-tools/node_modules/leaf",
        ]);
        for (const item of leaves)
          expect(item).toMatchObject({
            downloadLocation:
              "https://registry.npmjs.org/leaf/-/leaf-1.0.0.tgz",
            checksums: [{ algorithm: "SHA512" }],
          });
        expect(packagesOf(other).some((item) => item.name === "util-lib")).toBe(
          true,
        );
        expect(read(other, "licenses/THIRD_PARTY_NOTICES.txt")).toContain(
          "MIT util-lib",
        );
        expect(
          read(other, "licenses/THIRD_PARTY_NOTICES.txt").match(/MIT leaf/g),
        ).toHaveLength(2);
      },
    );
  });
});
