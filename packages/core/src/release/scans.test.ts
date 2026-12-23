import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { workspacePackages } from "../runtime-dependencies.js";
import type { CommandResult } from "./metadata.js";
import {
  excerpt,
  npmRegistrySettings,
  withWorkspaceManifests,
} from "./scans.js";

/** Set to answer the next npm calls without running npm. */
const npm = vi.hoisted(() => ({ result: undefined as unknown }));
vi.mock("./shared.js", async (original) => {
  const actual = await original<typeof import("./shared.js")>();
  return {
    ...actual,
    runCommand: (...args: Parameters<typeof actual.runCommand>) =>
      npm.result
        ? Promise.resolve(npm.result as CommandResult)
        : actual.runCommand(...args),
  };
});

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});

/** A payload that carries the build input, as a release payload does. */
function payload(): string {
  const root = mkdtempSync(join(tmpdir(), "piship-scans-"));
  roots.push(root);
  const input = join(
    root,
    "node_modules",
    "@piship",
    "core",
    "dist",
    "build-input",
    "packages",
  );
  for (const name of workspacePackages) {
    mkdirSync(join(input, name), { recursive: true });
    writeFileSync(
      join(input, name, "package.json"),
      JSON.stringify({ name: `@piship/${name}` }),
    );
  }
  return root;
}

describe("the registry signature check's view of the payload", () => {
  it("has the workspace manifests while npm runs, because npm reaches the runtime packages only through them, and none afterwards", async () => {
    const root = payload();
    const seen = await withWorkspaceManifests(root, async () =>
      readdirSync(join(root, "packages")).sort(),
    );
    expect(seen).toEqual([...workspacePackages].sort());
    expect(existsSync(join(root, "packages"))).toBe(false);
  });

  it("copies each manifest as it is and removes them when npm fails", async () => {
    const root = payload();
    await expect(
      withWorkspaceManifests(root, async () => {
        const name = workspacePackages[0] as string;
        expect(
          JSON.parse(
            readFileSync(join(root, "packages", name, "package.json"), "utf8"),
          ),
        ).toEqual({ name: `@piship/${name}` });
        throw new Error("npm failed");
      }),
    ).rejects.toThrow("npm failed");
    expect(existsSync(join(root, "packages"))).toBe(false);
  });

  it("leaves a payload without a build input, and a packages directory it already has, alone", async () => {
    const bare = mkdtempSync(join(tmpdir(), "piship-scans-bare-"));
    roots.push(bare);
    await withWorkspaceManifests(bare, async () => {
      expect(existsSync(join(bare, "packages"))).toBe(false);
    });
    const root = payload();
    mkdirSync(join(root, "packages", "mine"), { recursive: true });
    await withWorkspaceManifests(root, async () => {
      expect(readdirSync(join(root, "packages"))).toEqual(["mine"]);
    });
    expect(readdirSync(join(root, "packages"))).toEqual(["mine"]);
  });
});

describe("the excerpt of npm's output in a gate message", () => {
  it("cuts long output in the middle, keeping the whole log path npm ends with", () => {
    const log = `/private/tmp/${"x".repeat(120)}/_logs/2026-11-16T00_00_00_000Z-debug-0.log`;
    const text = `npm warn audit request to https://registry.npmjs.org/-/npm/v1/security/advisories/bulk failed, reason: connect ETIMEDOUT\n${"npm verbose noise\n".repeat(40)}npm error A complete log of this run can be found in: ${log}\n`;
    const line = excerpt(text);
    expect(line).toMatch(/^npm warn audit request/);
    expect(line.endsWith(log)).toBe(true);
    expect(line).toContain(" ... ");
    expect(line.length).toBeLessThan(420);
    expect(excerpt("short\n output")).toBe("short output");
    expect(excerpt(" \n")).toBe("no output");
  });
});

describe("credentials in npm's words", () => {
  it.each([
    ['{"_auth": "FAKEjson"}', "FAKEjson"],
    ['{\\"_authToken\\": \\"FAKE escaped\\"}', "escaped"],
    ["npm_config__auth=FAKEenv", "FAKEenv"],
    ['//r.example/:_password="FAKE one two" next', "one two"],
    ["_auth='FAKE three four", "three four"],
    ["git+ssh://FAKEssh@git.example/repo.git", "FAKEssh"],
    ["socks5://FAKEsocks@proxy.example:1080", "FAKEsocks"],
    ["proxy FAKEuser:FAKEp@ss@proxy.example:8080 refused", "FAKE"],
    ["https_proxy=FAKEuser:FAKEpa=ss@10.0.0.1:3128", "FAKE"],
  ])("redacts %s", (text, secret) => {
    const line = excerpt(text);
    expect(line).toContain("[REDACTED]");
    expect(line).not.toContain(secret);
  });

  it("keeps the attestations URL and package specs readable", () => {
    const text =
      "https://registry.npmjs.org/-/npm/v1/attestations/@scope%2fa@1.0.0 alias@npm:@scope/b@2.0.0 a:b@1.0.0";
    expect(excerpt(text)).toBe(text);
  });

  // A quadratic pattern takes more than a minute on these; a linear one,
  // well under a second, so the timeout is far from both.
  it("reads long adversarial output in linear time", () => {
    for (const unit of ["http://", "a://?", "a:=", "a:b@", "_auth=", '_auth="'])
      expect(excerpt(unit.repeat(1_000_000 / unit.length)).length).toBeLessThan(
        420,
      );
  }, 30_000);
});

describe("npmRegistrySettings", () => {
  afterEach(() => {
    npm.result = undefined;
  });

  const listing = (...lines: string[]): CommandResult => ({
    status: 0,
    stdout: ['registry = "https://mirror.example/"', ...lines].join("\n"),
    stderr: "",
  });

  it.each(['@***:registry = "https://a.example/"', 'scope = "@***"'])(
    "cannot say when registry settings cannot be read %#",
    async (line) => {
      npm.result = listing(line);
      expect(await npmRegistrySettings(".")).toBeUndefined();
    },
  );

  it("marks a listing that npm did not finish as worth running again", async () => {
    npm.result = { status: null, stdout: "", stderr: "timed out after 300 s" };
    await expect(npmRegistrySettings(".")).rejects.toMatchObject({
      code: "UPDATE_FAILED",
      message: expect.stringContaining("timed out after 300 s"),
      retryable: true,
    });
  });

  it.each(["json=true", "workspaces=true"])(
    "lists the settings of real npm with %s",
    async (line) => {
      const root = mkdtempSync(join(tmpdir(), "piship-npm-config-"));
      roots.push(root);
      writeFileSync(join(root, "package.json"), '{"name":"app"}');
      writeFileSync(
        join(root, "npmrc"),
        `registry=https://mirror.example/\n${line}\n`,
      );
      writeFileSync(join(root, "globalrc"), "");
      vi.stubEnv("npm_config_userconfig", join(root, "npmrc"));
      vi.stubEnv("npm_config_globalconfig", join(root, "globalrc"));
      for (const name of ["registry", "json", "workspaces"])
        vi.stubEnv(`npm_config_${name}`, undefined);
      try {
        expect(await npmRegistrySettings(root)).toMatchObject({
          registry: "https://mirror.example",
        });
      } finally {
        vi.unstubAllEnvs();
      }
    },
    60_000,
  );

  it("reads each registry's origin from real npm, without credentials", async () => {
    const root = mkdtempSync(join(tmpdir(), "piship-npm-config-"));
    const uuid = "12345678-1234-1234-1234-123456789abc";
    try {
      writeFileSync(
        join(root, "package.json"),
        JSON.stringify({
          name: "app",
          publishConfig: { registry: "https://publish.example/" },
        }),
      );
      writeFileSync(
        join(root, "npmrc"),
        [
          "registry=https://someone:hunter2pass@mirror.example/npm/",
          `@a:registry=https://a.example/${uuid}/`,
          `@b:registry=https://${uuid}@b.example/`,
          `@c:registry=https://${uuid}.mirror.example/`,
          "@d:registry=https://tokenOnlyUser@mirror.example/",
          "scope=@a",
        ].join("\n"),
      );
      writeFileSync(join(root, "globalrc"), "");
      vi.stubEnv("npm_config_userconfig", join(root, "npmrc"));
      vi.stubEnv("npm_config_globalconfig", join(root, "globalrc"));
      vi.stubEnv("npm_config_registry", undefined);
      vi.stubEnv("npm_config_scope", undefined);
      const settings = await npmRegistrySettings(root);
      expect(settings).toMatchObject({
        registry: "https://mirror.example",
        "@a:registry": "https://a.example",
        "@b:registry": "https://b.example",
        "@c:registry": "https://***.mirror.example",
        "@d:registry": "https://mirror.example",
        scope: "@a",
      });
      expect(JSON.stringify(settings)).not.toMatch(
        /hunter2|tokenOnly|12345678/,
      );
    } finally {
      vi.unstubAllEnvs();
      rmSync(root, { recursive: true, force: true });
    }
  }, 60_000);
});
