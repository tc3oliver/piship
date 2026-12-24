import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import { workspacePackages } from "../runtime-dependencies.js";
import type { CommandResult } from "./metadata.js";
import {
  evaluateSignatures,
  excerpt,
  HTTP_LOG_FLAGS,
  httpFetches,
  npmAuditScanner,
  npmRegistrySettings,
  npmSignatureAuditor,
  signatureWarning,
  withWorkspaceManifests,
} from "./scans.js";
import { runCommand } from "./shared.js";

/** Set to answer the next npm calls without running npm. */
const npm = vi.hoisted(() => ({ result: undefined as unknown }));
vi.mock("./shared.js", async (original) => {
  const actual = await original<typeof import("./shared.js")>();
  return {
    ...actual,
    runCommand: (...args: Parameters<typeof actual.runCommand>) => {
      const answer = npm.result;
      if (!answer) return actual.runCommand(...args);
      return Promise.resolve(
        (typeof answer === "function"
          ? answer(args[1])
          : answer) as CommandResult,
      );
    },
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
    ["proxy FAKEuser:FAKEpw@10.0.0.1 refused", "FAKE"],
    ["proxy FAKEuser:FAKEpw@[::1]:8080 refused", "FAKE"],
    ["proxy FAKEuser:FAKEpw@[fe80::1]", "FAKE"],
    ["npm.proxy=FAKEuser:FAKEpw@host:80", "FAKE"],
    ['_auth="FAKEab"FAKErest next', "FAKE"],
    ['_auth="FAKEab\\"FAKErest" next', "FAKE"],
    ["_password:x@1.2.3.4!FAKEtok", "FAKE"],
    ["_authToken:ab@[::1]FAKEtok", "FAKE"],
  ])("redacts %s", (text, secret) => {
    const line = excerpt(text);
    expect(line).toContain("[REDACTED]");
    expect(line).not.toContain(secret);
  });

  it("keeps the fields that follow a quoted value in JSON", () => {
    expect(excerpt('{"_auth":"FAKE","next":"keep"}')).toBe(
      '{"_auth":[REDACTED],"next":"keep"}',
    );
  });

  it("keeps the attestations URL and package specs readable", () => {
    const text =
      "https://registry.npmjs.org/-/npm/v1/attestations/@scope%2fa@1.0.0 https://r.example/@scope/a/-/a-1.0.0.tgz alias@npm:@scope/b@2.0.0 a:b@1.0.0 a:b@1.2.3-rc.1";
    expect(excerpt(text)).toBe(text);
  });

  // A quadratic pattern takes more than a minute on these; a linear one,
  // well under a second, so the timeout is far from both.
  it("reads long adversarial output in linear time", () => {
    for (const unit of [
      "http://",
      "a://?",
      "a:=",
      "a:b@",
      "a:b@[",
      "a.=",
      "_auth=",
      '_auth="',
      '_auth=""',
    ])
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

describe("the packages the signature check did not confirm", () => {
  const MIRROR = "https://mirror.example/npm";
  const OFFICIAL = "https://registry.npmjs.org";
  const keys = (registry: string, status = 200) =>
    `npm http fetch GET ${status} ${registry}/-/npm/v1/keys 5ms (cache skip)`;
  const cached = (registry: string) =>
    `npm http cache ${registry}/-/npm/v1/keys 5ms (cache hit)`;
  const PACKAGES: Record<string, object> = {
    "node_modules/alpha": { version: "1.0.0" },
    "node_modules/@m/gamma": { version: "2.0.0" },
    "node_modules/alias": { name: "@m/real", version: "3.0.0" },
    "node_modules/devonly": { version: "1.0.0", dev: true },
    "node_modules/linked": { link: true },
  };

  afterEach(() => {
    npm.result = undefined;
  });

  /** Run the auditor over a lock, with npm answering as given. */
  async function audit(
    settings: readonly string[],
    log: readonly string[],
    extra: Record<string, object> = {},
  ) {
    const root = mkdtempSync(join(tmpdir(), "piship-unverified-"));
    roots.push(root);
    const packages = { ...PACKAGES, ...extra };
    for (const path of Object.keys(PACKAGES)) {
      mkdirSync(join(root, path), { recursive: true });
      writeFileSync(join(root, path, "package.json"), "{}");
    }
    writeFileSync(
      join(root, "package-lock.json"),
      JSON.stringify({ packages }),
    );
    npm.result = (args: readonly string[]) =>
      args.join(" ").includes("config list")
        ? { status: 0, stdout: settings.join("\n"), stderr: "" }
        : {
            status: 0,
            stdout: '{"invalid":[],"missing":[]}',
            stderr: log.join("\n"),
          };
    const result = await npmSignatureAuditor(root);
    const report = evaluateSignatures(result, root);
    expect(report.verdict).toBe("passed");
    expect(result.stderr).not.toContain("npm http");
    return report;
  }
  const mirrored = [
    `registry = "${OFFICIAL}/"`,
    `@m:registry = "https://user:***@mirror.example/npm/"`,
  ];

  it("lists the packages of a registry without keys, by their real names", async () => {
    const report = await audit(mirrored, [keys(MIRROR, 404)]);
    expect(report.reason).toBe(
      "signature verification was not confirmed for 2 packages: @m/gamma@2.0.0, @m/real@3.0.0",
    );
    expect(signatureWarning(report)).toContain("@m/gamma@2.0.0");
  });

  it.each([
    ["keys were offered", [keys(MIRROR)]],
    ["keys came from the cache", [cached(MIRROR)]],
  ])("records nothing more when %s", async (_label, log) => {
    expect(await audit(mirrored, log)).not.toHaveProperty("reason");
  });

  it("records nothing more for an all-official install, which asks for no keys", async () => {
    expect(await audit([`registry = "${OFFICIAL}/"`], [])).not.toHaveProperty(
      "reason",
    );
  });

  it.each([
    ["no log", []],
    ["a log in another form", [`npm http GET 200 ${MIRROR}/-/npm/v1/keys`]],
    ["keys of another path on the host", [keys("https://mirror.example/x")]],
    ["one refusal among the answers", [keys(MIRROR), keys(MIRROR, 404)]],
    ["a refusal beside a cached answer", [cached(MIRROR), keys(MIRROR, 404)]],
    ["a redirected request for keys", [keys("https://elsewhere.example")]],
  ])("warns on %s", async (_label, log) => {
    expect((await audit(mirrored, log)).reason).toContain("@m/gamma@2.0.0");
  });

  it("matches a registry configured with more than one trailing slash", async () => {
    const report = await audit(
      [`registry = "${OFFICIAL}/"`, `@m:registry = "${MIRROR}//"`],
      [keys(`${MIRROR}/`)],
    );
    expect(report).not.toHaveProperty("reason");
  });

  it("asks the configured registry even where the lock's URL is official", async () => {
    const report = await audit(
      [`registry = "${MIRROR}/"`, 'replace-registry-host = "never"'],
      [keys(MIRROR, 404)],
      {
        "node_modules/alpha": {
          version: "1.0.0",
          resolved: `${OFFICIAL}/alpha/-/alpha-1.0.0.tgz`,
        },
      },
    );
    expect(report.reason).toContain("alpha@1.0.0");
  });

  it("leaves out a package the lock has and the payload does not", async () => {
    const report = await audit(mirrored, [keys(MIRROR, 404)], {
      "node_modules/@m/other-platform": { version: "1.0.0", optional: true },
    });
    expect(report.reason).not.toContain("other-platform");
  });

  it("warns, and does not abort, when the settings cannot be read", async () => {
    const report = await audit(['scope = "@***"'], []);
    expect(report.reason).toBe(
      "signature verification was not confirmed for some packages: the registry configuration could not be read",
    );
  });

  it("shortens a long list in the warning and keeps all of it in the record", async () => {
    const names = Array.from({ length: 30 }, (_, i) => `p${i + 10}@1.0.0`);
    const report = {
      tool: "t",
      verdict: "passed" as const,
      missing: [],
      reason: `signature verification was not confirmed for 30 packages: ${names.join(", ")}`,
    };
    const warning = signatureWarning(report);
    expect(warning).toContain("p19@1.0.0 and 20 more");
    expect(warning).not.toContain("p20@1.0.0");
  });
});

/** `npm <args>` as `runCommand` runs it on this platform. */
const npmCommand = (args: readonly string[]): [string, string[]] =>
  process.platform === "win32"
    ? ["cmd.exe", ["/d", "/s", "/c", "npm", ...args]]
    : ["npm", [...args]];

// The classification above reads npm's http log. This fails when a real npm
// no longer writes it that way; it needs no network beyond this machine.
describe("npm's http log", () => {
  it("is read from real npm, whatever .npmrc says", async () => {
    const server = createServer((_request, response) => response.end("{}"));
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/npm`;
    const root = mkdtempSync(join(tmpdir(), "piship-npm-log-"));
    roots.push(root);
    writeFileSync(join(root, "package.json"), '{"name":"app"}');
    writeFileSync(
      join(root, "npmrc"),
      `registry=${url}/\nloglevel=silent\nheading=other\ncolor=always\n`,
    );
    writeFileSync(join(root, "globalrc"), "");
    vi.stubEnv("npm_config_userconfig", join(root, "npmrc"));
    vi.stubEnv("npm_config_globalconfig", join(root, "globalrc"));
    vi.stubEnv("npm_config_cache", join(root, "cache"));
    for (const name of ["registry", "loglevel", "heading", "color"])
      vi.stubEnv(`npm_config_${name}`, undefined);
    try {
      const args = ["ping", ...HTTP_LOG_FLAGS.split(" ")];
      const invocation =
        process.platform === "win32"
          ? { file: "cmd.exe", args: ["/d", "/s", "/c", "npm", ...args] }
          : { file: "npm", args };
      const result = await runCommand(invocation.file, invocation.args, {
        cwd: root,
      });
      // npm may fetch more, such as for its update notice.
      expect(
        [...(httpFetches(result.stderr).get(`${url}/-/ping`) ?? [])],
        result.stderr,
      ).toEqual([200]);
    } finally {
      vi.unstubAllEnvs();
      server.close();
    }
  }, 60_000);
});

describe("npm's http log for an answer from its cache", () => {
  it("is read from real npm", async () => {
    const root = mkdtempSync(join(tmpdir(), "piship-npm-cached-"));
    roots.push(root);
    writeFileSync(
      join(root, "package.json"),
      '{"name":"pkg","version":"1.0.0"}',
    );
    // `npm cache add` of a tarball is a request npm caches and logs, and
    // needs no network. The tarball's path is shaped like a keys request.
    const packed = await runCommand(...npmCommand(["pack", "--silent"]), {
      cwd: root,
    });
    const tarball = readFileSync(join(root, packed.stdout.trim()));
    let requests = 0;
    const server = createServer((_request, response) => {
      requests += 1;
      response.writeHead(200, { "cache-control": "max-age=300" });
      response.end(tarball);
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const registry = `http://127.0.0.1:${(server.address() as AddressInfo).port}/npm`;
    const url = `${registry}/-/npm/v1/keys`;
    writeFileSync(join(root, "npmrc"), `registry=${registry}/\n`);
    writeFileSync(join(root, "globalrc"), "");
    vi.stubEnv("npm_config_userconfig", join(root, "npmrc"));
    vi.stubEnv("npm_config_globalconfig", join(root, "globalrc"));
    vi.stubEnv("npm_config_cache", join(root, "cache"));
    for (const name of ["registry", "offline", "prefer_online"])
      vi.stubEnv(`npm_config_${name}`, undefined);
    try {
      const add = () =>
        runCommand(
          ...npmCommand(["cache", "add", url, ...HTTP_LOG_FLAGS.split(" ")]),
          { cwd: root },
        );
      await add();
      const before = requests;
      const second = await add();
      expect(requests, second.stderr).toBe(before);
      expect(second.stderr).toContain(`npm http cache ${url}`);
      expect([...(httpFetches(second.stderr).get(url) ?? [])]).toEqual([200]);
    } finally {
      vi.unstubAllEnvs();
      server.close();
    }
  }, 120_000);
});

describe("the release checks over an optional dependency", () => {
  /**
   * A project locking and installing `a` and the optional `opt`, a registry
   * that reports `opt` as critical and logs what npm asks, and `setting`
   * applied to npm's config.
   */
  async function optionalProject(
    setting: string,
    run: (root: string, asked: string[]) => Promise<void>,
  ) {
    const asked: string[] = [];
    const server = createServer((request, response) => {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => {
        let body = Buffer.concat(chunks);
        if (request.headers["content-encoding"] === "gzip")
          body = gunzipSync(body);
        if (request.url?.endsWith("/-/npm/v1/security/advisories/bulk")) {
          const names = Object.keys(JSON.parse(body.toString() || "{}"));
          asked.push(...names);
          response.writeHead(200, { "content-type": "application/json" });
          response.end(
            JSON.stringify(
              names.includes("opt")
                ? {
                    opt: [
                      {
                        id: 1,
                        url: "https://example.invalid/advisories/1",
                        title: "opt is unsafe",
                        severity: "critical",
                        vulnerable_versions: "<2.0.0",
                        cwe: [],
                        cvss: { score: 9.8, vectorString: null },
                      },
                    ],
                  }
                : {},
            ),
          );
          return;
        }
        asked.push(`GET ${request.url}`);
        response.writeHead(404, { "content-type": "application/json" });
        response.end("{}");
      });
    });
    await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
    const registry = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
    const root = mkdtempSync(join(tmpdir(), "piship-optional-"));
    roots.push(root);
    const manifest = {
      name: "x",
      version: "1.0.0",
      dependencies: { a: "1.0.0" },
      optionalDependencies: { opt: "1.0.0" },
    };
    writeFileSync(join(root, "package.json"), JSON.stringify(manifest));
    writeFileSync(
      join(root, "package-lock.json"),
      JSON.stringify({
        ...manifest,
        lockfileVersion: 3,
        requires: true,
        packages: {
          "": manifest,
          "node_modules/a": { version: "1.0.0" },
          "node_modules/opt": { version: "1.0.0", optional: true },
        },
      }),
    );
    for (const name of ["a", "opt"]) {
      mkdirSync(join(root, "node_modules", name), { recursive: true });
      writeFileSync(
        join(root, "node_modules", name, "package.json"),
        JSON.stringify({ name, version: "1.0.0" }),
      );
    }
    writeFileSync(
      join(root, ".npmrc"),
      `registry=${registry}\n${setting.startsWith("npm_config_") ? "" : `${setting}\n`}`,
    );
    writeFileSync(join(root, "userrc"), "");
    writeFileSync(join(root, "globalrc"), "");
    vi.stubEnv("npm_config_userconfig", join(root, "userrc"));
    vi.stubEnv("npm_config_globalconfig", join(root, "globalrc"));
    vi.stubEnv("npm_config_cache", join(root, "cache"));
    for (const name of ["registry", "optional", "omit", "include", "offline"])
      vi.stubEnv(`npm_config_${name}`, undefined);
    if (setting.startsWith("npm_config_")) {
      const [name, value] = setting.split("=");
      vi.stubEnv(name as string, value);
    }
    try {
      await run(root, asked);
    } finally {
      vi.unstubAllEnvs();
      server.close();
    }
  }

  const SETTINGS = [
    "optional=false",
    "npm_config_optional=false",
    "omit=optional",
    "optional=false\nomit=optional",
  ];

  it.each(SETTINGS)(
    "the vulnerability scan still reports an optional package under %j",
    async (setting) => {
      await optionalProject(setting, async (root, asked) => {
        const report = (await npmAuditScanner(root)) as {
          vulnerabilities: Record<string, unknown>;
        };
        expect(asked).toContain("opt");
        expect(Object.keys(report.vulnerabilities)).toContain("opt");
      });
    },
    60_000,
  );

  it.each(SETTINGS)(
    "the signature check still reads an optional package under %j",
    async (setting) => {
      await optionalProject(setting, async (root, asked) => {
        await npmSignatureAuditor(root);
        expect(asked).toContain("GET /opt");
      });
    },
    60_000,
  );
});
