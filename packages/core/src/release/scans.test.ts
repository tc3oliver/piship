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
import { afterEach, describe, expect, it } from "vitest";
import { workspacePackages } from "../runtime-dependencies.js";
import {
  evaluateSignatures,
  excerpt,
  npmSignatureAuditor,
  withWorkspaceManifests,
} from "./scans.js";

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

describe("the registry signature check's retry", () => {
  const output = (body: object, status = 1) => ({
    status,
    stdout: JSON.stringify(body),
    stderr: "",
  });
  const unreadable = output({
    error: {
      code: "FETCH_ERROR",
      summary:
        "invalid json response body at https://registry.npmjs.org/-/npm/v1/attestations/a@1.0.0 reason: Unexpected token 'O', \"OK \" is not valid JSON",
    },
  });
  const clean = output({ invalid: [], missing: [] }, 0);

  /** Run the auditor over `results` in turn; the last one repeats. */
  async function audit(...results: ReturnType<typeof output>[]) {
    const caches: (string | undefined)[] = [];
    const result = await npmSignatureAuditor("no-such-payload", {
      delays: [0, 0],
      run: async (_file, _args, options) => {
        caches.push(options.env?.npm_config_cache);
        return results[Math.min(caches.length, results.length) - 1] ?? clean;
      },
    });
    return { result, caches };
  }

  it("retries an unreadable attestations response with an empty cache", async () => {
    const { result, caches } = await audit(unreadable, clean);
    expect(evaluateSignatures(result).verdict).toBe("passed");
    expect(caches).toHaveLength(2);
    expect(caches[0]).toBeUndefined();
    expect(caches[1]).toContain("piship-npm-cache-");
    expect(existsSync(caches[1] as string)).toBe(false);
  });

  it("fails the gate after three unreadable responses", async () => {
    const { result, caches } = await audit(unreadable);
    expect(caches).toHaveLength(3);
    expect(new Set(caches).size).toBe(3);
    expect(() => evaluateSignatures(result)).toThrow(
      /Release gate signature: the registry's attestations response could not be read: FETCH_ERROR/,
    );
  });

  it.each([
    [
      "an invalid signature",
      output({
        invalid: [{ name: "a", version: "1.0.0", code: "EINTEGRITYSIGNATURE" }],
        missing: [],
      }),
    ],
    [
      "a missing signature",
      output({ invalid: [], missing: [{ name: "a", version: "1.0.0" }] }),
    ],
    [
      "a missing signing key",
      output({ error: { code: "EMISSINGSIGNATUREKEY", summary: "no key" } }),
    ],
    ["another error", output({ error: { code: "E503", summary: "busy" } })],
    [
      "unreadable keys",
      output({
        error: {
          code: "FETCH_ERROR",
          summary:
            "invalid json response body at https://registry.npmjs.org/-/npm/v1/keys reason: x",
        },
      }),
    ],
  ])("does not retry %s", async (_label, first) => {
    const { result, caches } = await audit(first, clean);
    expect(caches).toHaveLength(1);
    expect(result).toBe(first);
  });
});
