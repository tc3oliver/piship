import { describe, expect, it, vi } from "vitest";
import { runCli } from "./index.js";

const verdict = vi.hoisted(() => ({ value: "unavailable" }));

vi.mock("@piship/core", async (original) => {
  const built = () => ({
    name: "x",
    archive: "x.tar.gz",
    sha256: "0",
    runtimeCache: { status: "disabled" },
    metadata: {
      channel: "stable",
      tests: [],
      sbom: { packages: 1 },
      signatures: { verdict: verdict.value },
    },
  });
  return {
    ...(await original<object>()),
    buildRelease: built,
    buildRuntimeRelease: built,
    readManifest: () => ({}),
    certifiedPiWarnings: () => [],
  };
});

describe.each([["release", "piship.yaml"], ["runtime-release"]])(
  "%s output about registry signatures",
  (...args) => {
    async function run(value: string) {
      verdict.value = value;
      let stdout = "";
      let stderr = "";
      await runCli(args, {
        stdout: (message) => {
          stdout += message;
        },
        stderr: (message) => {
          stderr += message;
        },
      });
      return { stdout, stderr };
    }

    it("warns that signatures were not verified", async () => {
      const result = await run("unavailable");
      expect(result.stderr).toContain("package signatures were NOT verified");
      expect(result.stdout).not.toContain("registry signatures");
    });

    it("lists them as qualified when they were checked", async () => {
      const result = await run("passed");
      expect(result.stderr).not.toContain("NOT verified");
      expect(result.stdout).toContain("registry signatures");
    });
  },
);
