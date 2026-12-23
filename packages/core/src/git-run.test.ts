import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { resolveGit, runGit } from "./git-run.js";

describe("resolveGit", () => {
  it("resolves git to an absolute PATH entry on Windows, ignoring relative entries", () => {
    const root = mkdtempSync(join(tmpdir(), "piship-git-"));
    try {
      const bin = join(root, "bin");
      mkdirSync(bin);
      writeFileSync(join(bin, "git.exe"), "");
      writeFileSync(join(bin, "git.cmd"), "");
      const env = { PATH: ["", ".", bin].join(delimiter) };
      expect(resolveGit(env, "win32")).toBe(join(bin, "git.exe"));
      // A relative PATH entry (cwd) is never searched, and git.cmd is ignored.
      expect(() => resolveGit({ PATH: "." }, "win32")).toThrow(/not found/);
      writeFileSync(join(root, "git.cmd"), "");
      expect(() => resolveGit({ PATH: root }, "win32")).toThrow(/not found/);
      // Windows PATH entries may be quoted.
      expect(resolveGit({ PATH: `"${bin}"` }, "win32")).toBe(
        join(bin, "git.exe"),
      );
      expect(resolveGit(env, "linux")).toBe("git");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("runGit with input", () => {
  it("hands git a file, applies a large patch, and reports git's own error", async () => {
    const root = mkdtempSync(join(tmpdir(), "piship-git-"));
    const temporaries = join(root, "tmp");
    mkdirSync(temporaries);
    vi.stubEnv("TMPDIR", temporaries);
    vi.stubEnv("TEMP", temporaries);
    vi.stubEnv("TMP", temporaries);
    try {
      execFileSync("git", ["init", "-q", root]);
      // Git for Windows defaults to CRLF in the worktree.
      execFileSync("git", ["-C", root, "config", "core.autocrlf", "false"]);
      // An alias's shell inherits git's stdin.
      const probe = await runGit(
        root,
        [
          "-c",
          `alias.probe=!node -e "process.stdout.write(String(require('fs').fstatSync(0).isFile()))"`,
          "probe",
        ],
        Buffer.from("x"),
      );
      expect(probe.stdout.toString()).toBe("true");

      const body = "line of a large file\n".repeat(100_000);
      const patch = Buffer.from(
        `diff --git a/big.txt b/big.txt\nnew file mode 100644\n--- /dev/null\n+++ b/big.txt\n@@ -0,0 +1,100000 @@\n${body.replace(/^(?=.)/gm, "+")}`,
      );
      expect(await runGit(root, ["apply", "-"], patch)).toMatchObject({
        code: 0,
        stderr: "",
      });
      expect(readFileSync(join(root, "big.txt"), "utf8")).toBe(body);

      const corrupt = Buffer.from("diff --git a/x b/x\n@@ nonsense\n");
      let piped = "";
      try {
        execFileSync("git", ["apply", "-"], {
          cwd: root,
          input: corrupt,
          stdio: "pipe",
        });
      } catch (error) {
        piped = String((error as { stderr: Buffer }).stderr);
      }
      const failed = await runGit(root, ["apply", "-"], corrupt);
      expect(failed.code).not.toBe(0);
      expect(failed.stderr).toBe(piped);
      expect(readdirSync(temporaries)).toEqual([]);
    } finally {
      vi.unstubAllEnvs();
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("runGit without input", () => {
  // An open stdin leaves whatever git starts (a signing prompt) waiting.
  it("closes git's stdin", async () => {
    const result = await runGit(tmpdir(), ["-c", "alias.p=!cat", "p"]);
    expect(result).toMatchObject({ code: 0, stderr: "" });
  }, 30_000);
});
