import { spawn } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { reclaimOsTemporaries } from "./temporary-directories.js";

const root = realpathSync(mkdtempSync(join(tmpdir(), "piship-interrupted-")));
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

// The built module: a separate process has to be the one interrupted.
const module = new URL("../dist/spawn-input.js", import.meta.url).href;

/** Interrupt a process while its `spawnSyncFileInput` child is running. */
async function interrupted(signal: NodeJS.Signals): Promise<void> {
  mkdirSync(root, { recursive: true });
  const pidFile = join(root, `${signal}.pid`);
  const child = `require("node:fs").writeFileSync(${JSON.stringify(pidFile)}, String(process.pid) + "\\n"); setInterval(() => {}, 1000);`;
  const script = `const { spawnSyncFileInput } = await import(${JSON.stringify(module)});
spawnSyncFileInput(process.execPath, ["-e", ${JSON.stringify(child)}], "input", { encoding: "utf8" });`;
  const parent = spawn(
    process.execPath,
    ["--input-type=module", "-e", script],
    {
      env: { ...process.env, TMPDIR: root, TEMP: root, TMP: root },
      stdio: "ignore",
    },
  );
  const exited = new Promise((resolve) => parent.on("exit", resolve));
  await vi.waitFor(
    () => expect(readFileSync(pidFile, "utf8")).toContain("\n"),
    { timeout: 30_000 },
  );
  parent.kill(signal);
  await exited;
  // On POSIX the blocked child outlives its parent and is this test's to stop;
  // on Windows it usually ends with the parent.
  try {
    process.kill(Number(readFileSync(pidFile, "utf8")), "SIGKILL");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error;
  }
  rmSync(pidFile);
}

describe("an interrupted spawnSyncFileInput", () => {
  it.each(["SIGINT", "SIGTERM", "SIGKILL"] as const)(
    "leaves a directory the next sweep removes (%s)",
    async (signal) => {
      await interrupted(signal);
      const left = readdirSync(root);
      expect(left).toHaveLength(1);
      expect(left[0]).toMatch(/^piship-stdin-/);
      vi.stubEnv("TMPDIR", root);
      vi.stubEnv("TEMP", root);
      vi.stubEnv("TMP", root);
      // On Windows the dying child can hold the input open a moment longer;
      // a directory the sweep cannot remove stays for the next one.
      await vi.waitFor(
        () => {
          reclaimOsTemporaries();
          // Empty, so a directory renamed for removal and left behind fails too.
          expect(readdirSync(root)).toEqual([]);
        },
        { timeout: 20_000, interval: 250 },
      );
    },
    60_000,
  );
});
