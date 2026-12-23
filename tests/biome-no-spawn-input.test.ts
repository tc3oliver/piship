import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const RULE = "biome-no-spawn-input.grit";
const biome = join(
  dirname(
    createRequire(import.meta.url).resolve("@biomejs/biome/package.json"),
  ),
  "bin/biome",
);

describe(RULE, () => {
  it("flags input on a synchronous child outside test files", () => {
    const root = mkdtempSync(join(tmpdir(), "piship-grit-"));
    try {
      copyFileSync(
        fileURLToPath(new URL(`../${RULE}`, import.meta.url)),
        join(root, RULE),
      );
      writeFileSync(
        join(root, "biome.json"),
        JSON.stringify({
          plugins: [`./${RULE}`],
          linter: { rules: { preset: "none" } },
        }),
      );
      const flagged = [
        `spawnSync("a", [], { input: "x" });`,
        `spawnSync("a", [], { "input": "x" });`,
        `execFileSync("a", { input });`,
        `execSync("a", { ...(o ? { input: o } : {}) });`,
      ];
      const passed = [
        `spawnSync("a", [], { encoding: "utf8" });`,
        `spawnSync("a", ["input"], { inputs, "input-file": "x" });`,
      ];
      mkdirSync(join(root, "tests"));
      writeFileSync(join(root, "a.js"), [...flagged, ...passed].join("\n"));
      writeFileSync(join(root, "tests/b.js"), flagged.join("\n"));

      const { stdout, stderr } = spawnSync(
        process.execPath,
        [biome, "lint", "--reporter=github", "a.js", "tests/b.js"],
        { cwd: root, encoding: "utf8" },
      );
      const found = [
        ...`${stdout}${stderr}`.matchAll(/file=([^,]+),line=(\d+)/g),
      ]
        .map((match) => `${basename(match[1] ?? "")}:${match[2]}`)
        .sort();
      expect(found).toEqual(["a.js:1", "a.js:2", "a.js:3", "a.js:4"]);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
