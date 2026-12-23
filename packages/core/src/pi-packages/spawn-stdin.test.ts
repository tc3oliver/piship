import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { pretranspileClosures } from "./closure.js";
import { loadEsbuild } from "./module-scan.js";

// The hang itself is a race in macOS that shows about once in a hundred runs,
// so this pins what removes it: no build child is fed through a pipe or socket.
const root = realpathSync(mkdtempSync(join(tmpdir(), "piship-spawn-stdin-")));
afterEach(() => {
  vi.unstubAllEnvs();
  rmSync(root, { recursive: true, force: true });
});

describe("the stdin of a build's child processes", () => {
  it("is a regular file", () => {
    const extension = join(root, "node_modules/ext");
    mkdirSync(extension, { recursive: true });
    writeFileSync(join(root, "package.json"), '{"name":"fixture"}');
    writeFileSync(
      join(extension, "package.json"),
      '{"name":"ext","type":"module"}',
    );
    writeFileSync(
      join(extension, "main.ts"),
      'import { one } from "./other.js";\nexport default () => one;\n',
    );
    writeFileSync(
      join(extension, "other.ts"),
      "export const one: number = 1;\n",
    );
    const log = join(root, "stdin.log");
    const probe = join(root, "probe.cjs");
    writeFileSync(
      probe,
      `const fs = require("node:fs"); fs.appendFileSync(${JSON.stringify(log)}, fs.fstatSync(0).isFile() ? "file\\n" : "stream\\n");`,
    );
    const esbuild = loadEsbuild(
      fileURLToPath(new URL("../../package.json", import.meta.url)),
    );
    vi.stubEnv(
      "NODE_OPTIONS",
      `--require ${JSON.stringify(probe.replaceAll("\\", "/"))}`,
    );

    pretranspileClosures(
      [
        {
          id: "ext",
          root,
          packagePath: "node_modules/ext",
          resources: [{ kind: "extensions", path: "main.ts", sha256: "" }],
          esbuild,
        },
      ],
      esbuild,
    );

    // Two esbuild processes (the graph, the outputs) and the check of them.
    expect(readFileSync(log, "utf8")).toBe("file\nfile\nfile\n");
  });
});
