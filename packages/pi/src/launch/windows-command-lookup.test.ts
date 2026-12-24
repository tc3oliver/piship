// PiShip replaces a lookup inside pi-code's dependencies on Windows. This runs
// it against the dependency tree the developer example locks, installed as
// `piship build` installs it, so a change of that structure fails here.
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, renameSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, expect, it } from "vitest";

const directory = mkdtempSync(join(tmpdir(), "piship-pi-code-"));
// A whole dependency tree: slow to remove on a loaded machine.
afterAll(() => rmSync(directory, { recursive: true, force: true }), 60_000);

it("is used when pi-code starts a server, through Pi's extension loader", () => {
  const root = join(directory, "pi-packages", "pi-code");
  cpSync(
    new URL(
      "../../../../examples/developer/piship.lock.d/packages/pi-code",
      import.meta.url,
    ),
    root,
    { recursive: true },
  );
  // The only part that may use the network: a tarball npm has not cached.
  // `shell`: npm is a `.cmd` file on Windows.
  const install = spawnSync(
    "npm ci --ignore-scripts --omit=peer --legacy-peer-deps --prefer-offline --no-audit --no-fund",
    { cwd: root, shell: true, encoding: "utf8", timeout: 150_000 },
  );
  expect(install.status, install.stderr).toBe(0);
  // A second copy, laid out as a git or local source is, under another id.
  const other = join(directory, "pi-packages", "tools");
  cpSync(join(root, "node_modules"), join(other, "node_modules"), {
    recursive: true,
  });
  renameSync(join(other, "node_modules/pi-code"), join(other, "package"));

  const command = "piship-check-server";
  const child = spawnSync(
    process.execPath,
    [
      fileURLToPath(
        new URL("./windows-command-lookup.check.mjs", import.meta.url),
      ),
      directory,
      join(directory, "project"),
      command,
    ],
    { encoding: "utf8", timeout: 60_000 },
  );
  expect(child.status, child.stderr).toBe(0);
  const result = JSON.parse(child.stdout.trim().split("\n").at(-1) as string);
  expect(result.errors).toEqual([]);
  expect(result.warnings).toEqual([
    expect.stringContaining(`command "${command}" was not found on PATH`),
  ]);
  expect(result.inherited).toHaveProperty(
    "NoDefaultCurrentDirectoryInExePath",
    "1",
  );
  expect(result.own).toBe("1");

  // A script is run through its shebang's interpreter, itself found on PATH.
  const tool = (name: string) => `${result.tools}\\${name}`.toLowerCase();
  // Lower case: the extension comes back in the case PATHEXT writes it.
  const run = (name: string) => String(result.runs[name]).toLowerCase();
  for (const name of ["greet", "tool.py"]) {
    expect(run(name)).toContain(tool("piship-interp.cmd"));
    expect(run(name)).toContain(tool(name));
  }
  expect(run("npx")).toContain(tool("npx.cmd"));
  expect(run("npx")).not.toContain("piship-interp");
  // Handed to cmd.exe by name, only when it can find that file alone.
  expect(run("plain")).toContain("plain");
  expect(run("plain")).not.toContain("piship-command-not-found");
  for (const name of ["only-here", "srv", "dead", "absent", "otherSkipped"])
    expect(run(name), name).toContain("piship-command-not-found");
  expect(run("multi")).toContain("multi.cmd");
  expect(run("multi")).not.toContain("multi.py");
  expect(run("other")).toContain(tool("piship-interp.cmd"));
  // An app execution alias: found, and started as a program.
  expect(result.alias.file.toLowerCase()).toContain(tool("store.exe"));
  expect(result.alias.command).toBe("store");
  const warning = (name: string) =>
    result.later.find((text: string) => text.includes(`"${name}"`));
  for (const name of ["only-here", "srv"]) {
    expect(warning(name)).toContain("relative or inside the project");
    expect(warning(name)).toContain("project");
    expect(warning(name)).not.toContain("not found on PATH");
  }
  expect(warning("absent")).toContain("was not found on PATH");
}, 180_000);
