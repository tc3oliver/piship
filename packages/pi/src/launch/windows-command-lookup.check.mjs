// Runs in its own process: installs PiShip's Windows command lookup over a
// real pi-code tree, then has Pi's extension loader load an extension that
// starts a server through pi-code's own `connect`. Prints one JSON line.
import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { join, win32 } from "node:path";

const [distribution, workspace, command] = process.argv.slice(2);
const root = join(distribution, "pi-packages", "pi-code");

// The SDK each copy of pi-code resolves: `pi-code` installed from npm, and
// `tools`, laid out as a git or local source is.
const sdks = [
  join(root, "node_modules/pi-code"),
  join(distribution, "pi-packages/tools/package"),
].map((copy) =>
  createRequire(
    createRequire(join(copy, "package.json")).resolve(
      "@modelcontextprotocol/sdk/client/stdio.js",
    ),
  ),
);
const [sdk, other] = sdks;
const windows = process.platform === "win32";
if (!windows) {
  // cross-spawn picks its Windows branch when it loads.
  const real = process.platform;
  Object.defineProperty(process, "platform", { value: "win32" });
  for (const load of sdks) load("cross-spawn");
  Object.defineProperty(process, "platform", { value: real });
  process.env.SystemRoot = "D:\\Win";
}

const { installWindowsCommandLookup } = await import(
  new URL("../../dist/launch/windows-commands.js", import.meta.url).href
);
const warnings = [];
await installWindowsCommandLookup({
  distributionDir: distribution,
  packages: [{ id: "pi-code" }, { id: "tools" }],
  workspace,
  warn: (message) => warnings.push(message),
  platform: "win32",
});

const extension = join(root, "piship-lookup-check.ts");
writeFileSync(
  extension,
  `import { getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { connect } from "./node_modules/pi-code/extensions/mcp/transport.ts";
export default async function () {
  await connect("check", { command: ${JSON.stringify(command)} }).catch(() => {});
  (globalThis as any).pishipCheck = getDefaultEnvironment();
}
`,
);
const { DefaultResourceLoader, SettingsManager } = await import(
  "@earendil-works/pi-coding-agent"
);
const loader = new DefaultResourceLoader({
  cwd: distribution,
  agentDir: join(distribution, "agent"),
  settingsManager: SettingsManager.inMemory({}),
  additionalExtensionPaths: [extension],
  noExtensions: true,
  noSkills: true,
  noPromptTemplates: true,
  noThemes: true,
  noContextFiles: true,
});
await loader.reload();
const connectWarnings = warnings.splice(0);

// What cross-spawn would run for scripts and programs on PATH. Elsewhere than
// Windows, `C:\\tools\\name` is a file name in the server's directory.
const tools = windows ? join(distribution, "tools") : "C:\\tools";
mkdirSync(windows ? tools : workspace, { recursive: true });
mkdirSync(workspace, { recursive: true });
const onPath = (name) =>
  windows ? join(tools, name) : join(workspace, `${tools}\\${name}`);
// A file the relative PATH entry `.` reaches.
const inProject = (name) =>
  windows
    ? join(workspace, name)
    : join(
        workspace,
        win32.join(win32.resolve(realpathSync(workspace), "."), name),
      );
const script = "#!/usr/bin/env piship-interp\n";
for (const name of ["greet", "tool.py", "npx"])
  writeFileSync(onPath(name), script);
for (const name of ["npx.cmd", "piship-interp.cmd", "plain.js", "srv.js"])
  writeFileSync(onPath(name), "");
writeFileSync(inProject("only-here"), script);
writeFileSync(inProject("srv.cmd"), "");

// A Windows app execution alias: `stat` is refused, `lstat` says link. And an
// ordinary broken link: `stat` finds nothing, `lstat` says link.
const fs = createRequire(import.meta.url)("node:fs");
const { statSync, lstatSync } = fs;
fs.statSync = (path, ...rest) => {
  if (/tools[\\/]store\.exe$/i.test(path))
    throw Object.assign(new Error("EACCES"), { code: "EACCES" });
  return statSync(path, ...rest);
};
fs.lstatSync = (path, ...rest) =>
  /tools[\\/](store|dead)\.exe$/i.test(path)
    ? { isSymbolicLink: () => true }
    : lstatSync(path, ...rest);
syncBuiltinESMExports();

const env = { PATH: `.;${tools}`, PATHEXT: ".exe;.cmd;.js" };
const parse = (load, name) =>
  load("cross-spawn")._parse(name, [], { cwd: workspace, env });
const names = ["greet", "tool.py", "npx", "only-here", "srv", "plain"];
const runs = Object.fromEntries(
  [...names, "dead", "absent"].map((name) => [
    name,
    parse(sdk, name).args.at(-1),
  ]),
);
runs.other = parse(other, "greet").args.at(-1);
runs.otherSkipped = parse(other, "only-here").args.at(-1);
const store = parse(sdk, "store");
// The session alone knows `.py`, so cmd.exe would pass `multi.py` over.
const [first, second] = ["a", "b"].map((name) =>
  windows ? join(distribution, name) : `C:\\${name}`,
);
const inDirectory = (directory, name) =>
  windows ? join(directory, name) : join(workspace, `${directory}\\${name}`);
if (windows) for (const directory of [first, second]) mkdirSync(directory);
writeFileSync(inDirectory(first, "multi.py"), "");
writeFileSync(inDirectory(second, "multi.cmd"), "");
process.env.PATHEXT = ".exe;.cmd;.py";
runs.multi = sdk("cross-spawn")
  ._parse("multi", [], {
    cwd: workspace,
    env: { PATH: `${first};${second}` },
  })
  .args.at(-1);

console.log(
  JSON.stringify({
    runs,
    tools,
    alias: { file: store.file, command: store.command },
    later: warnings,
    errors: loader.getExtensions().errors,
    warnings: connectWarnings,
    inherited: globalThis.pishipCheck,
    own: process.env.NoDefaultCurrentDirectoryInExePath,
  }),
);
process.exit(0);
