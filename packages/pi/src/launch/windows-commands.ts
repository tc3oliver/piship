// Windows only, for a distribution with pi-code: the MCP servers pi-code starts
// name their command through `which` (under cross-spawn), which looks in the
// current directory before PATH. PiShip replaces that lookup, and keeps the
// current directory out of the lookups Windows and cmd.exe do themselves.
// pi-code's dependency layout is checked here; a change stops the launch.

import {
  lstatSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import { createRequire } from "node:module";
import { homedir } from "node:os";
import { delimiter, join, normalize, win32 } from "node:path";
import { pathToFileURL } from "node:url";
import {
  PiShipError,
  WINDOWS_ROOT_PATTERN,
  windowsSystemProgram,
  windowsSystemRoot,
} from "@piship/contracts";

const NO_CURRENT_DIRECTORY = "NoDefaultCurrentDirectoryInExePath";
const DEFAULT_PATHEXT = ".COM;.EXE;.BAT;.CMD";
// What cmd.exe searches with when its environment has no PATHEXT, as measured on
// Windows Server 2025 (10.0.26100).
const CMD_PATHEXT = ".COM;.EXE;.BAT;.CMD;.VBS;.JS;.WS;.MSC";
const CANARY = "piship-command-lookup-check";

type Which = {
  (command: string, options?: WhichOptions): unknown;
  sync: (command: string, options?: WhichOptions) => string | null;
};
interface WhichOptions {
  readonly path?: string;
  readonly pathExt?: string | undefined;
  readonly all?: boolean;
}

export interface LookupHost {
  readonly env: NodeJS.ProcessEnv;
  /** The directory the lookup runs for: the server's, else the session's. */
  readonly cwd: string;
  /** The session's project directory. */
  readonly workspace: string;
  readonly isFile?: (path: string) => boolean;
  readonly realpath?: (path: string) => string;
  /**
   * The PATHEXT the server configures, the only one that reaches cmd.exe;
   * default the `pathExt` option of the first lookup.
   */
  readonly cmdPathExt?: string | undefined;
  /** Whether cross-spawn runs the file through the interpreter it names. */
  readonly runsByShebang?: (path: string) => boolean;
}

export interface LookupResult {
  readonly file?: string;
  /** A PATH directory that has the command and is not used for it. */
  readonly skipped?: string;
}

const isFile = (path: string) => {
  try {
    return statSync(path).isFile();
  } catch (error) {
    // A Windows app execution alias (the Store's `python.exe`) is a link that
    // `stat` is refused to follow. Only that: a broken link is not a file.
    if ((error as NodeJS.ErrnoException).code !== "EACCES") return false;
  }
  try {
    return lstatSync(path).isSymbolicLink();
  } catch {
    return false;
  }
};

const realpath = (path: string) => {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
};

const isAbsoluteWindows = (path: string) =>
  WINDOWS_ROOT_PATTERN.test(path) || path.startsWith("\\\\");

/**
 * The file a bare command name stands for, searching PATH and never the
 * current directory. cross-spawn asks twice: with PATHEXT, then, when that
 * finds nothing, for the name as written (`pathExt` is then `delimiter`),
 * which is how it finds a script to run through its shebang. A relative PATH
 * entry, and one inside the project, yields only a `.com` or `.exe`: Windows
 * starts those from such an entry itself, whatever is returned here.
 *
 * cross-spawn runs a `.com`, `.exe`, batch file, or shebang script by the path
 * returned. Anything else it hands to cmd.exe by bare name, which searches PATH
 * again, unused entries included: such a file is returned only when that search
 * ends at it, and one cmd.exe would not run by name is passed over, as cmd.exe
 * passes it.
 */
export function findWindowsCommand(
  command: string,
  options: WhichOptions,
  host: LookupHost,
): LookupResult {
  const { env, cwd } = host;
  const exists = host.isFile ?? isFile;
  const canonical = (path: string) =>
    win32.resolve((host.realpath ?? realpath)(path)).toLowerCase();
  const within = (directory: string, root: string) =>
    directory === root ||
    directory.startsWith(root.endsWith("\\") ? root : `${root}\\`);
  // The home directory, or one above it, is not a project: tools a user
  // installed for themselves live under it.
  const home = canonical(env.USERPROFILE || homedir());
  const projects = [host.workspace, cwd]
    .map(canonical)
    .filter((root) => !within(home, root));
  const exact = options.pathExt === delimiter;
  const extensions = exact
    ? []
    : (options.pathExt ?? env.PATHEXT ?? DEFAULT_PATHEXT)
        .split(";")
        .filter(Boolean);
  const named = extensions.some(
    (extension) =>
      extension.toLowerCase() === win32.extname(command).toLowerCase(),
  );
  const names = [
    ...(exact || named ? [command] : []),
    ...extensions.map((extension) => `${command}${extension}`),
  ];
  // What cmd.exe would run for this name from any one directory, by lower case.
  const cmdPathExt = host.cmdPathExt ?? (exact ? undefined : options.pathExt);
  const cmdNames = new Map(
    [
      ...(win32.extname(command) ? [command] : []),
      ...(cmdPathExt || CMD_PATHEXT)
        .split(";")
        .filter(Boolean)
        .map((extension) => `${command}${extension}`),
    ].map((name) => [name.toLowerCase(), name]),
  );
  const own = new Set(names.map((name) => name.toLowerCase()));
  const program = /\.(?:com|exe)$/i;
  let skipped: string | undefined;
  let shadow: string | undefined;
  for (const raw of (options.path ?? env.PATH ?? env.Path ?? "").split(";")) {
    const entry = raw.replace(/^"(.*)"$/, "$1");
    if (!entry) continue;
    const directory = win32.resolve(cwd, entry);
    const trusted =
      isAbsoluteWindows(entry) &&
      !projects.some((root) => within(canonical(directory), root));
    if (!trusted) {
      const there = (name: string) => exists(win32.join(directory, name));
      // A program this lookup asks for is taken below, from this directory.
      const taken = (name: string) =>
        program.test(name) && own.has(name.toLowerCase());
      if (
        !shadow &&
        [...cmdNames.values()].some((name) => !taken(name) && there(name))
      )
        shadow = directory;
      skipped ??=
        shadow ??
        (names.some((name) => !program.test(name) && there(name))
          ? directory
          : undefined);
    }
    for (const name of names) {
      if (!trusted && !program.test(name)) continue;
      const file = win32.join(directory, name);
      if (!exists(file)) continue;
      if (/\.(?:com|exe|bat|cmd)$/i.test(name) || host.runsByShebang?.(file))
        return { file };
      if (!cmdNames.has(name.toLowerCase())) continue;
      return shadow ? { skipped: shadow } : { file };
    }
  }
  return skipped ? { skipped } : {};
}

interface PackageJson {
  readonly name?: string;
  readonly dependencies?: Record<string, string>;
}

const packageJson = (directory: string): PackageJson | undefined => {
  try {
    return JSON.parse(
      readFileSync(join(directory, "package.json"), "utf8"),
    ) as PackageJson;
  } catch {
    return undefined;
  }
};

/** The packages installed directly in `<directory>/node_modules`. */
function installedIn(directory: string): string[] {
  const list = (path: string): string[] => {
    try {
      return readdirSync(path, { withFileTypes: true })
        .filter((entry) => entry.isDirectory() && !entry.name.startsWith("."))
        .flatMap((entry) =>
          entry.name.startsWith("@")
            ? list(join(path, entry.name))
            : [join(path, entry.name)],
        );
    } catch {
      return [];
    }
  };
  return list(join(directory, "node_modules"));
}

/**
 * Every copy of pi-code in the distribution's Pi packages, by the name in its
 * `package.json`: installed at any depth, or a git or local package's own
 * `package/`. Throws for a package that should hold one and has none there.
 */
export function piCodeCopies(
  distributionDir: string,
  packages: readonly { readonly id: string; readonly url?: string }[],
): string[] {
  return packages.flatMap(({ id, url }) => {
    const root = join(distributionDir, "pi-packages", id);
    const copies: string[] = [];
    const visit = (directory: string) => {
      if (packageJson(directory)?.name === "pi-code") copies.push(directory);
      installedIn(directory).forEach(visit);
    };
    visit(root);
    visit(join(root, "package"));
    const expected =
      id === "pi-code" ||
      url?.includes("/pi-code/-/pi-code-") ||
      packageJson(root)?.dependencies?.["pi-code"];
    if (expected && !copies.length)
      throw new Error(`pi-packages/${id} has no pi-code where one is expected`);
    return copies;
  });
}

export interface CommandLookupOptions {
  readonly distributionDir: string;
  /** The locked Pi packages. */
  readonly packages: readonly { readonly id: string; readonly url?: string }[];
  readonly workspace: string;
  readonly warn: (message: string) => void;
  readonly platform?: NodeJS.Platform;
  readonly env?: NodeJS.ProcessEnv;
}

interface Installed {
  workspace: string;
  warn: (message: string) => void;
  readonly warned: Set<string>;
  /** PATHEXT of the lookup's first pass, which the second does not pass on. */
  pathExt?: string | undefined;
}
const installed = new WeakMap<Which, Installed>();

/**
 * Install the lookup for this session, or do nothing on another platform or
 * without pi-code. Throws when it cannot be installed and shown to be in use.
 */
export async function installWindowsCommandLookup(
  options: CommandLookupOptions,
): Promise<void> {
  if ((options.platform ?? process.platform) !== "win32") return;
  const env = options.env ?? process.env;
  try {
    const copies = piCodeCopies(options.distributionDir, options.packages);
    if (!copies.length) return;
    const systemRoot = windowsSystemRoot(env);
    const cmd = windowsSystemProgram("cmd", env);
    if (!systemRoot || !cmd)
      throw new Error("SystemRoot does not name the Windows directory");
    for (const copy of copies) {
      // The chain Node resolves from pi-code to the lookup.
      const piCode = createRequire(join(copy, "package.json"));
      const stdio = piCode.resolve("@modelcontextprotocol/sdk/client/stdio.js");
      const sdk = createRequire(stdio);
      const crossSpawn = sdk("cross-spawn") as {
        _parse: (
          command: string,
          args: string[],
          options: object,
        ) => { args: string[] };
      };
      const which = createRequire(sdk.resolve("cross-spawn"))("which") as Which;
      // pi-code imports the SDK as an ES module, a second instance of its file.
      const module = (await import(
        pathToFileURL(stdio.replace(/([\\/])dist\1cjs\1/, "$1dist$1esm$1")).href
      )) as { DEFAULT_INHERITED_ENV_VARS?: unknown };
      const inherited = module.DEFAULT_INHERITED_ENV_VARS;
      if (!Array.isArray(inherited) || !inherited.includes("PATH"))
        throw new Error("the MCP SDK no longer lists what a server inherits");
      const readShebang = sdk(
        sdk
          .resolve("cross-spawn")
          .replace(/index\.js$/, "lib/util/readShebang.js"),
      ) as (path: string) => string | null | undefined;
      if (typeof which?.sync !== "function")
        throw new Error("`which` has no sync lookup");

      const canary = `${systemRoot}\\piship-command-not-found\\${CANARY}.cmd`;
      let state = installed.get(which);
      if (!state) {
        const created: Installed = {
          workspace: options.workspace,
          warn: options.warn,
          warned: new Set(),
        };
        const original = which.sync;
        which.sync = (command, lookup = {}) => {
          // A path, absolute or relative, means what it says.
          if (lookup.all || /[\\/:]/.test(command))
            return original(command, lookup);
          if (command === CANARY) return canary;
          const exact = lookup.pathExt === delimiter;
          if (!exact) created.pathExt = lookup.pathExt;
          const { file, skipped } = findWindowsCommand(command, lookup, {
            env,
            cwd: process.cwd(),
            workspace: created.workspace,
            cmdPathExt: created.pathExt,
            runsByShebang: (path) => Boolean(readShebang(path)),
          });
          if (file) return file;
          // Let cross-spawn ask again, for the name as written.
          if (!exact) return null;
          if (!created.warned.has(command)) {
            created.warned.add(command);
            created.warn(
              skipped
                ? `Warning: command "${command}" cannot start: it was skipped in ${skipped}, a PATH entry that is relative or inside the project. Configure its full path.`
                : `Warning: command "${command}" was not found on PATH, so it cannot start (the current directory is not searched). Install it, add its directory to PATH, or configure its full path.`,
            );
          }
          // Not undefined: cross-spawn would hand the bare name to cmd.exe. A
          // `.cmd` path is run as written and fails.
          return `${systemRoot}\\piship-command-not-found\\command.cmd`;
        };
        installed.set(which, created);
        state = created;
      }
      state.workspace = options.workspace;
      state.warn = options.warn;
      // Not only asked: what cross-spawn then runs has to be the answer.
      const parsed = crossSpawn._parse(CANARY, [], {});
      if (!String(parsed.args.at(-1)).includes(normalize(canary)))
        throw new Error("cross-spawn does not use the replaced lookup");

      // Windows and Node skip the current directory only when this process has
      // the variable; a server gets it for what it starts in turn.
      env[NO_CURRENT_DIRECTORY] = "1";
      if (!inherited.includes(NO_CURRENT_DIRECTORY))
        inherited.push(NO_CURRENT_DIRECTORY);
    }
    if (!isAbsoluteWindows(env.comspec ?? env.ComSpec ?? "")) env.comspec = cmd;
  } catch (error) {
    throw new PiShipError(
      "CONFIG_INVALID",
      `PiShip could not set up the Windows command lookup for pi-code, so it does not start: ${(error as Error).message.split("\n")[0]}`,
      {
        component: "extensions",
        userAction:
          "Check that SystemRoot names the Windows directory. Otherwise this PiShip release does not support the pi-code in this distribution: rebuild with a pi-code version it supports, or remove pi-code from piship.yaml",
        cause: error,
      },
    );
  }
}
