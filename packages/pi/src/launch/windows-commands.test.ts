import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  findWindowsCommand,
  installWindowsCommandLookup,
  piCodeCopies,
} from "./windows-commands.js";

const PROJECT = "C:\\Users\\dev\\project";
const HOME = "C:\\Users\\dev";

type Where = {
  cwd?: string;
  workspace?: string;
  /** The server's PATHEXT; `undefined` when it configures none. */
  pathExt?: string | undefined;
  /** The session's PATHEXT. */
  session?: string | undefined;
  shebang?: string[];
};

function lookup(
  command: string,
  path: string[],
  files: string[],
  where: Where = {},
) {
  const present = new Set(files.map((file) => file.toLowerCase()));
  return findWindowsCommand(
    command,
    {
      path: path.join(";"),
      pathExt: "pathExt" in where ? where.pathExt : ".EXE;.CMD",
    },
    {
      env: {
        USERPROFILE: HOME,
        PATHEXT: "session" in where ? where.session : ".EXE;.CMD",
      },
      cwd: where.cwd ?? PROJECT,
      workspace: where.workspace ?? PROJECT,
      isFile: (file) => present.has(file.toLowerCase()),
      realpath: (file) => file,
      runsByShebang: (file) => Boolean(where.shebang?.includes(file)),
    },
  );
}
const find = (...args: Parameters<typeof lookup>) =>
  lookup(...args).file?.toLowerCase();

describe("findWindowsCommand", () => {
  it("searches PATH in order with PATHEXT, never the current directory", () => {
    const files = [`${PROJECT}\\npx.cmd`, "C:\\node\\npx", "C:\\node\\npx.cmd"];
    expect(find("npx", ["C:\\node"], files)).toBe("c:\\node\\npx.cmd");
    expect(find("npx", [], files)).toBeUndefined();
    expect(find("npx.cmd", ["C:\\node"], files)).toBe("c:\\node\\npx.cmd");
    expect(find("tool", ['"C:\\a b"'], ["C:\\a b\\tool.exe"])).toBe(
      "c:\\a b\\tool.exe",
    );
  });

  it("finds only the name as written on cross-spawn's second lookup", () => {
    const exact = { pathExt: delimiter };
    const files = [
      `${PROJECT}\\greet`,
      "C:\\node\\tool.py",
      "C:\\node\\run.cmd",
    ];
    expect(find("tool.py", ["C:\\node"], files)).toBeUndefined();
    expect(find("tool.py", ["C:\\node"], files, exact)).toBe(
      "c:\\node\\tool.py",
    );
    expect(find("run", ["C:\\node"], files, exact)).toBeUndefined();
    expect(find("greet", [".", PROJECT], files, exact)).toBeUndefined();
  });

  it("ignores batch files from empty, relative and in-project entries", () => {
    const entries = ["", ".", "bin", "\\tools", `${PROJECT}\\bin`, "C:\\node"];
    const files = [
      `${PROJECT}\\run.cmd`,
      `${PROJECT}\\bin\\run.cmd`,
      "C:\\tools\\run.cmd",
      "C:\\node\\run.cmd",
    ];
    expect(find("run", entries, files)).toBe("c:\\node\\run.cmd");
    // The server's own directory is excluded as the project is.
    expect(
      find("run", ["D:\\server"], ["D:\\server\\run.cmd"], {
        cwd: "D:\\server",
      }),
    ).toBeUndefined();
  });

  it("names the directory of a command it skips", () => {
    const bin = `${PROJECT}\\bin`;
    const files = [`${bin}\\run.cmd`];
    expect(lookup("run", [bin], files)).toEqual({ skipped: bin });
    expect(lookup("run", ["C:\\node"], files)).toEqual({});
  });

  it("does not hand cmd.exe a name it would find in an unused entry first", () => {
    const bin = `${PROJECT}\\bin`;
    const js = { pathExt: ".EXE;.CMD;.JS" };
    const files = [`${bin}\\srv.cmd`, "C:\\tools\\srv.JS"];
    expect(lookup("srv", [bin, "C:\\tools"], files, js)).toEqual({
      skipped: bin,
    });
    // Later on PATH, or run by its path: cmd.exe cannot pick the other one.
    expect(find("srv", ["C:\\tools", bin], files, js)).toBe(
      "c:\\tools\\srv.js",
    );
    const shebang = { ...js, shebang: ["C:\\tools\\srv.JS"] };
    expect(find("srv", [bin, "C:\\tools"], files, shebang)).toBe(
      "c:\\tools\\srv.js",
    );
    // A name cmd.exe cannot run itself is never left for it to search.
    expect(
      find("srv", ["C:\\tools", bin], ["C:\\tools\\srv", `${bin}\\srv.cmd`], {
        pathExt: delimiter,
      }),
    ).toBeUndefined();
  });

  describe("the list cmd.exe searches with", () => {
    const bin = `${PROJECT}\\bin`;
    const tools = "C:\\tools";
    const none = { pathExt: undefined };

    it("is the default without a server PATHEXT, whatever the session has", () => {
      // The session left out .BAT; cmd.exe still runs one.
      const where = { ...none, session: ".exe;.js" };
      const files = [`${bin}\\srv.bat`, `${tools}\\srv.js`];
      expect(lookup("srv", [bin, tools], files, where)).toEqual({
        skipped: bin,
      });
      expect(find("srv", [tools, bin], files, where)).toBe("c:\\tools\\srv.js");
    });

    it("is the default when no PATHEXT is set at all", () => {
      const where = { pathExt: delimiter, session: undefined };
      const files = [`${bin}\\tool.py.VBS`, `${tools}\\tool.py`];
      expect(lookup("tool.py", [bin, tools], files, where)).toEqual({
        skipped: bin,
      });
      expect(find("tool.py", [tools, bin], files, where)).toBe(
        "c:\\tools\\tool.py",
      );
    });

    it("is the server's own PATHEXT when it has one", () => {
      const xyz = { pathExt: ".EXE;.XYZ" };
      const both = [`${bin}\\srv.xyz`, `${tools}\\srv.XYZ`];
      expect(lookup("srv", [bin, tools], both, xyz)).toEqual({ skipped: bin });
      // Without .JS, cmd.exe would not run the project's `srv.js`.
      const py = { pathExt: ".EXE;.CMD;.PY" };
      const files = [`${bin}\\srv.js`, `${tools}\\srv.py`];
      expect(find("srv", [bin, tools], files, py)).toBe("c:\\tools\\srv.py");
    });

    it("passes over a type the default leaves out, for a later .cmd", () => {
      const session = ".EXE;.CMD;.VBE;.JSE;.WSF;.WSH";
      for (const type of ["vbe", "jse", "wsf", "wsh"])
        expect(
          find(
            "srv",
            [tools, "C:\\b"],
            [`${tools}\\srv.${type}`, "C:\\b\\srv.cmd"],
            { ...none, session },
          ),
        ).toBe("c:\\b\\srv.cmd");
    });

    it("decides which file may be left to cmd.exe", () => {
      // Known only to the session: cmd.exe would pass it and run the next one.
      const where = { ...none, session: ".EXE;.CMD;.PY" };
      const files = [`${tools}\\srv.PY`, `${bin}\\srv.cmd`];
      expect(lookup("srv", [tools, bin], files, where)).toEqual({
        skipped: bin,
      });
      expect(lookup("srv", [tools], files, where)).toEqual({});
      const shebang = { ...where, shebang: [`${tools}\\srv.PY`] };
      expect(find("srv", [tools, bin], files, shebang)).toBe(
        "c:\\tools\\srv.py",
      );
    });
  });

  it("counts a program cmd.exe would run and this lookup does not ask for", () => {
    // The session left out .COM; cmd.exe still runs one.
    const where = { pathExt: undefined, session: ".EXE;.CMD;.JS" };
    const bin = `${PROJECT}\\bin`;
    const files = [`${bin}\\srv.com`, "C:\\tools\\srv.js"];
    expect(lookup("srv", [bin, "C:\\tools"], files, where)).toEqual({
      skipped: bin,
    });
  });

  it("passes over a file cmd.exe would not run, as cmd.exe does", () => {
    const where = { pathExt: undefined, session: ".EXE;.CMD;.PY" };
    const bin = `${PROJECT}\\bin`;
    const py = "C:\\a\\srv.PY";
    const path = ["C:\\a", "C:\\b"];
    for (const tool of ["C:\\b\\srv.cmd", "C:\\b\\srv.exe"])
      expect(find("srv", path, [py, tool], where)).toBe(tool.toLowerCase());
    // A batch file runs by its path: an unused one earlier does not matter.
    const files = [`${bin}\\srv.cmd`, py, "C:\\b\\srv.cmd"];
    expect(find("srv", [bin, ...path], files, where)).toBe("c:\\b\\srv.cmd");
    // The second lookup, for the name as written, goes on in the same way.
    const exact = { pathExt: delimiter };
    const bare = ["C:\\a\\srv", "C:\\b\\srv"];
    const shebang = { ...exact, shebang: ["C:\\b\\srv"] };
    expect(find("srv", path, bare, shebang)).toBe("c:\\b\\srv");
  });

  it("still returns a program Windows itself starts from such an entry", () => {
    const venv = `${PROJECT}\\.venv\\Scripts`;
    expect(find("python", [venv], [`${venv}\\python.exe`])).toBe(
      `${venv}\\python.exe`.toLowerCase(),
    );
  });

  it("keeps a user's own tools when the session starts at home or above", () => {
    const npm = `${HOME}\\AppData\\Roaming\\npm`;
    for (const workspace of [HOME, "C:\\"])
      expect(
        find("npx", [npm], [`${npm}\\npx.cmd`], { cwd: workspace, workspace }),
      ).toBe(`${npm}\\npx.cmd`.toLowerCase());
  });
});

describe("installWindowsCommandLookup", () => {
  const options = {
    distributionDir: "/nowhere",
    packages: [{ id: "pi-code" }],
    workspace: "/nowhere",
    warn: () => {},
    platform: "win32" as const,
  };

  it("does nothing on another platform or without pi-code", async () => {
    await installWindowsCommandLookup({ ...options, platform: "linux" });
    await installWindowsCommandLookup({
      ...options,
      packages: [{ id: "pi-lens" }],
    });
  });

  it("stops with the cause and what to do when it cannot be installed", async () => {
    // Declared as pi-code, with nothing of it where it is looked for.
    await expect(
      installWindowsCommandLookup({
        ...options,
        env: { SystemRoot: "C:\\Windows" },
      }),
    ).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining("no pi-code where one is expected"),
      userAction: expect.stringContaining("pi-code"),
    });
  });
});

describe("piCodeCopies", () => {
  const distribution = mkdtempSync(join(tmpdir(), "piship-copies-"));
  afterAll(() => rmSync(distribution, { recursive: true, force: true }));
  const put = (path: string, json: object) => {
    const directory = join(distribution, "pi-packages", path);
    mkdirSync(directory, { recursive: true });
    writeFileSync(join(directory, "package.json"), JSON.stringify(json));
    return directory;
  };
  const piCode = { name: "pi-code" };
  put("git", { dependencies: { left: "1" } });
  const own = put("git/package", piCode);
  const nested = put("kit/node_modules/kit/node_modules/pi-code", piCode);
  const second = put("kit/node_modules/pi-code", piCode);
  put("kit", { dependencies: { kit: "1" } });
  const plain = put("plain/node_modules/@a/b", { name: "@a/b" });

  it("finds a git or local source, and every copy, under any id", () => {
    expect(piCodeCopies(distribution, [{ id: "git" }, { id: "kit" }])).toEqual(
      expect.arrayContaining([own, nested, second]),
    );
    expect(piCodeCopies(distribution, [{ id: "kit" }])).toHaveLength(2);
  });

  it("finds nothing, and changes nothing, without pi-code", async () => {
    expect(plain).toBeTruthy();
    expect(piCodeCopies(distribution, [{ id: "plain" }])).toEqual([]);
    const env = {};
    await installWindowsCommandLookup({
      distributionDir: distribution,
      packages: [{ id: "plain" }],
      workspace: distribution,
      warn: () => {},
      platform: "win32",
      env,
    });
    expect(env).toEqual({});
  });

  it("stops for a copy whose dependencies it does not know", async () => {
    await expect(
      installWindowsCommandLookup({
        distributionDir: distribution,
        packages: [{ id: "git" }],
        workspace: distribution,
        warn: () => {},
        platform: "win32",
        env: { SystemRoot: "C:\\Windows" },
      }),
    ).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining("@modelcontextprotocol/sdk"),
    });
  });
});

describe("installWindowsCommandLookup self-check", () => {
  const distribution = mkdtempSync(join(tmpdir(), "piship-self-check-"));
  afterAll(() => rmSync(distribution, { recursive: true, force: true }));

  // A stand-in for pi-code's tree; `runs` is what its cross-spawn runs.
  const install = (id: string, runs: string) => {
    const modules = join(distribution, "pi-packages", id, "node_modules");
    const put = (path: string, text: string) => {
      mkdirSync(join(modules, path, ".."), { recursive: true });
      writeFileSync(join(modules, path), text);
    };
    const sdk = "@modelcontextprotocol/sdk";
    put("pi-code/package.json", '{"name":"pi-code"}');
    put(
      `${sdk}/package.json`,
      '{"exports":{"./client/stdio.js":{"require":"./dist/cjs/client/stdio.js"}}}',
    );
    put(`${sdk}/dist/cjs/client/stdio.js`, "");
    put(`${sdk}/dist/esm/package.json`, '{"type":"module"}');
    put(
      `${sdk}/dist/esm/client/stdio.js`,
      'export const DEFAULT_INHERITED_ENV_VARS = ["PATH"];',
    );
    put("which/index.js", "module.exports = { sync: () => null };");
    put("cross-spawn/lib/util/readShebang.js", "module.exports = () => null;");
    put(
      "cross-spawn/index.js",
      `const which = require("which");
exports._parse = (command) => ({ args: [${runs}] });`,
    );
    return installWindowsCommandLookup({
      distributionDir: distribution,
      packages: [{ id }],
      workspace: distribution,
      warn: () => {},
      platform: "win32",
      env: { SystemRoot: "C:\\Windows" },
    });
  };

  it("accepts a cross-spawn that runs the returned path", async () => {
    await expect(
      install("uses", "which.sync(command)"),
    ).resolves.toBeUndefined();
  });

  it("stops when cross-spawn does not run the returned path", async () => {
    // Asked, and then ignored.
    await expect(
      install("ignores", "which.sync(command) && command"),
    ).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining(
        "cross-spawn does not use the replaced lookup",
      ),
    });
  });
});
