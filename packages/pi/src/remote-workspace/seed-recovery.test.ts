// A seed that finished, or half ran, in the sandbox without its result coming
// back. Real bash in a local directory stands for the sandbox.
import { type ChildProcess, execFileSync, spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { SetupCache } from "./cache.js";
import { RemoteWorkspace, readSandboxPatch } from "./checkpoint.js";
import type { SeedResult, SeedSandbox } from "./seed.js";

let base: string;
let project: string;
let remote: string;
/** Rewrites the next command that matches, to put something between its steps. */
let rewrite: [match: string, to: string] | undefined;
/** The result of the next command that commits the baseline never comes back. */
let lose: boolean;
/** The next extract is given up on while it keeps running in the sandbox. */
let abandon: boolean;
let onAbandon: (() => void) | undefined;
/** The next command holding this is rejected without ever running. */
let drop: string | undefined;
let commands: string[];
let tmp: string;
let running: ChildProcess[];
let notices: string[];

const put = (root: string, path: string, content: string) => {
  mkdirSync(dirname(join(root, path)), { recursive: true });
  writeFileSync(join(root, path), content);
};

beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), "piship-recover-")));
  project = join(base, "project");
  remote = join(base, "remote");
  for (const dir of [project, remote, join(base, "state"), join(base, "tmp")])
    mkdirSync(dir);
  execFileSync("git", ["init", "-q"], { cwd: project });
  put(project, "a.txt", "a");
  put(project, "src/b.txt", "b");
  rewrite = undefined;
  lose = false;
  abandon = false;
  onAbandon = undefined;
  drop = undefined;
  commands = [];
  tmp = join(base, "tmp");
  // A `mv` the test can break: it fails, or leaves a file behind, on request.
  mkdirSync(join(base, "bin"));
  writeFileSync(
    join(base, "bin/mv"),
    `#!/bin/sh
case "$*" in *piship-old-seed*) ;; *) exec /bin/mv "$@" ;; esac
[ -e "${base}/break-mv" ] && case "$*" in *src*) exit 1 ;; esac
exec /bin/mv "$@"
`,
    { mode: 0o755 },
  );
  writeFileSync(
    join(base, "bin/cp"),
    `#!/bin/sh
/bin/cp "$@" || exit
case "$*" in *piship-old-seed*) [ -e "${base}/late-file" ] && echo late > "${remote}/late" ;; esac
exit 0
`,
    { mode: 0o755 },
  );
  running = [];
  notices = [];
});
afterEach(() => {
  for (const child of running) kill(child);
  rmSync(base, { recursive: true, force: true });
});

const kill = (child: ChildProcess) => {
  try {
    process.kill(-(child.pid as number), "SIGKILL");
  } catch {
    // Already gone.
  }
};
const until = async (check: () => boolean) => {
  while (!check()) await new Promise((done) => setTimeout(done, 20));
};
const local = (path: string) => join(remote, path.slice(project.length + 1));
const sandbox: SeedSandbox = {
  files: {
    read: async (path) => readFileSync(local(path)),
    write: async (path, data) => writeFileSync(local(path), data),
    stat: async () => undefined,
  },
  exec: (command, _cwd, options) =>
    new Promise((resolve, reject) => {
      commands.push(command);
      if (drop && command.includes(drop)) {
        drop = undefined;
        return reject(new Error("connection lost"));
      }
      let script = command;
      if (rewrite && command.includes(rewrite[0])) {
        script = command.replace(...rewrite);
        rewrite = undefined;
      }
      const child = spawn("/bin/bash", ["-c", script], {
        cwd: remote,
        detached: true,
        env: {
          ...process.env,
          TMPDIR: tmp,
          PATH: `${join(base, "bin")}:${process.env.PATH}`,
        },
      });
      running.push(child);
      child.stdout?.on("data", options.onData);
      child.stderr?.on("data", options.onData);
      if (abandon && command.includes("tar -xzf")) {
        abandon = false;
        until(() => existsSync(join(base, "started"))).then(() => {
          onAbandon?.();
          reject(new Error("connection lost"));
        });
        return;
      }
      options.signal?.addEventListener("abort", () => {
        kill(child);
        reject(new Error("aborted"));
      });
      child.on("close", (exitCode) => {
        if (lose && command.includes("-m piship-baseline")) {
          lose = false;
          return reject(new Error("connection lost"));
        }
        resolve({ exitCode });
      });
    }),
};

const workspace = (
  extra: Partial<ConstructorParameters<typeof RemoteWorkspace>[0]> = {},
) =>
  new RemoteWorkspace({
    sandbox,
    root: project,
    stateDir: join(base, "state"),
    session: "s1",
    command: "piship",
    decide: async () => "allow",
    protectedPaths: () => [],
    seeded: () => {},
    warn: () => {},
    notify: (message) => notices.push(message),
    checkpoints: false,
    refresh: false,
    ...extra,
  });
const cacheOf = (restored: boolean, saved: string[] = []) =>
  ({
    restored,
    active: true,
    pendingNotice: undefined,
    discard: async () => {},
    unsupported: () => false,
    save: async () => void saved.push("save"),
  }) as unknown as SetupCache;

const lost = async (ws: RemoteWorkspace) => {
  lose = true;
  await expect(ws.ensureSeeded()).rejects.toThrow("connection lost");
};
/** An extract that is given up on, and runs `then` in the sandbox. */
const abandoned = async (ws: RemoteWorkspace, then: string) => {
  abandon = true;
  rewrite = ["tar -xzf", `touch ../started; ${then} && tar -xzf`];
  await expect(ws.ensureSeeded()).rejects.toThrow("connection lost");
};
const record = () => join(remote, ".piship-seed.running");
const token = () =>
  readFileSync(join(remote, ".git/piship-seed.token"), "utf8").trim();
/** Every file, link and directory outside `.git` and PiShip's own names. */
const tree = (dir = remote, prefix = ""): string[] =>
  readdirSync(dir)
    .filter((name) => name !== ".git" && !name.startsWith(".piship-seed"))
    .sort()
    .flatMap((name) => {
      const path = join(dir, name);
      const info = lstatSync(path);
      if (info.isSymbolicLink())
        return [`${prefix}${name} -> ${readlinkSync(path)}`];
      if (info.isDirectory())
        return [`${prefix}${name}/`, ...tree(path, `${prefix}${name}/`)];
      return [`${prefix}${name}=${readFileSync(path, "utf8")}`];
    });
const moved = () => readdirSync(join(base, "tmp"));

describe.skipIf(process.platform === "win32")("seed recovery", () => {
  it("recovers when the result of a completed seed was lost", async () => {
    let result: SeedResult | undefined;
    const ws = workspace({
      seeded: (value) => {
        result = value;
      },
    });
    await lost(ws);
    // Read only when there is one, so that without the fix the retry fails.
    const first = existsSync(join(remote, ".git/piship-seed.token"))
      ? token()
      : "";
    await ws.ensureSeeded();
    expect(tree()).toEqual(["a.txt=a", "src/", "src/b.txt=b"]);
    // The earlier copy is kept outside the workspace, and the user is told where.
    expect(moved()).toHaveLength(1);
    expect(notices.join("\n")).toContain(moved()[0]);
    expect(existsSync(join(base, "tmp", moved()[0] as string, ".git"))).toBe(
      true,
    );
    // The token names the instance and is in no patch.
    expect(token()).toBe(first);
    put(remote, "new.txt", "n");
    const { patch } = await readSandboxPatch(
      sandbox,
      project,
      (result as SeedResult).baselineCommit,
    );
    expect(patch.toString()).toContain("new.txt");
    expect(patch.toString()).not.toContain(first);
  });

  it("uploads the current content, not the earlier seed, and restores a missing file", async () => {
    const ws = workspace();
    await lost(ws);
    put(project, "a.txt", "changed on the host");
    rmSync(join(remote, "src/b.txt"));
    await ws.ensureSeeded();
    expect(tree()).toEqual([
      "a.txt=changed on the host",
      "src/",
      "src/b.txt=b",
    ]);
  });

  it("recognises its own files under unusual names", async () => {
    for (const name of [
      "with space",
      "new\nline",
      "-dash",
      "quo'te\"",
      "*",
      "dir [x]/ü",
    ])
      put(project, name, name);
    const ws = workspace();
    await lost(ws);
    const before = tree();
    await ws.ensureSeeded();
    expect(tree()).toEqual(before);
    expect(moved()).toHaveLength(1);
  });

  it.each<[string, () => void]>([
    ["an added file", () => put(remote, "foreign.txt", "mine")],
    ["a file added beside ours", () => put(remote, "src/foreign", "mine")],
    ["a file with a newline in its name", () => put(remote, "a.txt\nx", "a")],
    ["a changed file", () => put(remote, "a.txt", "edited")],
    ["our content under another name", () => put(remote, "a2.txt", "a")],
    ["an added empty directory", () => mkdirSync(join(remote, "empty"))],
    ["a nested repository", () => put(remote, "src/.git/HEAD", "x")],
    [
      "a symlink in place of a file, to the same content",
      () => {
        put(base, "same", "a");
        rmSync(join(remote, "a.txt"));
        symlinkSync(join(base, "same"), join(remote, "a.txt"));
      },
    ],
    [
      "a symlink of its own",
      () => symlinkSync("/nowhere", join(remote, "link")),
    ],
    [
      "a missing token",
      () => rmSync(join(remote, ".git/piship-seed.token"), { force: true }),
    ],
    [
      "another token",
      () => put(remote, ".git/piship-seed.token", "0".repeat(32)),
    ],
  ])("refuses, and touches nothing, with %s", async (_name, tamper) => {
    const ws = workspace();
    await lost(ws);
    tamper();
    const before = tree();
    await expect(ws.ensureSeeded()).rejects.toThrow(/not empty/);
    expect(tree()).toEqual(before);
    expect(existsSync(join(remote, ".git"))).toBe(true);
    expect(moved()).toEqual([]);
    // Remembered: nothing runs in the sandbox again.
    await expect(ws.ensureSeeded()).rejects.toThrow(/not empty/);
  });

  it.skipIf(process.getuid?.() === 0).each<[string, () => void]>([
    ["a file that cannot be read", () => chmodSync(join(remote, "a.txt"), 0)],
    [
      "a directory that cannot be listed",
      () => chmodSync(join(remote, "src"), 0),
    ],
    ["a named pipe", () => execFileSync("mkfifo", [join(remote, "pipe")])],
  ])("refuses, and moves nothing, with %s", async (_name, tamper) => {
    const ws = workspace();
    await lost(ws);
    tamper();
    await expect(ws.ensureSeeded()).rejects.toThrow(/not empty/);
    chmodSync(join(remote, "a.txt"), 0o644);
    chmodSync(join(remote, "src"), 0o755);
    expect(
      moved().flatMap((dir) => readdirSync(join(base, "tmp", dir))),
    ).toEqual([]);
    expect(existsSync(join(remote, "a.txt"))).toBe(true);
    expect(existsSync(join(remote, "src/b.txt"))).toBe(true);
    expect(existsSync(join(remote, ".git"))).toBe(true);
  });

  it("does not take another instance's seed for its own", async () => {
    await workspace().ensureSeeded();
    const before = tree();
    await expect(workspace().ensureSeeded()).rejects.toThrow(/not empty/);
    expect(tree()).toEqual(before);
    // Restored from a cache, the snapshot's token is dropped, not trusted.
    await workspace({ cache: cacheOf(true) }).ensureSeeded();
    expect(existsSync(join(remote, ".git/piship-seed.token"))).toBe(false);
    expect(moved()).toEqual([]);
  });

  it("waits for the earlier command before it clears the directory", async () => {
    const ws = workspace();
    await abandoned(ws, "sleep 1.5; echo late > a.txt && false");
    // Without the wait, the earlier write lands between the clear and the check.
    rewrite = ["; fi && ", "; fi && sleep 3 && "];
    await ws.ensureSeeded().catch(() => undefined);
    await ws.ensureSeeded();
    expect(tree()).toEqual(["a.txt=a", "src/", "src/b.txt=b"]);
  }, 20_000);

  it("gives up waiting with a retryable error and recovers later", async () => {
    const ws = workspace({ seedSettleSeconds: 1 });
    await abandoned(ws, "while [ ! -e ../go ]; do sleep 0.05; done; false");
    await expect(ws.ensureSeeded()).rejects.toThrow(/still running/);
    await expect(ws.ensureSeeded()).rejects.toThrow(/still running/);
    writeFileSync(join(base, "go"), "");
    await ws.ensureSeeded();
    expect(tree()).toContain("a.txt=a");
  }, 20_000);

  it("stops waiting when the caller cancels", async () => {
    const ws = workspace();
    await abandoned(ws, "while [ ! -e ../go ]; do sleep 0.05; done; false");
    const commands = running.length;
    const abort = new AbortController();
    const waiting = ws.ensureSeeded(abort.signal);
    await until(() => running.length > commands);
    abort.abort();
    await expect(waiting).rejects.toThrow(/cancelled/);
    expect(running.length).toBe(commands + 1);
    writeFileSync(join(base, "go"), "");
    await ws.ensureSeeded();
    expect(tree()).toContain("a.txt=a");
  }, 20_000);

  it("does not wait for another process that has the old pid", async () => {
    const ws = workspace({ seedSettleSeconds: 1 });
    rewrite = ["tar -xzf", "false && tar -xzf"];
    await expect(ws.ensureSeeded()).rejects.toThrow(/seeding the sandbox/);
    const [ours] = existsSync(record())
      ? readFileSync(record(), "utf8").split(" ")
      : ["0"];
    const other = spawn("sleep", ["30"], { detached: true });
    running.push(other);
    writeFileSync(record(), `${ours} ${other.pid} run\n`);
    await ws.ensureSeeded();
    expect(tree()).toContain("a.txt=a");
  });

  it("runs setup after a redone seed whose result was lost", async () => {
    const ws = workspace({
      cache: cacheOf(true),
      setup: { command: "echo run >> ../setups", timeoutSeconds: 30 },
    });
    // No uploaded list in the sandbox: the overlay fails and the seed is redone.
    await lost(ws);
    await ws.ensureSeeded();
    expect(existsSync(join(base, "setups"))).toBe(true);
    expect(ws.setupRestored).toBe(false);
  });

  it("still resets when a finished overlay loses its result", async () => {
    put(project, ".gitignore", "out/\n");
    await workspace().ensureSeeded();
    put(remote, "out/setup.log", "ignored setup output");
    const ws = workspace({ cache: cacheOf(true) });
    // The overlay's result is lost, and the same call resets and seeds.
    lose = true;
    await ws.ensureSeeded();
    expect(tree()).toContain("a.txt=a");
    expect(existsSync(join(remote, "out"))).toBe(false);
  });

  /** Every file of the first upload, in the workspace or moved out of it. */
  const kept = () =>
    [remote, ...moved().map((dir) => join(base, "tmp", dir))].flatMap((dir) =>
      tree(dir),
    );

  it.each<[string, () => void, () => void]>([
    [
      "moving fails partway",
      () => writeFileSync(join(base, "break-mv"), ""),
      () => rmSync(join(base, "break-mv")),
    ],
    [
      "there is nowhere to move to",
      () => {
        tmp = join(base, "full");
        writeFileSync(tmp, "");
        // The fallback is /tmp, which a test cannot break: break the move too.
        writeFileSync(join(base, "break-mv"), "");
      },
      () => {
        tmp = join(base, "tmp");
        rmSync(join(base, "break-mv"));
      },
    ],
  ])("retries, and loses no file, when %s", async (name, broken, fixed) => {
    const ws = workspace();
    await lost(ws);
    broken();
    await expect(ws.ensureSeeded()).rejects.toThrow(
      name === "moving fails partway"
        ? /could not move the earlier upload.*piship-old-seed/s
        : /could not move the earlier upload/,
    );
    for (const file of ["a.txt=a", "src/b.txt=b"])
      expect(kept().join()).toContain(file.split("/").pop());
    fixed();
    await ws.ensureSeeded();
    expect(tree()).toEqual(["a.txt=a", "src/", "src/b.txt=b"]);
    expect(existsSync(record())).toBe(false);
  });

  it("recovers when only the token is left of the earlier .git", async () => {
    const ws = workspace();
    await lost(ws);
    rewrite = ["rm -f .git/piship-seed.token &&", "false &&"];
    await expect(ws.ensureSeeded()).rejects.toThrow(/could not move/);
    expect(token()).toHaveLength(32);
    await ws.ensureSeeded();
    expect(tree()).toEqual(["a.txt=a", "src/", "src/b.txt=b"]);
  });

  it.each<[string, (command: string) => SeedSandbox["exec"] | undefined]>([
    ["the shell traces its commands", () => undefined],
    [
      "the backend quotes the command",
      (command) => () => Promise.reject(new Error(`cannot run: ${command}`)),
    ],
  ])("keeps the token out of an error when %s", async (_name, failing) => {
    let used = "";
    const ws = workspace({
      sandbox: {
        ...sandbox,
        exec: (command, cwd, options) => {
          used = /[0-9a-f]{32}/.exec(command)?.[0] ?? used;
          return (
            failing(command)?.(command, cwd, options) ??
            sandbox.exec(`set -x; ${command} && false`, cwd, options)
          );
        },
      },
    });
    const error = (await ws.ensureSeeded().catch((e: unknown) => e)) as Error;
    expect(used).toHaveLength(32);
    expect(`${error.message}\n${error.stack}`).not.toContain(used);
  });

  it("passes on a DOMException, without the token", async () => {
    let thrown: DOMException | undefined;
    const ws = workspace({
      sandbox: {
        ...sandbox,
        exec: async (command) => {
          thrown = new DOMException(`cannot run: ${command}`, "AbortError");
          throw thrown;
        },
      },
    });
    const error = (await ws.ensureSeeded().catch((e: unknown) => e)) as Error;
    expect(error).toBe(thrown);
    expect(error.name).toBe("AbortError");
    expect(`${error.message}\n${error.stack}`).not.toMatch(/[0-9a-f]{32}/);
  });

  it("keeps a file that appears while a reset moves its earlier seed", async () => {
    const ws = workspace({ cache: cacheOf(true) });
    await lost(ws);
    writeFileSync(join(base, "late-file"), "");
    await expect(ws.ensureSeeded()).rejects.toThrow(/not empty/);
    expect(readFileSync(join(remote, "late"), "utf8")).toBe("late\n");
  });

  it("keeps the cache when an earlier command is still running", async () => {
    await workspace().ensureSeeded();
    let discards = 0;
    const cache = cacheOf(true);
    cache.discard = async () => void discards++;
    const ws = workspace({ cache, seedSettleSeconds: 1 });
    const abort = new AbortController();
    onAbandon = () => abort.abort();
    abandon = true;
    rewrite = [
      "tar -xzf",
      "touch ../started; while [ ! -e ../go ]; do sleep 0.05; done; false && tar -xzf",
    ];
    await expect(ws.ensureSeeded(abort.signal)).rejects.toThrow(/cancelled/);
    const before = commands.length;
    await expect(ws.ensureSeeded()).rejects.toThrow(/still running/);
    expect(commands.length).toBe(before + 1);
    expect(discards).toBe(0);
    writeFileSync(join(base, "go"), "");
  }, 20_000);

  it("saves the cache when a second attempt follows one that failed", async () => {
    const saved: string[] = [];
    const ws = workspace({
      setup: { command: "true", timeoutSeconds: 30 },
      snapshot: async () => ({ id: "s" }),
      cache: cacheOf(false, saved),
    });
    rewrite = ["git init -q", "false && git init -q"];
    await expect(ws.ensureSeeded()).rejects.toThrow(/seeding the sandbox/);
    await ws.ensureSeeded();
    expect(saved).toHaveLength(1);
  });

  it.each<[string, () => string]>([
    ["is the project directory", () => remote],
    [
      "is a link to the project directory",
      () => {
        symlinkSync(remote, join(base, "link"));
        return join(base, "link");
      },
    ],
  ])("moves outside the workspace when TMPDIR %s", async (_name, value) => {
    const ws = workspace();
    await lost(ws);
    tmp = value();
    await ws.ensureSeeded();
    expect(tree()).toEqual(["a.txt=a", "src/", "src/b.txt=b"]);
    // It went to the real /tmp: remove it.
    const old = /moved to (\S+piship-old-seed\.\w+)/.exec(
      notices.join("\n"),
    )?.[1];
    expect(old).toMatch(/^\/tmp\//);
    rmSync(old as string, { recursive: true, force: true });
  });

  /** A sandbox restored from a snapshot, holding ignored setup output. */
  const snapshot = async () => {
    put(project, ".gitignore", "out/\n");
    await workspace().ensureSeeded();
    put(remote, "out/setup.log", "kept");
  };
  const failOverlay = () => {
    rewrite = ["tar -xzf", "false && tar -xzf"];
  };

  it("overlays again when the reset never ran", async () => {
    await snapshot();
    const ws = workspace({ cache: cacheOf(true) });
    failOverlay();
    drop = "-exec rm -rf -- {} +";
    await expect(ws.ensureSeeded()).rejects.toThrow("connection lost");
    await ws.ensureSeeded();
    expect(readFileSync(join(remote, "out/setup.log"), "utf8")).toBe("kept");
    expect(ws.setupRestored).toBe(true);
  });

  const clean = "-exec rm -rf -- {} +";
  /** A restored session whose reset clears the setup output and is killed. */
  const killedReset = async () => {
    await snapshot();
    const ws = workspace({
      cache: cacheOf(true),
      setup: { command: "echo run >> ../setups", timeoutSeconds: 30 },
    });
    // The overlay fails, then the reset that follows it dies mid-clean.
    let commandsSeen = commands.length;
    rewrite = ["tar -xzf", "false && tar -xzf"];
    const first = ws.ensureSeeded();
    await until(() => commands.length > commandsSeen);
    commandsSeen = commands.length;
    rewrite = [
      "record reset || exit 1;",
      "record reset || exit 1; rm -rf out; kill -9 $$$$;",
    ];
    await expect(first).rejects.toThrow(/seeding the sandbox/);
    expect(existsSync(join(remote, "out"))).toBe(false);
    expect(existsSync(join(remote, ".git"))).toBe(true);
    return ws;
  };

  it.each<[string, () => void]>([
    ["", () => {}],
    [
      ", and the next attempt is interrupted too",
      () => {
        drop = "tar -xzf";
      },
    ],
  ])("runs setup when a reset was killed mid-clean%s", async (name, next) => {
    const ws = await killedReset();
    next();
    if (name)
      await expect(ws.ensureSeeded()).rejects.toThrow("connection lost");
    await ws.ensureSeeded();
    expect(existsSync(join(base, "setups"))).toBe(true);
    expect(ws.setupRestored).toBe(false);
  });

  it("does not take an overlay's record for a reset", async () => {
    await snapshot();
    const ws = workspace({ cache: cacheOf(true) });
    rewrite = ["tar -xzf", "kill -9 $$$$; tar -xzf"];
    drop = clean;
    await expect(ws.ensureSeeded()).rejects.toThrow("connection lost");
    if (existsSync(record()))
      expect(readFileSync(record(), "utf8")).toMatch(/ run\n$/);
    await ws.ensureSeeded();
    expect(ws.setupRestored).toBe(true);
    expect(existsSync(record())).toBe(false);
  });

  // Which command of the reset dies: its second part, or its third and last.
  it.each<[string, number, string, string]>([
    ["a middle part", 2, "tar -xzf", "kill -9 $$$$; tar -xzf"],
    [
      "the last part, before its token",
      3,
      "&& git add -A -- .",
      "&& kill -9 $$$$ && git add -A -- .",
    ],
  ])(
    "runs setup when a reset was killed in %s",
    async (_n, at, match, to) => {
      // Three parts: any two of these are over one part's size.
      for (const file of ["big1", "big2", "big3"])
        put(project, file, "x".repeat(17 * 1024 * 1024));
      await snapshot();
      let parts = 0;
      const ws = workspace({
        cache: cacheOf(true),
        setup: { command: "echo run >> ../setups", timeoutSeconds: 30 },
        sandbox: {
          ...sandbox,
          exec: (command, cwd, options) => {
            // The overlay's first part is the first of these.
            if (command.includes("tar -xzf") && parts++ === at)
              rewrite = [match, to];
            return sandbox.exec(command, cwd, options);
          },
        },
      });
      rewrite = ["tar -xzf", "false && tar -xzf"];
      await expect(ws.ensureSeeded()).rejects.toThrow(/seeding the sandbox/);
      expect(parts).toBe(at + 1);
      expect(existsSync(join(remote, "out"))).toBe(false);
      await ws.ensureSeeded();
      expect(existsSync(join(base, "setups"))).toBe(true);
      expect(ws.setupRestored).toBe(false);
    },
    30_000,
  );

  it.each<[string, () => void]>([
    ["a file", () => put(remote, ".piship-seed.running", "mine\n")],
    [
      "a record line followed by text",
      () =>
        put(remote, ".piship-seed.running", `${"0".repeat(32)} 1 run\nmine`),
    ],
    [
      "a link",
      () => symlinkSync("/nowhere", join(remote, ".piship-seed.running")),
    ],
    [
      "a file beside an unfinished seed",
      () => {
        put(remote, ".piship-seed.started", "");
        put(remote, ".piship-seed.running", "mine\n");
      },
    ],
  ])("refuses, and keeps, %s of the record's name", async (_name, make) => {
    make();
    const read = () =>
      lstatSync(record()).isSymbolicLink()
        ? readlinkSync(record())
        : readFileSync(record(), "utf8");
    const before = read();
    await expect(workspace().ensureSeeded()).rejects.toThrow(/not empty/);
    expect(read()).toBe(before);
  });

  it("is not stopped by another instance's stale record", async () => {
    put(remote, ".piship-seed.running", `${"0".repeat(32)} 999999 run\n`);
    await workspace().ensureSeeded();
    expect(tree()).toContain("a.txt=a");
    expect(existsSync(record())).toBe(false);
  });

  it.each([
    [
      "another session's temporary record",
      `.piship-seed.running.${"0".repeat(32)}.7`,
    ],
    [
      "a file that only looks like one",
      `.piship-seed.running.${"z".repeat(32)}.bak`,
    ],
  ])("keeps %s, and refuses", async (_name, file) => {
    put(remote, file, "not ours");
    await expect(workspace().ensureSeeded()).rejects.toThrow(/not empty/);
    expect(readFileSync(join(remote, file), "utf8")).toBe("not ours");
  });

  it("leaves no record in a directory it refuses", async () => {
    put(remote, "foreign", "mine");
    await expect(workspace().ensureSeeded()).rejects.toThrow(/not empty/);
    expect(existsSync(record())).toBe(false);
  });

  /** A completed, lost seed, then a second attempt stuck before it moves. */
  const stuckRecovery = async (ws: RemoteWorkspace) => {
    await lost(ws);
    abandon = true;
    rewrite = [
      "old=$(mktemp",
      "touch ../started; while [ ! -e ../go ]; do sleep 0.05; done; old=$(mktemp",
    ];
    await expect(ws.ensureSeeded()).rejects.toThrow("connection lost");
    return running.at(-1) as ChildProcess;
  };
  const exited = (child: ChildProcess) =>
    until(() => child.exitCode !== null || child.signalCode !== null);

  it.each<[string, () => void]>([
    ["waits for the second", () => {}],
    [
      "cannot see the second",
      () => {
        if (!existsSync(record())) return;
        const [ours] = readFileSync(record(), "utf8").split(" ");
        writeFileSync(record(), `${ours} 999999 run\n`);
      },
    ],
  ])(
    "keeps the third attempt's seed when it %s",
    async (_name, hide) => {
      const ws = workspace();
      const second = await stuckRecovery(ws);
      hide();
      const release = setTimeout(
        () => writeFileSync(join(base, "go"), ""),
        1500,
      );
      await ws.ensureSeeded();
      put(remote, "agent.txt", "work");
      clearTimeout(release);
      writeFileSync(join(base, "go"), "");
      await exited(second);
      expect(tree()).toEqual([
        "a.txt=a",
        "agent.txt=work",
        "src/",
        "src/b.txt=b",
      ]);
    },
    20_000,
  );

  it("waits for a recovery that is still running", async () => {
    const ws = workspace({ seedSettleSeconds: 1 });
    await stuckRecovery(ws);
    await expect(ws.ensureSeeded()).rejects.toThrow(/still running/);
    writeFileSync(join(base, "go"), "");
  }, 20_000);

  it("saves no snapshot of a sandbox that holds an earlier copy", async () => {
    const saved: string[] = [];
    const extra = {
      setup: { command: "true", timeoutSeconds: 30 },
      snapshot: async () => ({ id: "s" }),
    };
    await workspace({ ...extra, cache: cacheOf(false, saved) }).ensureSeeded();
    expect(saved).toHaveLength(1);
    rmSync(remote, { recursive: true });
    mkdirSync(remote);
    const ws = workspace({ ...extra, cache: cacheOf(false, saved) });
    await lost(ws);
    await ws.ensureSeeded();
    expect(saved).toHaveLength(1);
  });
});
