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
      let script = command;
      if (rewrite && command.includes(rewrite[0])) {
        script = command.replace(...rewrite);
        rewrite = undefined;
      }
      const child = spawn("/bin/bash", ["-c", script], {
        cwd: remote,
        detached: true,
        env: { ...process.env, TMPDIR: join(base, "tmp") },
      });
      running.push(child);
      child.stdout?.on("data", options.onData);
      child.stderr?.on("data", options.onData);
      options.signal?.addEventListener("abort", () => {
        kill(child);
        reject(new Error("aborted"));
      });
      if (abandon && command.includes("tar -xzf")) {
        abandon = false;
        until(() => existsSync(join(base, "started"))).then(() =>
          reject(new Error("connection lost")),
        );
        return;
      }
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
const marker = () => join(remote, ".piship-seed.started");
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
    const first = token();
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
    ["a missing token", () => rmSync(join(remote, ".git/piship-seed.token"))],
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
    const [ours] = readFileSync(marker(), "utf8").split(" ");
    const other = spawn("sleep", ["30"], { detached: true });
    running.push(other);
    writeFileSync(marker(), `${ours} ${other.pid}\n`);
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
