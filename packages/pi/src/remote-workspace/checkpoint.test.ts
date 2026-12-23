import { execFileSync, spawn } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  readRemoteWorkspaceCheckpoint,
  remoteWorkspacePaths,
  writeRemoteWorkspacePulled,
} from "@piship/core";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { RemoteWorkspace } from "./checkpoint.js";
import type { SeedSandbox } from "./seed.js";

let base: string;
let project: string;
let remote: string;
let state: string;
let diffs: number;
let lastDiff: string;
let patch: string;
let failWrites: number;
let patchFails: boolean;
const warnings: string[] = [];
const notices: string[] = [];

beforeEach(() => {
  base = realpathSync(mkdtempSync(join(tmpdir(), "piship-ckpt-")));
  project = join(base, "project");
  remote = join(base, "remote");
  state = join(base, "state");
  for (const dir of [project, remote, state]) mkdirSync(dir);
  diffs = 0;
  patch = "";
  failWrites = 0;
  patchFails = false;
  warnings.length = 0;
  notices.length = 0;
});
afterEach(() => rmSync(base, { recursive: true, force: true }));

const git = (cwd: string, ...args: string[]) =>
  execFileSync("git", args, { cwd, encoding: "utf8" }).trim();
const initProject = () => {
  git(project, "init", "-q");
  writeFileSync(join(project, "a.txt"), "a");
};

/** The checkpoint commit the fake sandbox reports for its nth patch read. */
const commitId = (n: number) => n.toString(16).padStart(40, "0");

/** The remote is a local directory; the patch read answers from `patch`. */
const sandbox: SeedSandbox = {
  files: {
    read: async () => Buffer.alloc(0),
    write: async (path, data) => {
      if (failWrites-- > 0) throw new Error("network down");
      writeFileSync(join(remote, path.slice(project.length + 1)), data);
    },
    stat: async () => undefined,
  },
  exec: (command, _cwd, options) =>
    new Promise((resolve, reject) => {
      if (command.includes("commit-tree") && patchFails)
        return reject(new Error("the sandbox endpoint is unreachable"));
      if (command.includes("commit-tree")) {
        diffs++;
        lastDiff = command;
        options.onData(Buffer.from(`${commitId(diffs)}\n${patch}`));
        return resolve({ exitCode: 0 });
      }
      const child = spawn("/bin/bash", ["-c", command], { cwd: remote });
      child.stdout.on("data", options.onData);
      child.stderr.on("data", options.onData);
      options.signal?.addEventListener("abort", () => child.kill());
      child.on("close", (exitCode) => resolve({ exitCode }));
    }),
};

const workspace = (
  session: string,
  maxPatchBytes?: number,
  extra: Partial<ConstructorParameters<typeof RemoteWorkspace>[0]> = {},
) =>
  new RemoteWorkspace({
    sandbox,
    root: project,
    stateDir: state,
    session,
    command: "piship",
    decide: async () => "allow",
    protectedPaths: () => [],
    seeded: () => {},
    warn: (message) => warnings.push(message),
    notify: (message) => notices.push(message),
    checkpoints: true,
    ...(maxPatchBytes ? { maxPatchBytes } : {}),
    ...extra,
  });
const diff = (name: string) =>
  `diff --git a/${name} b/${name}\n--- a/${name}\n+++ b/${name}\n`;
const slot = () => remoteWorkspacePaths(state, project);

describe.skipIf(process.platform === "win32")("RemoteWorkspace", () => {
  it("takes the per-turn checkpoint only after something ran, and the last one always", async () => {
    initProject();
    const ws = workspace("s1");
    await ws.ensureSeeded();
    expect(notices[0]).toMatch(
      /^Uploading \d+ files? \([\d.]+ MiB\) to the sandbox$/,
    );
    expect(notices[1]).toMatch(/^Uploading to the sandbox: 1\/1 parts/);
    await ws.checkpoint();
    expect(diffs).toBe(0);
    patch = diff("a.txt");
    await ws.track(Promise.resolve());
    await ws.checkpoint();
    await ws.checkpoint();
    expect(diffs).toBe(1);
    expect(readFileSync(slot().patch, "utf8")).toBe(patch);
    expect(await ws.finish()).toMatch(
      /^1 file changed in the sandbox; run piship sandbox pull/,
    );
    expect(diffs).toBe(2);
  });

  const waitFor = async (found: () => boolean) => {
    for (let i = 0; i < 200 && !found(); i++)
      await new Promise((done) => setTimeout(done, 10));
    expect(found()).toBe(true);
  };

  it("shows no control sequence from the setup output", async () => {
    initProject();
    const ws = workspace("s1", undefined, {
      setup: {
        command: "printf '\\033]52;c;ZXZpbA==\\007\\033[2Jboom\\n'; exit 3",
        timeoutSeconds: 30,
      },
    });
    await ws.ensureSeeded();
    const shown = warnings.join("\n");
    expect(shown).toContain("boom");
    expect(shown.includes("\u001b") || shown.includes("\u0007")).toBe(false);
    expect(ws.setupFailure).toBeDefined();
  });

  it("takes no checkpoint and sends no refresh while the setup is still running", async () => {
    initProject();
    patch = diff("setup-made.txt");
    const ws = workspace("s1", undefined, {
      setup: { command: "sleep 0.6; echo done", timeoutSeconds: 30 },
    });
    const seeding = ws.ensureSeeded();
    await waitFor(() =>
      notices.some((line) => line.startsWith("Running setup")),
    );
    await ws.checkpoint(true);
    expect(await ws.refresh()).toBeUndefined();
    expect(diffs).toBe(0);
    expect(existsSync(slot().patch)).toBe(false);
    expect(await ws.finish()).toBeUndefined();
    await seeding;
    expect(diffs).toBe(0);
    // Once seeded, a checkpoint counts.
    await ws.checkpoint(true);
    expect(diffs).toBe(1);
  });

  it("cancels a running setup with the abort signal, runs it again on the next call, and says what is happening", async () => {
    initProject();
    const ws = workspace("s1", undefined, {
      setup: { command: "exec sleep 30", timeoutSeconds: 60 },
      setupHeartbeatMs: 40,
    });
    const abort = new AbortController();
    const seeding = ws.ensureSeeded(abort.signal);
    const failed = seeding.catch((error: unknown) => error);
    await waitFor(() =>
      notices.some((line) => line.startsWith("Still running setup")),
    );
    abort.abort();
    expect(String(await failed)).toMatch(/cancelled.*next tool call/);
    expect(ws.setupFailure).toBeUndefined();
    expect(warnings).toEqual([]);
    notices.length = 0;
    const again = new AbortController();
    const retry = ws.ensureSeeded(again.signal).catch(() => undefined);
    await waitFor(() =>
      notices.some((line) => line.startsWith("Running setup")),
    );
    again.abort();
    await retry;
  });

  it("cancels the upload with the abort signal and uploads again on the next call", async () => {
    initProject();
    const abort = new AbortController();
    let hang = true;
    let writing = false;
    const ws = workspace("s1", undefined, {
      sandbox: {
        ...sandbox,
        files: {
          ...sandbox.files,
          write: (path, data, options) =>
            hang
              ? new Promise((_, reject) => {
                  writing = true;
                  options?.signal?.addEventListener("abort", () =>
                    reject(new Error("aborted")),
                  );
                })
              : sandbox.files.write(path, data, options),
        },
      },
    });
    const seeding = ws.ensureSeeded(abort.signal).catch((error) => error);
    await waitFor(() => writing);
    abort.abort();
    expect(String(await seeding)).toMatch(/upload.*cancelled.*next tool call/);
    expect(ws.lookup()).toBeUndefined();
    hang = false;
    await ws.ensureSeeded();
    expect(ws.lookup()).toBeDefined();
  });

  it("says in one line what the seed left out, and warns when policy withheld most of the project", async () => {
    initProject();
    for (const name of ["b", "c"])
      writeFileSync(join(project, `${name}.txt`), name);
    const ws = workspace("s8", undefined, {
      decide: async (path) => (path.endsWith("a.txt") ? "allow" : "skip"),
    });
    await ws.ensureSeeded();
    const left = warnings.filter((line) => line.includes("Left out"));
    expect(left).toEqual([
      "Left out of the sandbox: 2 by policy (b.txt, c.txt). Policy withheld 2 of 3 project files, so the agent will not see most of the project.",
    ]);
    expect(notices.join("\n")).not.toContain("Your policy withheld");
    expect(ws.lookup()?.skipped(join(project, "b.txt"))).toBe("policy");

    notices.length = 0;
    rmSync(remote, { recursive: true });
    mkdirSync(remote);
    await workspace("s9", undefined, {
      decide: async (path) => (path.endsWith("b.txt") ? "skip" : "allow"),
    }).ensureSeeded();
    // A few files withheld are progress, not a warning, and are named.
    expect(notices.at(-1)).toBe(
      "Left out of the sandbox: 1 by policy (b.txt).",
    );
  });

  it("remembers a seed failure no retry can cure, and retries a transient one", async () => {
    const ws = workspace("s2");
    await expect(ws.ensureSeeded()).rejects.toThrow(/git work tree/);
    initProject();
    await expect(ws.ensureSeeded()).rejects.toThrow(/git work tree/);

    const other = workspace("s3");
    failWrites = 1;
    await expect(other.ensureSeeded()).rejects.toThrow(/network down/);
    await expect(other.ensureSeeded()).resolves.toBeUndefined();
  });

  it("returns what was lost when the final checkpoint fails, without a notice", async () => {
    initProject();
    const ws = workspace("s9");
    await ws.ensureSeeded();
    patchFails = true;
    expect(await ws.finish()).toBe(
      "The sandbox's changes could not be saved (the sandbox endpoint is unreachable). No earlier checkpoint holds any, so changes made in the sandbox this session are lost and there is nothing to pull.",
    );
    expect(ws.saved).toBe(false);
    expect(warnings).toEqual([]);
  });

  it("names the saved checkpoint when only the final one fails", async () => {
    initProject();
    const ws = workspace("s10");
    await ws.ensureSeeded();
    patch = diff("a.txt");
    await ws.track(Promise.resolve());
    await ws.checkpoint();
    expect(ws.saved).toBe(true);
    patchFails = true;
    expect(await ws.finish()).toBe(
      "The sandbox's latest changes could not be saved (the sandbox endpoint is unreachable); changes made after the last checkpoint are lost. Run piship sandbox pull to bring back the 1 file it saved.",
    );
    expect(readFileSync(slot().patch, "utf8")).toBe(patch);
  });

  it("refuses a checkpoint over the cap, warns once, and keeps the earlier one", async () => {
    initProject();
    const ws = workspace("s4", 100);
    await ws.ensureSeeded();
    patch = diff("a.txt");
    await ws.track(Promise.resolve());
    await ws.checkpoint();
    expect(readFileSync(slot().patch, "utf8")).toBe(patch);
    patch = diff("a.txt").repeat(10);
    await ws.track(Promise.resolve());
    await ws.checkpoint();
    await ws.checkpoint();
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/over the .*checkpoint cap/);
    expect(warnings[0]).toMatch(/last saved copy is kept/);
    expect(readFileSync(slot().patch, "utf8")).toBe(diff("a.txt"));
  });

  it("honours the manifest's seed limits and records its pull settings in the checkpoint", async () => {
    initProject();
    writeFileSync(join(project, "big.bin"), Buffer.alloc(2 * 1024 * 1024));
    const pull = { protectedFiles: "refuse", confirm: "required" } as const;
    const ws = workspace("s6", undefined, {
      seedLimits: { maxFileMiB: 1 },
      pull,
    });
    await ws.ensureSeeded();
    expect(existsSync(join(remote, "big.bin"))).toBe(false);
    expect(notices.at(-1)).toMatch(/1 over the per-file size cap/);
    patch = diff("a.txt");
    await ws.checkpoint(true);
    expect(JSON.parse(readFileSync(slot().meta, "utf8")).pull).toEqual(pull);

    const total = workspace("s7", undefined, {
      seedLimits: { maxTotalMiB: 1 },
    });
    writeFileSync(join(project, "big2.bin"), Buffer.alloc(1024 * 1024));
    writeFileSync(join(project, "big3.bin"), Buffer.alloc(1024 * 1024));
    await expect(total.ensureSeeded()).rejects.toThrow(
      /total cap.*\.gitignore/,
    );
  });

  it("parks its patch when another process holds the slot, and takes the slot back later", async () => {
    initProject();
    const ws = workspace("s5");
    await ws.ensureSeeded();
    patch = diff("a.txt");
    const lock = `${slot().dir}.lock`;
    mkdirSync(join(state, "sandbox-workspace"), { recursive: true });
    writeFileSync(lock, "");
    await ws.checkpoint(true);
    expect(existsSync(slot().patch)).toBe(false);
    expect(existsSync(join(state, "sandbox-workspace-parked", "s5"))).toBe(
      true,
    );
    // The agent undoes its work while the slot is still held: nothing stays parked.
    patch = "";
    await ws.checkpoint(true);
    expect(
      existsSync(
        remoteWorkspacePaths(
          join(state, "sandbox-workspace-parked", "s5"),
          project,
        ).dir,
      ),
    ).toBe(false);
    expect(await ws.finish()).toBeUndefined();
    patch = diff("a.txt");
    rmSync(lock);
    await ws.checkpoint(true);
    expect(readFileSync(slot().patch, "utf8")).toBe(patch);
    expect(existsSync(lock)).toBe(false);
  });

  it("records the checkpoint commit and diffs from it after its own patch was pulled", async () => {
    initProject();
    const ws = workspace("s6");
    await ws.ensureSeeded();
    patch = diff("a.txt");
    await ws.checkpoint(true);
    const first = commitId(1);
    expect(readRemoteWorkspaceCheckpoint(state, project)?.meta).toMatchObject({
      checkpointCommit: first,
    });
    // `sandbox pull` applied that patch and left its marker.
    writeRemoteWorkspacePulled(state, project, {
      session: "s6",
      checkpointCommit: first,
    });
    await ws.checkpoint(true);
    expect(lastDiff).toContain(`-p ${first}`);
    expect(lastDiff).toContain(`${first} "$c"`);
    expect(
      readRemoteWorkspaceCheckpoint(state, project)?.meta.checkpointCommit,
    ).toBe(commitId(2));
    // The marker was used up: the baseline stays where it moved.
    await ws.checkpoint(true);
    expect(lastDiff).toContain(`-p ${first}`);
  });

  it("never moves the baseline to a commit it did not record", async () => {
    initProject();
    const ws = workspace("s7");
    await ws.ensureSeeded();
    patch = diff("a.txt");
    await ws.checkpoint(true);
    const foreign = "f".repeat(40);
    writeRemoteWorkspacePulled(state, project, {
      session: "s7",
      checkpointCommit: foreign,
    });
    await ws.checkpoint(true);
    expect(lastDiff).not.toContain(foreign);
  });

  it("leaves a fresh lock alone and takes a stale one over without leftovers", async () => {
    initProject();
    const ws = workspace("s8");
    await ws.ensureSeeded();
    patch = diff("a.txt");
    const lock = `${slot().dir}.lock`;
    mkdirSync(join(state, "sandbox-workspace"), { recursive: true });
    writeFileSync(lock, "");
    await ws.checkpoint(true);
    expect(existsSync(lock)).toBe(true);
    expect(existsSync(slot().patch)).toBe(false);
    const old = new Date(Date.now() - 120_000);
    utimesSync(lock, old, old);
    await ws.checkpoint(true);
    expect(existsSync(slot().patch)).toBe(true);
    expect(existsSync(lock)).toBe(false);
    expect(
      readdirSync(join(state, "sandbox-workspace")).filter((n) =>
        n.includes(".lock"),
      ),
    ).toEqual([]);
  });
});

// Cancellation across callers that share one upload or setup. No shell: the
// sandbox is a fake whose upload settles when the test says so.
describe("RemoteWorkspace cancellation", () => {
  const deferred = () => {
    let resolve!: () => void;
    let reject!: (error: Error) => void;
    const promise = new Promise<void>((ok, no) => {
      resolve = ok;
      reject = no;
    });
    return { promise, resolve, reject };
  };
  const cancelled = () => new Error("aborted");

  /** The first upload is held until the test settles it; later ones succeed. */
  const held = (
    extra: Partial<ConstructorParameters<typeof RemoteWorkspace>[0]> = {},
  ) => {
    initProject();
    const started = deferred();
    const upload = deferred();
    const calls = { uploads: 0, setups: 0 };
    const ws = workspace("c1", undefined, {
      refresh: false,
      sandbox: {
        files: {
          ...sandbox.files,
          write: async (_path, _data, options) => {
            calls.uploads++;
            options?.signal?.throwIfAborted();
            if (calls.uploads > 1) return;
            started.resolve();
            await upload.promise;
          },
        },
        exec: async (command, _cwd, options) => {
          if (command === "install") {
            if (options.signal?.aborted) throw cancelled();
            calls.setups++;
          } else if (command !== "git status --porcelain")
            options.onData(Buffer.from(commitId(1)));
          return { exitCode: 0 };
        },
      },
      ...extra,
    });
    return { ws, calls, started: started.promise, upload };
  };
  const setup = { command: "install", timeoutSeconds: 30 };
  const settled = (work: Promise<void>) =>
    work.then(
      () => "ok",
      (error: Error) => error.message,
    );

  it("retries while the cancelled upload has not finished", async () => {
    const { ws, calls, started, upload } = held();
    const first = new AbortController();
    const a = settled(ws.ensureSeeded(first.signal));
    await started;
    first.abort();
    const b = settled(ws.ensureSeeded(new AbortController().signal));
    expect(calls.uploads).toBe(1);
    upload.reject(cancelled());
    expect(await a).toMatch(/upload.*cancelled/);
    expect(await b).toBe("ok");
    expect(calls.uploads).toBe(2);
  });

  it("does not hand a waiting retry the cancelled setup of an upload that succeeded", async () => {
    const { ws, calls, started, upload } = held({ setup });
    const first = new AbortController();
    const a = settled(ws.ensureSeeded(first.signal));
    await started;
    first.abort();
    const b = settled(ws.ensureSeeded(new AbortController().signal));
    upload.resolve();
    expect(await a).toMatch(/cancelled/);
    expect(await b).toBe("ok");
    expect(calls).toEqual({ uploads: 1, setups: 1 });
  });

  it("starts no upload for a caller that is already cancelled", async () => {
    const { ws, calls, upload } = held();
    upload.resolve();
    const gone = new AbortController();
    gone.abort();
    const a = settled(ws.ensureSeeded(gone.signal));
    const b = settled(ws.ensureSeeded(new AbortController().signal));
    expect(await a).toMatch(/cancelled/);
    expect(await b).toBe("ok");
    expect(calls.uploads).toBe(1);
  });

  it("lets a waiter that cancelled leave without taking later callers down", async () => {
    const { ws, started, upload } = held();
    const first = new AbortController();
    const second = new AbortController();
    const a = settled(ws.ensureSeeded(first.signal));
    await started;
    first.abort();
    const b = settled(ws.ensureSeeded(second.signal));
    const c = settled(ws.ensureSeeded(new AbortController().signal));
    second.abort();
    upload.reject(cancelled());
    expect(await a).toMatch(/cancelled/);
    expect(await b).toMatch(/cancelled/);
    expect(await c).toBe("ok");
  });

  it("starts the upload again for callers that joined one its initiator cancelled", async () => {
    const { ws, calls, started, upload } = held();
    const first = new AbortController();
    const a = settled(ws.ensureSeeded(first.signal));
    await started;
    const b = settled(ws.ensureSeeded(new AbortController().signal));
    const c = settled(ws.ensureSeeded());
    first.abort();
    upload.reject(cancelled());
    expect(await a).toMatch(/upload.*cancelled/);
    expect([await b, await c]).toEqual(["ok", "ok"]);
    expect(calls.uploads).toBe(2);
  });

  it("runs the setup again for callers that joined one its initiator cancelled", async () => {
    const running = deferred();
    const hold = deferred();
    let setups = 0;
    const { ws } = held({
      setup,
      sandbox: {
        files: { ...sandbox.files, write: async () => {} },
        exec: async (command, _cwd, options) => {
          if (command === "install") {
            if (++setups === 1) {
              running.resolve();
              await hold.promise;
            }
          } else if (command !== "git status --porcelain")
            options.onData(Buffer.from(commitId(1)));
          return { exitCode: 0 };
        },
      },
    });
    const first = new AbortController();
    const a = settled(ws.ensureSeeded(first.signal));
    await running.promise;
    const b = settled(ws.ensureSeeded(new AbortController().signal));
    first.abort();
    hold.reject(cancelled());
    expect(await a).toMatch(/setup was cancelled/);
    expect(await b).toBe("ok");
    expect(setups).toBe(2);
  });

  it("keeps a permanent refusal when its caller cancelled at the same moment", async () => {
    const deciding = deferred();
    const decision = deferred();
    const { ws, calls } = held({
      seedLimits: { maxTotalMiB: 1 },
      decide: async () => {
        deciding.resolve();
        await decision.promise;
        return "allow";
      },
    });
    writeFileSync(join(project, "big.bin"), Buffer.alloc(2 * 1024 * 1024));
    const first = new AbortController();
    const a = settled(ws.ensureSeeded(first.signal));
    await deciding.promise;
    const b = settled(ws.ensureSeeded(new AbortController().signal));
    first.abort();
    decision.resolve();
    const message = await a;
    expect(message).toMatch(/cancelled/);
    expect(message).not.toMatch(/next tool call/);
    expect(await b).toMatch(/total cap/);
    expect(await settled(ws.ensureSeeded())).toMatch(/total cap/);
    expect(calls.uploads).toBe(0);
  });
});
