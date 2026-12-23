// Seeds a remote workspace: the project's files, filtered by policy, go into
// the sandbox as tar.gz parts, which are extracted and committed as a baseline the
// session's changes are later diffed against.
import { execFile } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import { inspect, promisify } from "node:util";
import { gzip as gzipCallback } from "node:zlib";
import { printable } from "@piship/contracts";
import { resolveGit } from "@piship/core";
import type { ActiveSandbox } from "@piship/sandbox";
import { packTar, type TarEntry } from "./tar.js";

export const SEED_TOTAL_CAP = 200 * 1024 * 1024;
export const SEED_FILE_CAP = 50 * 1024 * 1024;
export const ARCHIVE = ".piship-seed.tar";
/** Written before the extract, removed once the baseline is committed: it marks a seed of ours that did not finish. */
export const MARKER = ".piship-seed.started";
/** The uploaded paths, NUL separated: an overlay removes what is not on this list. */
export const KEEP = ".piship-seed.keep";
/** Sent inside the last part: the uploaded paths as JSON, which the finish moves into `.git`, out of the baseline and every patch. */
export const UPLOADED = ".piship-seed.uploaded";
/** Sent inside the last part of an overlay: what the snapshot's seed uploaded and this one does not, NUL separated. */
export const DROP = ".piship-seed.drop";
/** Sent on a retry: what earlier attempts uploaded, as hashes of each path and content. */
export const EXPECTED = ".piship-seed.expected";
/**
 * "<token> <pid> <kind>" of the latest seed command, renamed into place before
 * it recovers, cleans or moves, and removed when the seed completes. Kind
 * `reset` means a reset was about to clean; anything else is `run`.
 */
export const RUNNING = ".piship-seed.running";
/** Written by the finish: which workspace instance completed this seed. Inside `.git`, so in no patch. */
const TOKEN_FILE = ".git/piship-seed.token";
/** How long a retry waits for an earlier attempt's command to end. */
const SETTLE_SECONDS = 60;
/** Where the snapshot keeps the list of uploaded paths, made before any agent acted. */
const LIST = ".git/piship-uploaded.json";
export const RESERVED = new Set([
  ARCHIVE,
  MARKER,
  KEEP,
  UPLOADED,
  DROP,
  EXPECTED,
  RUNNING,
]);
const EXTRACT_TIMEOUT_SECONDS = 300;
/** The upload of the whole project may be large: far longer than a file call. */
const UPLOAD_TIMEOUT_MS = 15 * 60 * 1000;
/** Uncompressed bytes (files and tar headers) in one uploaded part; a larger file is a part of its own. */
const PART_BYTES = 32 * 1024 * 1024;
/** Files inspected or read at once. */
const CONCURRENCY = 32;
const gzip = promisify(gzipCallback);

export type SeedSkipReason =
  | "policy"
  | "symlink"
  | "git"
  | "outside"
  | "not-file"
  | "reserved"
  | "too-large";

/** A seed failure a retry cannot cure: it is remembered and not repeated. */
export class SeedRefused extends Error {}

export interface SeedResult {
  /** The host's HEAD, or null before the first commit. */
  readonly baseHead: string | null;
  /**
   * The baseline commit made in the sandbox. It moves (one new commit) when a
   * policy-skipped file is uploaded later, so that file is not a change.
   */
  baselineCommit: string;
  /** Workspace-relative paths uploaded. */
  readonly uploaded: readonly string[];
  readonly skipped: readonly { path: string; reason: SeedSkipReason }[];
  /** What the seed left out and why, and how to add one such file later. */
  readonly lookup: SeedLookup;
}

export type SeedSandbox = Pick<ActiveSandbox, "exec"> & {
  readonly files: NonNullable<ActiveSandbox["files"]>;
};

/**
 * What one workspace instance keeps across its seed attempts, so that a retry
 * can recognise a seed it completed itself whose result never came back. In
 * memory only. The token says which instance made a tree; it is no credential.
 */
export interface SeedOwnership {
  readonly token: string;
  /** "<path id> <content id>" of each uploaded file, "<path id> d" of its directories. */
  readonly sent: Set<string>;
  /** An earlier attempt may have reached the sandbox. */
  attempted: boolean;
  /** How often the command that commits the baseline was sent. */
  finishes: number;
  /** An earlier tree may have been moved aside, so it is still in the sandbox. */
  moved: boolean;
  /** A reset is known to have reached its clean: no overlay from then on. */
  resetRan: boolean;
}

export const seedOwnership = (): SeedOwnership => ({
  token: randomBytes(16).toString("hex"),
  sent: new Set(),
  attempted: false,
  finishes: 0,
  moved: false,
  resetRan: false,
});

/** The sandbox could not say an earlier command has ended: try again later. */
export class SeedBusy extends Error {}

/** A sandbox that traces commands, or a backend that quotes one, may echo the token. */
function redact(error: unknown, token: string): void {
  if (!(error instanceof Error)) return;
  const hide = (key: "message" | "stack" | "cause", value: unknown) => {
    try {
      // Shadows a read-only getter too, such as a DOMException's.
      Object.defineProperty(error, key, { value, configurable: true });
    } catch {
      // A frozen error stays as it is: it must reach the caller.
    }
  };
  for (const key of ["message", "stack"] as const) {
    const value = error[key];
    if (value?.includes(token)) hide(key, value.replaceAll(token, "[token]"));
  }
  const all = { depth: Infinity, maxStringLength: Infinity };
  if (inspect(error.cause, all).includes(token)) hide("cause", undefined);
}

/** `git hash-object` of these bytes: what the sandbox compares with. */
const blobId = (data: Buffer | string) =>
  createHash("sha1")
    .update(`blob ${Buffer.byteLength(data)}\0`)
    .update(data)
    .digest("hex");

function recordSent(sent: Set<string>, path: string, data: Buffer): void {
  sent.add(`${blobId(path)} ${blobId(data)}`);
  const segments = path.split("/");
  for (let end = 1; end < segments.length; end++)
    sent.add(`${blobId(segments.slice(0, end).join("/"))} d`);
}

/**
 * Waits for the latest earlier command, then says whether a reset of ours ran.
 * The process is ours only while its command line holds the token, so a reused
 * pid is not waited for.
 */
const settle = (token: string, seconds: number) => `
record() { [ -f ${RUNNING} ] && [ ! -L ${RUNNING} ] && read -r t p k < ${RUNNING} && [ "$t" = ${token} ]; }
if record; then
  alive() {
    if [ -r "/proc/$p/cmdline" ]; then grep -qaF ${token} "/proc/$p/cmdline"
    else ps -ww -p "$p" -o args= 2>/dev/null | grep -qF ${token}; fi
  }
  n=0
  while [ "$p" != "$$" ] && alive; do
    [ "$n" -lt ${seconds} ] || { echo piship-still-running; exit 1; }
    sleep 1; n=$((n+1))
  done
fi
if { record && [ "$k" = reset ]; } || [ "$(cat ${TOKEN_FILE} 2>/dev/null)" = ${token} ]; then echo piship-reset-ran; fi`;

/**
 * The start of every seed command. A file of the record's name that is not a
 * record is someone else's: it is left alone and the directory refused.
 */
const announce = (
  token: string,
) => `if { [ -e ${RUNNING} ] || [ -L ${RUNNING} ]; } && ! { [ -f ${RUNNING} ] && [ ! -L ${RUNNING} ] && [ "$(wc -l < ${RUNNING})" -eq 1 ] && [ "$(grep -c '' ${RUNNING})" -eq 1 ] && grep -qxE '[0-9a-f]{32} [0-9]+ [a-z]+' ${RUNNING}; }; then echo piship-workdir-not-empty; exit 1; fi
record() { echo "${token} $$ $1" > ${RUNNING}.${token}.$$ && mv -f -- ${RUNNING}.${token}.$$ ${RUNNING}; }
mine() { read -r t p k 2>/dev/null < ${RUNNING} && [ "$t $p" = "${token} $$" ]; }
rm -f -- ${RUNNING}.${token}.*
record run || exit 1`;

/**
 * A seed this instance completed: when everything beside `.git` is something it
 * uploaded, unchanged, the tree moves out of the workspace (nothing is
 * deleted, so a file that appears meanwhile survives too). Anything else, or
 * anything that cannot be read, leaves it all for the emptiness check.
 * shortcut: a few processes per file; batch them if a large retry times out.
 */
const RECOVER = [
  `list() { find . -mindepth 1 \\( -path ./.git -o -path ./${ARCHIVE} -o -path ./${MARKER} -o -path ./${EXPECTED} -o -path ./${RUNNING} \\) -prune -o -exec sh -c '`,
  "for p; do",
  // biome-ignore lint/suspicious/noTemplateCurlyInString: shell expansion
  '  k=$(printf %s "${p#./}" | git hash-object --stdin) || exit 1',
  '  if [ -L "$p" ]; then echo other',
  '  elif [ -d "$p" ]; then echo "$k d"',
  '  elif [ -f "$p" ]; then b=$(git hash-object --no-filters -- "$p") || exit 1; echo "$k $b"',
  "  else echo other; fi",
  "done' sh {} +; }",
  // grep status 1: every line is on the list; 2 is an error and refuses.
  `ours() { have=$(list) || return 1; printf '%s\\n' "$have" | grep -qvxF -f ${EXPECTED}; [ $? -eq 1 ]; }`,
].join("\n");

// Once verified, a failure is reported as one (and retried), never as a
// directory that is not ours. `mine`: a later command has not taken over.
// `.git` is copied, then removed with the token last, so that an interrupted
// move across file systems still shows whose tree it is.
const recover = (token: string) => `${RECOVER}
inside() { case "$(cd -- "$1" && pwd -P)/" in "$(pwd -P)"/*) return 0 ;; esac; return 1; }
destination() {
  old=$(mktemp -d "\${TMPDIR:-/tmp}/piship-old-seed.XXXXXX") || return 1
  inside "$old" || return 0
  rmdir "$old" && old=$(mktemp -d /tmp/piship-old-seed.XXXXXX) && ! inside "$old"
}
if [ -d .git ] && [ ! -L .git ] && [ "$(cat ${TOKEN_FILE} 2>/dev/null)" = ${token} ] && ours; then
  { destination && echo "piship-moving:$old" && mine &&
    find . -mindepth 1 -maxdepth 1 ! -name .git ! -name ${ARCHIVE} ! -name ${MARKER} ! -name ${EXPECTED} ! -name ${RUNNING} -exec sh -c 'for p; do mv -- "$p" "$0/" || exit 1; done' "$old" {} + &&
    mine && cp -Rp .git "$old/" &&
    find .git -mindepth 1 -maxdepth 1 ! -name ${TOKEN_FILE.slice(5)} -exec rm -rf -- {} + &&
    rm -f ${TOKEN_FILE} && rmdir .git && moved=1 && echo "piship-moved:$old"; } || { echo piship-recover-failed; exit 1; }
fi`;

function git(root: string, args: string[]): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    execFile(
      resolveGit(),
      args,
      { cwd: root, encoding: "buffer", maxBuffer: 256 * 1024 * 1024 },
      (error, stdout) => (error ? reject(error) : resolve(stdout)),
    );
  });
}

/**
 * How the project reaches the sandbox. `fresh`: into an empty directory.
 * `overlay`: over the tree a snapshot of this host's own earlier seed holds
 * (the project, its `.git`, and the setup command's ignored output): the
 * files are extracted over it, what is not uploaded and not ignored is
 * removed, and the baseline is made anew. `reset`: clean an overlay that
 * failed, then seed as `fresh`.
 */
export type SeedMode = "fresh" | "overlay" | "reset";

// The extract and baseline, as specified: PREPARE runs with the first part,
// EXTRACT with each, FINISH with the last. Each tool is checked first so a
// template without it fails with its name.
const CLEAN = `find . -mindepth 1 -maxdepth 1 ! -name ${ARCHIVE} ! -name ${MARKER} ! -name ${RUNNING} -exec rm -rf -- {} +`;
const TOOLS =
  'for t in tar gzip git; do command -v $t >/dev/null 2>&1 || { echo "piship-missing-tool:$t"; exit 127; }; done';
const prepare = (mode: SeedMode, token: string, completed: boolean) => {
  const mark = `: > ${MARKER}`;
  if (mode === "overlay") return [mark];
  // Our own unfinished seed (the marker) is cleaned and redone, and our own
  // finished one is moved aside. A reset cleans anything else too, unless it
  // has just moved our tree: what appeared since is not ours to remove.
  const own = `[ "$(cat ${TOKEN_FILE} 2>/dev/null)" = ${token} ]`;
  const clean =
    mode === "reset"
      ? `if [ -e ${MARKER} ] || { [ -z "$moved" ] && ! ${own}; }; then mine && record reset || exit 1; ${CLEAN}; fi`
      : `if [ -e ${MARKER} ]; then mine || exit 1; ${CLEAN}; fi`;
  return [
    "moved=",
    // Before the clean, so a finished seed is judged while it has no marker.
    ...(completed ? [`{ [ -e ${MARKER} ] || { ${recover(token)}\n}; }`] : []),
    clean,
    `rm -f ${EXPECTED}`,
    // The baseline holds exactly the project: a workdir with anything else in
    // it (a home directory's dotfiles) is refused.
    `[ -z "$(ls -A | grep -v -e '^\\.piship-seed\\.tar$' -e '^\\.piship-seed\\.started$' -e '^\\.piship-seed\\.running$')" ] || { rm -f ${RUNNING}; echo "piship-workdir-not-empty"; exit 1; }`,
    mark,
  ];
};
const EXTRACT = `tar -xzf ${ARCHIVE} && rm -f ${ARCHIVE}`;
// Two temporary indexes, one of the uploaded paths and one of every file git
// would add: the second minus the first is what is neither uploaded nor
// ignored, which the project no longer has.
const REMOVE_STALE = [
  // What the snapshot's seed uploaded and this one does not, whatever .gitignore says.
  `xargs -0 rm -f -- < ${DROP}`,
  `rm -f ${DROP}`,
  'idx="$(git rev-parse --git-dir)/piship-keep.idx"',
  'export GIT_INDEX_FILE="$idx"',
  'rm -f "$idx"',
  `git update-index --add -z --stdin < ${KEEP}`,
  'keep="$(git write-tree)"',
  'rm -f "$idx"',
  `git add -A -- . ':(exclude)${MARKER}' ':(exclude)${KEEP}' ':(exclude)${UPLOADED}' ':(exclude)${RUNNING}'`,
  'all="$(git write-tree)"',
  'rm -f "$idx"',
  "unset GIT_INDEX_FILE",
  // GNU xargs runs rm once with no operands, which is a no-op with -f.
  'git diff-tree -r --name-only --diff-filter=A -z "$keep" "$all" | xargs -0 rm -f --',
];
const finish = (mode: SeedMode, autocrlf: boolean, token: string) => [
  ...(mode === "overlay" ? [...REMOVE_STALE, "rm -rf .git"] : []),
  "git init -q",
  // The host checks out CRLF and stores LF: the sandbox stores LF too, so a
  // tool there that writes LF changes only the lines it changed.
  ...(autocrlf ? ["git config core.autocrlf input"] : []),
  `mv ${UPLOADED} ${LIST}`,
  `git add -A -- . ':(exclude)${MARKER}' ':(exclude)${KEEP}' ':(exclude)${RUNNING}'`,
  "git -c user.name=piship -c user.email=piship@invalid -c commit.gpgsign=false commit -q --allow-empty -m piship-baseline",
  // Not after an overlay: its tree also holds the setup output, so a reset
  // that follows it cleans as before instead of verifying.
  ...(mode === "overlay" ? [] : [`echo ${token} > ${TOKEN_FILE}`]),
  `rm -f ${MARKER} ${KEEP} ${RUNNING}`,
  "git rev-parse HEAD",
];

/** A path the seed could have uploaded: anything else in a list from the sandbox is not trusted. */
function uploadable(path: unknown): path is string {
  if (typeof path !== "string" || path.includes("\0")) return false;
  const segments = path.split("/");
  return !(
    RESERVED.has(path) ||
    path.startsWith("/") ||
    path.includes("\\") ||
    segments.some(
      (s) => s === ".." || s === "." || s === "" || s.toLowerCase() === ".git",
    )
  );
}

/**
 * The paths the snapshot's seed uploaded, or undefined when the list is
 * missing or malformed: the overlay then cannot tell what is stale, and the
 * sandbox is reset instead of trusted in part.
 */
async function readUploadedList(
  sandbox: SeedSandbox,
  root: string,
  signal: AbortSignal | undefined,
): Promise<string[] | undefined> {
  try {
    const data = await sandbox.files.read(
      join(root, ...LIST.split("/")),
      signal ? { signal } : {},
    );
    const value = JSON.parse(data.toString("utf8")) as {
      version?: unknown;
      paths?: unknown;
    } | null;
    if (value?.version !== 1 || !Array.isArray(value.paths)) return undefined;
    return value.paths.every(uploadable)
      ? (value.paths as string[])
      : undefined;
  } catch {
    return undefined;
  }
}

/** How long an adopt's clean-up may wait on the sandbox. */
const CLEANUP_TIMEOUT_MS = 30_000;
const quote = (value: string) => `'${value.replaceAll("'", `'"'"'`)}'`;

/** What the seed left out and why, and how to add one such file later. */
export interface SeedLookup {
  /** The seed's reason for leaving a host path out of the sandbox. */
  skipped(hostPath: string): SeedSkipReason | undefined;
  /** Upload one policy-skipped file whose read was just approved, as part of the baseline. */
  adopt(hostPath: string, signal?: AbortSignal): Promise<void>;
  /**
   * Workspace-relative paths an adopt may have left in the sandbox without
   * their baseline: a checkpoint leaves them out, so host content never
   * reaches the patch.
   */
  pending(): string[];
}

/** Human text for a skip reason, finishing "<path> is not in the sandbox: it is ...". */
export function skipExplanation(reason: SeedSkipReason): string {
  switch (reason) {
    case "policy":
      return "withheld by policy when the sandbox was seeded";
    case "symlink":
      return "a symlink, which the sandbox copy leaves out; use the path it points to";
    case "too-large":
      return "over the per-file upload cap (sandbox.remote.seed.maxFileMiB); ask for a smaller file or raise the cap";
    case "git":
      return "inside .git, which the sandbox builds for itself";
    case "outside":
      return "reached through a path that leaves the project, so it was left out";
    case "not-file":
      return "a directory or submodule, which the sandbox copy leaves out";
    case "reserved":
      return "a name PiShip reserves for seeding the sandbox";
  }
}

const size = (bytes: number) =>
  bytes >= 1024 * 1024 ? `${bytes / 1024 / 1024} MiB` : `${bytes} bytes`;

export async function seedRemoteWorkspace(
  ...[sandbox, projectRoot, decide, options = {}]: Parameters<typeof seed>
): Promise<SeedResult> {
  const own = options.own ?? seedOwnership();
  try {
    return await seed(sandbox, projectRoot, decide, { ...options, own });
  } catch (error) {
    redact(error, own.token);
    throw error;
  }
}

async function seed(
  sandbox: SeedSandbox,
  projectRoot: string,
  decide: (absolutePath: string) => Promise<"allow" | "skip">,
  options: {
    signal?: AbortSignal;
    /** Smaller or larger caps than the documented defaults (the manifest sets them, in bytes here). */
    caps?: { totalCap: number; fileCap: number };
    /** One line before the upload, which can take a while. */
    progress?: (message: string) => void;
    /** Where the project goes; default `fresh`. */
    mode?: SeedMode;
    /** Kept by the caller across attempts. */
    own?: SeedOwnership;
    /** Tests only: a shorter wait for an earlier attempt's command. */
    settleSeconds?: number;
  } = {},
): Promise<SeedResult> {
  const root = await realpath(projectRoot);
  let mode = options.mode ?? "fresh";
  let listing: Buffer;
  try {
    listing = await git(root, ["ls-files", "-co", "--exclude-standard", "-z"]);
  } catch {
    throw new SeedRefused(
      "a remote workspace needs the project to be a git work tree, and git could not list its files; run git init in the project, then try again",
    );
  }
  const own = options.own ?? seedOwnership();
  const retry = own.attempted;
  // Only the command that commits the baseline can leave a finished seed.
  const completed = own.finishes > 0;
  const expected = [...own.sent];
  if (retry) {
    const seconds = options.settleSeconds ?? SETTLE_SECONDS;
    let output = "";
    const settled = await sandbox.exec(settle(own.token, seconds), root, {
      onData: (chunk) => {
        output += chunk.toString("utf8");
      },
      timeout: seconds + 30,
      ...(options.signal ? { signal: options.signal } : {}),
    });
    // Not a refusal: the next call waits again.
    if (settled.exitCode !== 0)
      throw new SeedBusy(
        output.includes("piship-still-running")
          ? "an earlier upload is still running in the sandbox; try again shortly"
          : `the sandbox could not check an earlier upload (exit ${settled.exitCode})`,
      );
    if (output.includes("piship-reset-ran")) own.resetRan = true;
  }
  // What a reset cleared, an overlay would take for still being there.
  if (mode === "overlay" && own.resetRan) mode = "reset";
  const previous =
    mode === "overlay"
      ? await readUploadedList(sandbox, root, options.signal)
      : undefined;
  if (mode === "overlay" && !previous)
    throw new Error(
      "the cached sandbox does not say what it was seeded with, so it cannot be overlaid",
    );
  const autocrlf = await git(root, ["config", "--get", "core.autocrlf"])
    .then((out) => out.toString("utf8").trim().toLowerCase() === "true")
    .catch(() => false);
  const baseHead = await git(root, ["rev-parse", "HEAD"])
    .then((out) => out.toString("utf8").trim() || null)
    .catch(() => null);

  // A tracked file's mode is git's, on every platform: a Windows checkout has
  // no exec bit to read, and a later chmod would show up as a change.
  const indexModes = new Map<string, number>();
  const staged = await git(root, ["ls-files", "-s", "-z"]).catch(() =>
    Buffer.alloc(0),
  );
  for (const record of staged.toString("utf8").split("\0")) {
    const found = /^(\d{6}) [0-9a-f]+ \d\t(.*)$/s.exec(record);
    if (found?.[2])
      indexModes.set(found[2], found[1] === "100755" ? 0o755 : 0o644);
  }
  const modeOf = (path: string, info: { mode: number }) =>
    indexModes.get(path) ??
    (process.platform !== "win32" && info.mode & 0o111 ? 0o755 : 0o644);

  const totalCap = options.caps?.totalCap ?? SEED_TOTAL_CAP;
  const fileCap = options.caps?.fileCap ?? SEED_FILE_CAP;
  const skipped: { path: string; reason: SeedSkipReason }[] = [];
  interface Candidate {
    path: string;
    absolute: string;
    mode: number;
    size: number;
  }
  // Decide one listed path: a file to upload, a reason to leave it out, or
  // nothing (tracked but deleted).
  const inspect = async (
    path: string,
  ): Promise<Candidate | SeedSkipReason | undefined> => {
    const segments = path.split("/");
    if (segments.some((s) => s.toLowerCase() === ".git")) return "git";
    if (RESERVED.has(path)) return "reserved";
    if (
      path.startsWith("/") ||
      path.includes("\\") ||
      segments.some((s) => s === ".." || s === "." || s === "")
    )
      return "outside";
    const absolute = join(root, ...segments);
    const info = await lstat(absolute).catch(() => undefined);
    if (!info) return undefined; // tracked but deleted
    if (info.isSymbolicLink()) return "symlink";
    if (!info.isFile()) return "not-file"; // a directory, such as a submodule
    // A symlinked directory on the way would lead outside the project.
    const real = await realpath(absolute).catch(() => undefined);
    if (
      real === undefined ||
      relative(root, real).split(sep).join("/") !== path
    )
      return "outside";
    if ((await decide(absolute)) !== "allow") return "policy";
    if (info.size > fileCap) return "too-large";
    return { path, absolute, mode: modeOf(path, info), size: info.size };
  };
  // Only metadata is held here; the bytes are read part by part below.
  const files: Candidate[] = [];
  let total = 0;
  const paths = [...new Set(listing.toString("utf8").split("\0"))].filter(
    Boolean,
  );
  for (let at = 0; at < paths.length; at += CONCURRENCY) {
    const batch = paths.slice(at, at + CONCURRENCY);
    const found = await Promise.all(batch.map(inspect));
    found.forEach((item, i) => {
      if (typeof item === "string")
        skipped.push({ path: batch[i] as string, reason: item });
      else if (item) files.push(item);
    });
    for (const item of found) {
      if (typeof item !== "object") continue;
      total += item.size;
      if (total > totalCap)
        throw new SeedRefused(
          `the files uploaded to the sandbox (those git tracks or does not ignore, and policy allows) are over the ${size(totalCap)} total cap of the remote workspace seed; add the large directories to .gitignore, then try again`,
        );
    }
  }

  // Several tar.gz parts of bounded size, uploaded and extracted one after
  // another, so memory is about one part and not the project.
  const parts: Candidate[][] = [[]];
  let partBytes = 0;
  for (const file of files) {
    const weight = file.size + 512; // the tar header counts
    const current = parts.at(-1) as Candidate[];
    if (current.length && partBytes + weight > PART_BYTES) {
      parts.push([]);
      partBytes = 0;
    }
    (parts.at(-1) as Candidate[]).push(file);
    partBytes += weight;
  }
  const mib = (bytes: number) => (bytes / 1024 / 1024).toFixed(1);
  const uploaded: string[] = [];
  let sent = 0;
  let commit = "";
  // Said before the first part, so a large seed does not start silent.
  options.progress?.(
    `Uploading ${files.length} file${files.length === 1 ? "" : "s"} (${mib(total)} MiB) to the sandbox`,
  );
  for (const [index, part] of parts.entries()) {
    const entries: TarEntry[] = [];
    for (let at = 0; at < part.length; at += CONCURRENCY) {
      const batch = await Promise.all(
        part.slice(at, at + CONCURRENCY).map(async (file) => {
          try {
            return {
              path: file.path,
              mode: file.mode,
              data: await readFile(file.absolute),
            };
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code === "ENOENT")
              return undefined; // deleted since it was listed
            throw error;
          }
        }),
      );
      for (const entry of batch) if (entry) entries.push(entry);
    }
    const last = index === parts.length - 1;
    const partPaths = entries.map((entry) => entry.path);
    const now = [...uploaded, ...partPaths];
    if (last) {
      const keep = new Set(now);
      const drop = (previous ?? []).filter((path) => !keep.has(path));
      entries.push(
        {
          path: UPLOADED,
          mode: 0o600,
          data: Buffer.from(JSON.stringify({ version: 1, paths: now })),
        },
        ...(mode === "overlay"
          ? [
              {
                path: DROP,
                mode: 0o600,
                data: Buffer.from(drop.map((path) => `${path}\0`).join("")),
              },
            ]
          : []),
      );
    }
    let packed: Buffer;
    try {
      packed = packTar(entries);
    } catch (error) {
      // The same files pack the same way: a retry cannot cure it.
      throw new SeedRefused(
        `the project's files cannot be packed for the sandbox (${(error as Error).message})`,
      );
    }
    for (const entry of entries)
      if (!RESERVED.has(entry.path))
        recordSent(own.sent, entry.path, entry.data);
    const recovering = index === 0 && completed && mode !== "overlay";
    if (recovering)
      await sandbox.files.write(
        join(root, EXPECTED),
        // The empty last line lets an empty tree match.
        Buffer.from(`${expected.join("\n")}\n\n`),
        options.signal ? { signal: options.signal } : {},
      );
    await sandbox.files.write(
      join(root, ARCHIVE),
      await gzip(packed, { level: 1 }),
      {
        timeoutMs: UPLOAD_TIMEOUT_MS,
        ...(options.signal ? { signal: options.signal } : {}),
      },
    );
    if (last && mode === "overlay")
      await sandbox.files.write(
        join(root, KEEP),
        Buffer.from(now.map((path) => `${path}\0`).join(""), "utf8"),
        options.signal ? { signal: options.signal } : {},
      );
    let output = "";
    own.attempted = true;
    if (last) own.finishes++;
    // Until the output says otherwise, a recovery may have moved a tree.
    const movedBefore = own.moved;
    if (recovering) own.moved = true;
    const unmoved = () => {
      const to = /piship-moving:(.+)/.exec(output)?.[1];
      return output.includes("piship-recover-failed") ||
        (to && !output.includes("piship-moved:"))
        ? new Error(
            `could not move the earlier upload aside in the sandbox${to ? `; part of it may be in ${printable(to)}` : ""}; the next call tries again`,
          )
        : undefined;
    };
    const running = sandbox.exec(
      [
        TOOLS,
        `${announce(own.token)}\n${[
          ...(index === 0 ? prepare(mode, own.token, completed) : []),
          EXTRACT,
          ...(last ? finish(mode, autocrlf, own.token) : []),
        ].join(" && ")}`,
      ].join(" && "),
      root,
      {
        onData: (chunk) => {
          output += chunk.toString("utf8");
        },
        timeout: recovering
          ? UPLOAD_TIMEOUT_MS / 1000
          : EXTRACT_TIMEOUT_SECONDS,
        ...(options.signal ? { signal: options.signal } : {}),
      },
    );
    const result = await running.catch((error: unknown) => {
      throw unmoved() ?? error;
    });
    if (!output.includes("piship-moving:")) own.moved = movedBefore;
    const failed = unmoved();
    if (failed) throw failed;
    const moved = /piship-moved:(.+)/.exec(output)?.[1];
    if (moved)
      options.progress?.(
        `An earlier upload had finished without reporting back; its copy was moved to ${printable(moved)} in the sandbox`,
      );
    if (output.includes("piship-workdir-not-empty"))
      throw new SeedRefused(
        "the sandbox's project directory is not empty, so the remote workspace cannot start from a clean baseline; set sandbox.workdir to a new directory",
      );
    const missing = /piship-missing-tool:(\w+)/.exec(output);
    if (missing)
      throw new SeedRefused(
        `the sandbox has no ${missing[1]}, which a remote workspace needs; use a template that includes tar, gzip and git`,
      );
    commit = output.trim().split(/\s+/).at(-1) ?? "";
    if (result.exitCode !== 0 || (last && !/^[0-9a-f]{40,64}$/.test(commit)))
      throw new Error(
        `seeding the sandbox failed (exit ${result.exitCode}): ${printable(output.replaceAll(own.token, "[token]").trim().slice(-300))}`,
      );
    // A reset's first part cleans. Later parts replace its record, so the
    // result that came back is what remembers it.
    if (mode === "reset") own.resetRan = true;
    uploaded.push(...partPaths);
    sent += part.reduce((n, file) => n + file.size, 0);
    options.progress?.(
      `Uploading to the sandbox: ${index + 1}/${parts.length} parts, ${mib(sent)} of ${mib(total)} MiB`,
    );
  }
  const reasons = new Map(skipped.map((item) => [item.path, item.reason]));
  const relativeOf = (hostPath: string) =>
    relative(root, hostPath).split(sep).join("/");
  let chain: Promise<unknown> = Promise.resolve();
  // Paths an adopt wrote whose baseline did not follow, with the bytes it
  // wrote. What is there now is the adopt's own while it is those bytes or a
  // truncated start of them (an upload that died partway); anything else is
  // the agent's file. shortcut: an agent file that is a byte-for-byte start of
  // the host file (an empty file, say) counts as the adopt's; tell them apart
  // by a sandbox-side marker if that ever matters.
  const unbaselined = new Map<string, Buffer>();
  const leftByAdopt = (bytes: Buffer, wrote: Buffer) =>
    bytes.length <= wrote.length &&
    wrote.subarray(0, bytes.length).equals(bytes);
  /**
   * Whether the file at `path` is what the adopt left there: absent counts as
   * ours too. Undefined when the sandbox could not say. The size comes first,
   * so a larger agent file is never read.
   */
  const leftThere = async (
    path: string,
    wrote: Buffer,
    signal: AbortSignal,
  ): Promise<"absent" | "ours" | "agent"> => {
    const target = join(root, path);
    const info = await sandbox.files.stat(target, { signal });
    if (!info) return "absent";
    if (info.size > wrote.length) return "agent";
    const bytes = await sandbox.files
      .read(target, { signal })
      .catch((error: unknown) => {
        if ((error as { code?: string })?.code === "ENOENT") return undefined;
        throw error;
      });
    if (bytes === undefined) return "absent";
    return leftByAdopt(bytes, wrote) ? "ours" : "agent";
  };
  // Whether the adopt writes the file: never over a file the agent made there.
  const ours = async (path: string, signal: AbortSignal | undefined) => {
    const options = signal ? { signal } : {};
    const wrote = unbaselined.get(path);
    if (wrote === undefined)
      return !(await sandbox.files.stat(join(root, path), options));
    const there = await leftThere(
      path,
      wrote,
      signal
        ? AbortSignal.any([signal, AbortSignal.timeout(CLEANUP_TIMEOUT_MS)])
        : AbortSignal.timeout(CLEANUP_TIMEOUT_MS),
    );
    if (there !== "agent") return true;
    // The agent replaced it: keep the agent's file, unbaselined, so the patch
    // holds the agent's content and never the host's.
    unbaselined.delete(path);
    return false;
  };
  // After a failed write or baseline: remove what the adopt left, so an
  // unbaselined host copy cannot reach the patch even if the read is never
  // retried. Never removes the agent's file; whatever cannot be decided now
  // stays in `unbaselined` (and out of checkpoints) for the next call. Bounded
  // on its own: the call's signal has already fired or does not matter here.
  const cleanUp = async (path: string, wrote: Buffer) => {
    const there = await leftThere(
      path,
      wrote,
      AbortSignal.timeout(CLEANUP_TIMEOUT_MS),
    ).catch(() => undefined);
    if (there === undefined) return;
    if (there === "ours") {
      // The size check runs again just before the removal, so an agent file
      // written since the read and larger than the write is kept. An agent
      // write of at most that size in that instant would still be removed.
      const removed = await sandbox
        .exec(
          `p=${quote(path)}; [ -e "$p" ] || exit 0; n=$(wc -c < "$p") || exit 1; [ "$n" -le ${wrote.length} ] || exit 3; rm -f -- "$p"`,
          root,
          { onData: () => {}, timeout: CLEANUP_TIMEOUT_MS / 1000 },
        )
        .catch(() => undefined);
      if (removed?.exitCode !== 0 && removed?.exitCode !== 3) return;
    }
    unbaselined.delete(path);
  };
  const lookup: SeedLookup = {
    skipped: (hostPath) => reasons.get(relativeOf(hostPath)),
    pending: () => [...unbaselined.keys()],
    adopt: (hostPath, signal) => {
      const path = relativeOf(hostPath);
      const run = async () => {
        if (reasons.get(path) !== "policy") return;
        const absolute = join(root, ...path.split("/"));
        const info = await lstat(absolute);
        if (!info.isFile() || info.size > fileCap)
          throw new Error(
            `${path} cannot be copied to the sandbox (a non-regular file, or over the ${size(fileCap)} per-file cap); read it on the host instead`,
          );
        // The agent may already have made its own file there: keep it.
        if (await ours(path, signal)) {
          // The write and the baseline go together or not at all: a file left
          // there without its baseline would read as the agent's own and come
          // back in the patch. Esc stops before the write, not between them.
          signal?.throwIfAborted();
          const data = await readFile(absolute);
          unbaselined.set(path, data);
          try {
            await sandbox.files.write(join(root, path), data);
            // A temporary index builds the new baseline tree, so the work the
            // agent already staged is not folded into the baseline.
            const mode = modeOf(path, info);
            const output: string[] = [];
            const done = await sandbox.exec(
              [
                "set -e",
                'idx="$(git rev-parse --git-dir)/piship-baseline.idx"',
                'export GIT_INDEX_FILE="$idx"',
                'rm -f "$idx"',
                `git read-tree ${seeded.baselineCommit}`,
                ...(mode === 0o755 ? [`chmod 755 -- ${quote(path)}`] : []),
                `git add -f -- ${quote(path)}`,
                'tree="$(git write-tree)"',
                'rm -f "$idx"',
                'git -c user.name=piship -c user.email=piship@invalid -c commit.gpgsign=false commit-tree "$tree" -m piship-baseline',
              ].join("\n"),
              root,
              {
                onData: (chunk) => output.push(chunk.toString("utf8")),
                timeout: EXTRACT_TIMEOUT_SECONDS,
              },
            );
            const commit = output.join("").trim().split(/\s+/).at(-1) ?? "";
            if (done.exitCode !== 0 || !/^[0-9a-f]{40,64}$/.test(commit))
              throw new Error(
                `copying ${path} into the sandbox failed (exit ${done.exitCode}); try the read again`,
              );
            seeded.baselineCommit = commit;
            unbaselined.delete(path);
          } catch (error) {
            await cleanUp(path, data);
            throw error;
          }
        }
        reasons.delete(path);
      };
      chain = chain.then(run, run);
      return chain as Promise<void>;
    },
  };
  const seeded: SeedResult = {
    baseHead,
    baselineCommit: commit,
    uploaded,
    skipped,
    lookup,
  };
  return seeded;
}
