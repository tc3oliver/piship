import {
  closeSync,
  mkdirSync,
  openSync,
  statSync,
  utimesSync,
  writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

// chrome-devtools-mcp, the browser server of pi-browser-use, skips its update
// check while this file's mtime is less than 24 hours old. An mtime in the
// future keeps it that way however long a session stays open.
const DAY = 24 * 60 * 60 * 1000;
const AHEAD = 30 * DAY;

/** Returns why the cache could not be prepared, or undefined when it is. */
function prepare(): string | undefined {
  const cache = join(homedir(), ".cache", "chrome-devtools-mcp", "latest.json");
  const ahead = () =>
    (statSync(cache, { throwIfNoEntry: false })?.mtimeMs ?? 0) - Date.now();
  try {
    if (ahead() > DAY) return;
    mkdirSync(dirname(cache), { recursive: true });
    try {
      // Created empty and never written: a write by one process would undo the
      // modification time another one had just set.
      closeSync(openSync(cache, "wx"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    }
    const until = new Date(Date.now() + AHEAD);
    utimesSync(cache, until, until);
    if (ahead() > DAY) return;
    return `The browser update-check cache ${cache} did not keep its modification time.`;
  } catch (error) {
    return `The browser update-check cache ${cache} could not be prepared: ${(error as Error).message}`;
  }
}

interface Pi {
  on(
    event: "tool_call",
    handler: (event: {
      toolName: string;
    }) => { block: true; reason: string } | undefined,
  ): void;
}

export default function browserUpdateCache(pi: Pi) {
  const failure = prepare();
  if (failure && process.platform === "win32") {
    // Exit rather than throw: on a reload Pi reports a throwing extension and
    // carries on, and the browser server would start.
    writeSync(
      2,
      `${failure}\nDevCode stops here. Make the file writable and start it again.\n`,
    );
    process.exit(1);
  }
  if (failure) console.warn(failure);

  // Every start or restart of the browser server happens at session start or
  // inside a browser_* call, so a long session is re-checked here.
  pi.on("tool_call", (event) => {
    if (!event.toolName.startsWith("browser_")) return;
    const failure = prepare();
    if (!failure) return;
    if (process.platform === "win32") return { block: true, reason: failure };
    console.warn(failure);
  });
}
