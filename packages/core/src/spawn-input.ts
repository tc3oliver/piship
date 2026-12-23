import {
  type SpawnSyncOptionsWithStringEncoding,
  type SpawnSyncReturns,
  spawnSync,
} from "node:child_process";
import { closeSync, openSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createTemporaryDirectory } from "@piship/contracts";

/**
 * A temporary file holding `input`, open for reading, to be a child's stdin.
 * A child that reads stdin with blocking reads must get a file, not a pipe:
 * Node's pipes are socketpairs, and macOS can leave a blocking read asleep
 * after the other end shut down, once the input outgrows the socket buffer
 * (8 KiB). Call `close` after the child exited. What a killed process leaves is
 * a temporary directory of kind `stdin` (docs/architecture.md, "Temporary
 * directories", says what sweeps it). Not for secrets: they reach disk.
 */
export function openInputFile(input: string | Uint8Array): {
  readonly fd: number;
  close(): void;
} {
  const directory = createTemporaryDirectory(tmpdir(), "stdin");
  try {
    const path = join(directory.path, "input");
    writeFileSync(path, input);
    const fd = openSync(path, "r");
    return {
      fd,
      close() {
        closeSync(fd);
        directory.remove();
      },
    };
  } catch (error) {
    directory.remove();
    throw error;
  }
}

/** `spawnSync` with `input` handed over by `openInputFile`. */
export function spawnSyncFileInput(
  file: string,
  args: readonly string[],
  input: string,
  options: Omit<SpawnSyncOptionsWithStringEncoding, "input" | "stdio">,
): SpawnSyncReturns<string> {
  const stdin = openInputFile(input);
  try {
    return spawnSync(file, args, {
      ...options,
      stdio: [stdin.fd, "pipe", "pipe"],
    });
  } finally {
    stdin.close();
  }
}
