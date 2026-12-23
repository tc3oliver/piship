import {
  type SpawnSyncOptionsWithStringEncoding,
  type SpawnSyncReturns,
  spawnSync,
} from "node:child_process";
import {
  closeSync,
  mkdtempSync,
  openSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

/**
 * `spawnSync` for a child that reads its stdin to the end with blocking reads.
 * The input is a file, not spawnSync's `input`: that is a socketpair, and macOS
 * can leave a blocking read asleep after the other end shut down, once the
 * input outgrows the socket buffer (8 KiB). Not for secrets: they reach disk.
 */
export function spawnSyncFileInput(
  file: string,
  args: readonly string[],
  input: string,
  options: Omit<SpawnSyncOptionsWithStringEncoding, "input" | "stdio">,
): SpawnSyncReturns<string> {
  const directory = mkdtempSync(join(tmpdir(), "piship-stdin-"));
  try {
    const path = join(directory, "input");
    writeFileSync(path, input);
    const stdin = openSync(path, "r");
    try {
      return spawnSync(file, args, {
        ...options,
        stdio: [stdin, "pipe", "pipe"],
      });
    } finally {
      closeSync(stdin);
    }
  } finally {
    rmSync(directory, { recursive: true, force: true });
  }
}
