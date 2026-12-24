// The Windows credential store starts PowerShell by absolute path. Simulates win32: nothing is really started.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createPowerShellHelper } from "./powershell-helper.js";
import {
  RestrictedFileSecretStore,
  WindowsCredentialSecretStore,
} from "./stores.js";

const started = vi.hoisted(() => [] as string[]);
vi.mock("node:child_process", async (load) => {
  const { EventEmitter } = await import("node:events");
  const child = () =>
    Object.assign(new EventEmitter(), {
      pid: 999_999_999, // above any pid_max: the exit hook signals it
      stdin: null,
      stdout: null,
      stderr: null,
      unref: () => {},
    });
  return {
    ...(await load<typeof import("node:child_process")>()),
    spawn: (file: string) => {
      started.push(file);
      return child();
    },
    spawnSync: (file: string) => {
      started.push(file);
      return { status: 0, stdout: "", stderr: "" };
    },
    execFile: (file: string, ...rest: unknown[]) => {
      started.push(file);
      (rest.at(-1) as (e: null, o: string, s: string) => void)(null, "{}", "");
      return child();
    },
  };
});

const ROOT = "D:\\Win";
const program = (path: string) => `${ROOT}\\System32\\${path}`;
const original = Object.getOwnPropertyDescriptor(process, "platform");
afterEach(() => {
  Object.defineProperty(process, "platform", original as PropertyDescriptor);
  vi.unstubAllEnvs();
  started.length = 0;
});
function windows(systemRoot = ROOT) {
  Object.defineProperty(process, "platform", { value: "win32" });
  vi.stubEnv("SystemRoot", systemRoot);
  vi.stubEnv("WINDIR", "");
  vi.stubEnv("PISHIP_NO_BROWSER", "");
  vi.stubEnv("SSH_CONNECTION", "");
  vi.stubEnv("SSH_CLIENT", "");
  vi.stubEnv("SSH_TTY", "");
}

const sites = {
  "credential store": {
    file: program("WindowsPowerShell\\v1.0\\powershell.exe"),
    start: async () => {
      const store = new WindowsCredentialSecretStore((command) => {
        started.push(command);
        return { status: 44, stdout: "", stderr: "" };
      });
      await store.get("piship:acme:inference#1");
    },
  },
  "credential helper": {
    file: program("WindowsPowerShell\\v1.0\\powershell.exe"),
    start: async () => {
      const helper = createPowerShellHelper({
        spawn: ((command: string) => {
          started.push(command);
          throw new Error("stop");
        }) as never,
      });
      await helper.request("get", "piship:acme");
    },
  },
};

describe.each(Object.entries(sites))("%s", (_name, site) => {
  it("starts the system program by absolute path", async () => {
    windows();
    await site.start().catch(() => undefined);
    expect(started).toContain(site.file);
  });

  it("starts no bare name without an absolute SystemRoot", async () => {
    windows("Windows");
    await site.start().catch(() => undefined);
    expect(started.filter((file) => !file.includes("\\"))).toEqual([]);
  });
});

describe("restricted file store", () => {
  const read = async () => {
    const directory = mkdtempSync(join(tmpdir(), "piship-acl-"));
    const calls: string[] = [];
    const store = new RestrictedFileSecretStore(directory, {
      platform: "win32",
      account: "dev",
      run: (command) => {
        calls.push(command);
        return { status: 0, stdout: "", stderr: "" };
      },
    });
    const { SecretValue } = await import("@piship/contracts");
    const result = store.put("piship:acme:inference#1", new SecretValue("v"));
    await result.catch(() => undefined);
    rmSync(directory, { recursive: true, force: true });
    return { calls, result };
  };

  it("restricts the directory with the system icacls", async () => {
    windows();
    expect((await read()).calls).toEqual([program("icacls.exe")]);
  });

  it("is unavailable, not unrestricted, without an absolute SystemRoot", async () => {
    windows("Windows");
    const { calls, result } = await read();
    expect(calls).toEqual([]);
    await expect(result).rejects.toMatchObject({
      code: "SECRET_STORE_UNAVAILABLE",
    });
  });
});
