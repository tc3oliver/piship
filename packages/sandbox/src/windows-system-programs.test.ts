// A Windows process tree is ended by the system taskkill, by absolute path. Simulates win32: nothing is really started.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { spawnProcess } from "./process.js";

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
let payload: string;
beforeAll(() => {
  payload = mkdtempSync(join(tmpdir(), "piship-system-programs-"));
});
afterAll(() => rmSync(payload, { recursive: true, force: true }));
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
  "process tree kill": {
    file: program("taskkill.exe"),
    start: async () => {
      spawnProcess({
        file: "C:\\tool.exe",
        cwd: payload,
        env: {},
        platform: "win32",
      }).terminate();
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

it("ends the supervisor without throwing when SystemRoot turns unusable", () => {
  windows();
  const child = spawnProcess({
    file: "C:\\tool.exe",
    cwd: payload,
    env: {},
    platform: "win32",
  });
  vi.stubEnv("SystemRoot", "Windows");
  const kill = vi.spyOn(process, "kill").mockImplementation(() => true);
  try {
    child.terminate();
    expect(kill).toHaveBeenCalledWith(999_999_999);
    expect(started.filter((file) => file.includes("taskkill"))).toEqual([]);
  } finally {
    kill.mockRestore();
  }
});
