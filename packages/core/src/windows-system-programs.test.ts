// The Windows system programs core starts are named by absolute path. Simulates win32: nothing is really started.
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { windowsSystemProgram, windowsSystemRoot } from "@piship/contracts";
import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { openBrowser } from "./branded/login.js";
import {
  launcherSource,
  WINDOWS_POWERSHELL_SOURCE,
} from "./install/launcher.js";
import { supervisedNpm } from "./npm-process.js";
import { npmSignatureAuditor } from "./release/scans.js";

const started = vi.hoisted(() => [] as string[]);
const environments = vi.hoisted(() => [] as (NodeJS.ProcessEnv | undefined)[]);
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
      environments.push((rest[1] as { env?: NodeJS.ProcessEnv }).env);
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
  "browser opener": {
    file: program("rundll32.exe"),
    start: async () => openBrowser("https://example.test/"),
  },
  "release npm": {
    file: program("cmd.exe"),
    start: async () => {
      await npmSignatureAuditor(payload);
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

it("keeps the payload directory out of the lookup of the release npm", async () => {
  windows();
  vi.stubEnv("PISHIP_KEPT", "kept");
  // Unset, so that only the product can be what sets it.
  vi.stubEnv("NoDefaultCurrentDirectoryInExePath", undefined);
  await npmSignatureAuditor(payload).catch(() => undefined);
  expect(environments.at(-1)).toMatchObject({
    PISHIP_KEPT: "kept",
    NoDefaultCurrentDirectoryInExePath: "1",
  });
});

it("hands the npm supervisor the absolute taskkill", () => {
  windows();
  const request = supervisedNpm("node", []).args.at(-1) as string;
  expect(JSON.parse(request).taskkill).toBe(program("taskkill.exe"));
});

it("gives the generated launcher the same answers as the shared resolver", () => {
  const launcher = new Function(
    `${WINDOWS_POWERSHELL_SOURCE}\nreturn windowsPowerShell;`,
  )() as (env: NodeJS.ProcessEnv) => string | undefined;
  for (const env of [
    { SystemRoot: "C:\\Windows" },
    { SystemRoot: "D:/Win//" },
    { WINDIR: "E:\\W\\" },
    { SystemRoot: "", WINDIR: "C:\\Windows" },
    { SystemRoot: "Windows" },
    { SystemRoot: "\\Windows" },
    { SystemRoot: "C:Windows" },
    { SystemRoot: "C:\\..\\work" },
    {},
  ])
    expect(launcher(env), JSON.stringify(env)).toBe(
      windowsSystemProgram("powershell", env),
    );
  expect(windowsSystemRoot({ SystemRoot: "D:/Win//" })).toBe("D:/Win");
  const source = launcherSource("acme");
  expect(source).toContain(WINDOWS_POWERSHELL_SOURCE);
  expect(source).not.toContain('execFileSync("powershell.exe"');
});
