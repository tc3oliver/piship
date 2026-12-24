// The developer example's browser-update-cache extension. That the installed
// chrome-devtools-mcp honors the file it writes is checked against the built
// distribution in tests/e2e/developer-profile.test.ts.
import {
  closeSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readFileSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import extension from "../examples/developer/resources/extensions/browser-update-cache/index.js";

// Passed through, so that one test can order two loads.
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  return {
    ...fs,
    openSync: vi.fn(fs.openSync),
    utimesSync: vi.fn(fs.utimesSync),
    writeFileSync: vi.fn(fs.writeFileSync),
  };
});

const DAY = 24 * 60 * 60 * 1000;
const platform = process.platform;
let home: string;
let cache: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), "piship-browser-cache-"));
  cache = join(home, ".cache", "chrome-devtools-mcp", "latest.json");
  vi.stubEnv("HOME", home);
  vi.stubEnv("USERPROFILE", home);
  vi.spyOn(console, "warn").mockImplementation(() => {});
});

afterEach(() => {
  Object.defineProperty(process, "platform", { value: platform });
  vi.mocked(openSync).mockReset();
  vi.mocked(writeFileSync).mockReset();
  vi.mocked(utimesSync).mockReset();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  rmSync(home, { recursive: true, force: true });
});

type Call = (event: { toolName: string }) => unknown;

function load(): Call {
  let call: Call | undefined;
  extension({
    on: (_event, handler) => {
      call = handler;
    },
  });
  return call as Call;
}

const ahead = () => statSync(cache).mtimeMs - Date.now();

/** A file where the cache directory belongs: nothing can be written there. */
const block = () => {
  rmSync(join(home, ".cache"), { recursive: true, force: true });
  writeFileSync(join(home, ".cache"), "");
};

function on(value: NodeJS.Platform) {
  Object.defineProperty(process, "platform", { value });
}

describe("browser-update-cache", () => {
  it("creates a missing cache that stays fresh", () => {
    load();
    expect(readFileSync(cache, "utf8")).toBe("");
    expect(ahead()).toBeGreaterThan(29 * DAY);
  });

  it("lets two processes create it at once", async () => {
    const fs = await vi.importActual<typeof import("node:fs")>("node:fs");
    on("linux");
    let second = false;
    let pending = () => {};
    // The second load runs once the first has created the file, and whatever
    // the first still writes lands after the second has set the time.
    const then = () => {
      second = true;
      vi.mocked(utimesSync).mockImplementationOnce((...args) => {
        fs.utimesSync(...args);
        pending();
      });
      load();
    };
    vi.mocked(openSync).mockImplementationOnce((...args) => {
      const file = fs.openSync(...args);
      then();
      return file;
    });
    vi.mocked(writeFileSync).mockImplementationOnce((path, data) => {
      const file = fs.openSync(path as string, "wx");
      pending = () => {
        writeSync(file, data as string);
        closeSync(file);
      };
      then();
    });
    load();
    expect(second).toBe(true);
    expect(console.warn).not.toHaveBeenCalled();
    expect(ahead()).toBeGreaterThan(29 * DAY);
  });

  it("renews an expired cache and keeps its content", () => {
    mkdirSync(dirname(cache), { recursive: true });
    writeFileSync(cache, '{"version":"9.9.9","other":true}');
    const old = new Date(Date.now() - 2 * DAY);
    utimesSync(cache, old, old);
    load();
    expect(readFileSync(cache, "utf8")).toBe(
      '{"version":"9.9.9","other":true}',
    );
    expect(ahead()).toBeGreaterThan(29 * DAY);
  });

  it("renews it again before a browser call late in a long session", () => {
    const call = load();
    const old = new Date(Date.now() - 2 * DAY);
    utimesSync(cache, old, old);
    expect(call({ toolName: "read" })).toBeUndefined();
    expect(ahead()).toBeLessThan(0);
    expect(call({ toolName: "browser_navigate_page" })).toBeUndefined();
    expect(ahead()).toBeGreaterThan(29 * DAY);
  });

  it("stops the launch on Windows when the cache cannot be written", () => {
    block();
    on("win32");
    const exit = vi.spyOn(process, "exit").mockImplementation((code) => {
      throw new Error(`exit ${code}`);
    });
    expect(() => load()).toThrow("exit 1");
    expect(exit).toHaveBeenCalledOnce();
  });

  it("refuses a browser call on Windows once the cache cannot be written", () => {
    on("win32");
    const call = load();
    block();
    expect(call({ toolName: "browser_navigate_page" })).toEqual({
      block: true,
      reason: expect.stringContaining("could not be prepared"),
    });
    expect(call({ toolName: "read" })).toBeUndefined();
  });

  it("warns and carries on elsewhere", () => {
    block();
    on("linux");
    const call = load();
    expect(call({ toolName: "browser_navigate_page" })).toBeUndefined();
    expect(console.warn).toHaveBeenCalledWith(
      expect.stringContaining("could not be prepared"),
    );
  });
});
