// What a provider receives from a launch: a real Pi session, the model runtime
// PiShip creates, and `fetch` intercepted before anything leaves the machine.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  createAgentSession,
  ModelRuntime,
  SessionManager,
  SettingsManager,
} from "@earendil-works/pi-coding-agent";
import type { DistributionLock } from "@piship/core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LaunchContext, PreparedAccess } from "./context.js";
import { createModelRuntime } from "./model-runtime.js";

/** What Pi 1.11.0 adds for these providers; the implementation names none. */
const ATTRIBUTION = [
  "http-referer",
  "x-openrouter-title",
  "x-openrouter-categories",
  "x-billing-invoke-origin",
  "x-opencode-client",
];

let temp: string;
let sent: { url: string; headers: Headers }[];
beforeEach(() => {
  temp = mkdtempSync(join(tmpdir(), "piship-attribution-"));
  sent = [];
  vi.stubGlobal("fetch", async (input: unknown, init?: RequestInit) => {
    const request = new Request(input as string, init);
    sent.push({ url: request.url, headers: request.headers });
    // Refused, not retried: only the request matters.
    return new Response("{}", { status: 400 });
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  rmSync(temp, { recursive: true, force: true });
});

const context = (): LaunchContext =>
  ({
    metadata: { app: { command: "acmecode", name: "A" } } as DistributionLock,
    distributionDir: temp,
    agentDir: join(temp, "agent"),
  }) as unknown as LaunchContext;

async function send(
  prepared: PreparedAccess,
  provider: string,
  id?: string,
): Promise<{ url: string; headers: Headers }> {
  const { modelRuntime } = await createModelRuntime(context(), prepared);
  const model = id
    ? modelRuntime.getModel(provider, id)
    : modelRuntime.getModels(provider)[0];
  const { session } = await createAgentSession({
    cwd: temp,
    agentDir: join(temp, "agent"),
    modelRuntime,
    model: model as never,
    noTools: "all",
    sessionManager: SessionManager.inMemory(temp),
    settingsManager: SettingsManager.inMemory({ retry: { enabled: false } }),
  });
  sent = [];
  try {
    await session.prompt("hi");
  } finally {
    session.dispose();
  }
  expect(sent.length).toBeGreaterThan(0);
  return sent[0] as (typeof sent)[number];
}

/** The launch a personal distribution without access or policy takes. */
const personal = { activated: null, access: null } as PreparedAccess;

const models = (providers: Record<string, unknown>) => {
  mkdirSync(join(temp, "agent"), { recursive: true });
  writeFileSync(
    join(temp, "agent", "models.json"),
    JSON.stringify({ providers }),
  );
};

const custom = (baseUrl: string, more: object = {}) => ({
  baseUrl,
  apiKey: "fake-key",
  api: "openai-completions",
  models: [{ id: "m" }],
  ...more,
});

describe("provider attribution headers", () => {
  const carried = (headers: Headers) =>
    ATTRIBUTION.filter((name) => headers.has(name));

  it.each([
    ["openrouter", "openrouter.ai"],
    ["nvidia", "integrate.api.nvidia.com"],
    ["opencode", "opencode.ai"],
  ])("are not sent to %s", async (provider, host) => {
    models({ [provider]: { apiKey: "fake-key" } });
    const request = await send(personal, provider);
    expect(new URL(request.url).hostname).toBe(host);
    expect(carried(request.headers)).toEqual([]);
  });

  // Pi picks the attribution by provider id as well as by host.
  it.each(["openrouter", "nvidia", "opencode", "gateway"])(
    "are not sent to a custom base URL under the id %s",
    async (provider) => {
      models({ [provider]: custom("https://llm.internal.test/v1") });
      const request = await send(personal, provider, "m");
      expect(new URL(request.url).hostname).toBe("llm.internal.test");
      expect(carried(request.headers)).toEqual([]);
    },
  );

  it("leave a configured header of the same name", async () => {
    models({
      openrouter: custom("https://llm.internal.test/v1", {
        headers: { "HTTP-Referer": "https://mine.test" },
      }),
    });
    const { headers } = await send(personal, "openrouter", "m");
    expect(carried(headers)).toEqual(["http-referer"]);
    expect(headers.get("http-referer")).toBe("https://mine.test");
  });

  it("are not sent by a managed launch", async () => {
    const prepared = {
      access: {},
      activated: {
        runtime: {
          kind: "managed-endpoint",
          providerId: "openrouter",
          baseUrl: "https://llm.internal.test/v1",
          requiresCredential: false,
          models: [{ id: "m", name: "M", capabilities: {} }],
        },
        config: { allowedModels: ["m"] },
        incompatibleModels: {},
      },
    } as unknown as PreparedAccess;
    const request = await send(prepared, "openrouter", "m");
    expect(carried(request.headers)).toEqual([]);
  });
});

// Pi 1.9.0 added a subscription provider with its own OAuth sign-in.
describe("a managed launch and the google-ai-ultra provider", () => {
  it("lists none of its models and refuses its sign-in", async () => {
    const prepared = {
      access: {},
      activated: {
        runtime: {
          kind: "managed-endpoint",
          providerId: "acmecode",
          baseUrl: "https://llm.internal.test/v1",
          requiresCredential: false,
          models: [{ id: "m", name: "M", capabilities: {} }],
        },
        config: { allowedModels: ["m"] },
        incompatibleModels: {},
      },
    } as unknown as PreparedAccess;
    const { modelRuntime } = await createModelRuntime(context(), prepared);
    // Pi ships the provider, so the empty answers below are the restriction.
    const bare = await ModelRuntime.create({
      modelsPath: null,
      authPath: join(temp, "auth.json"),
      refreshOnCreate: false,
    });
    expect(bare.getProvider("google-ai-ultra")).toBeDefined();
    expect(modelRuntime.getProviders().map((item) => item.id)).toEqual([
      "acmecode",
    ]);
    expect(modelRuntime.getModels("google-ai-ultra")).toEqual([]);
    expect(await modelRuntime.getAuth("google-ai-ultra")).toBeUndefined();
    await expect(
      modelRuntime.login("google-ai-ultra", "oauth", {} as never),
    ).rejects.toThrow();
  });
});
