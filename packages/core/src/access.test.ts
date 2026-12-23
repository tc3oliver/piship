import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { inspect } from "node:util";
import { LocalMetrics } from "@piship/audit";
import {
  type AdapterContext,
  PiShipError,
  SecretValue,
} from "@piship/contracts";
import { MemorySecretStore } from "@piship/credentials";
import { computeCapabilityStates } from "@piship/policy";
import {
  type AccessManifest,
  type CapabilityConfig,
  type Manifest,
  PISHIP_SCHEMA_V1ALPHA2,
  parseManifest,
  readManifest,
} from "@piship/schema";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
// @ts-expect-error The deterministic fixture is plain JavaScript.
import { startLocalServices } from "../../../examples/demo-company/fixtures/local-services.mjs";
import { loadAdapter } from "./access/adapters.js";
import { formatExplanation } from "./access/explain.js";
import {
  type AccessEvent,
  accessStatePaths,
  boundedCredentialProvider,
  configuredModel,
  DistributionAccess,
  explainConfiguration,
  networkPolicyFor,
  recordGatewayResult,
  resolveRuntimeReferences,
} from "./access/index.js";
import { setVariablesHint } from "./access/network.js";
import { PISHIP_VERSION } from "./compatibility.js";
import {
  readPreferences,
  resolveEffectiveConfig,
  setPreference,
} from "./config.js";

const demo = readManifest(
  fileURLToPath(
    new URL("../../../examples/demo-company/piship.yaml", import.meta.url),
  ),
);
const access = demo.access as AccessManifest;
let temp: string;
beforeEach(() => {
  temp = mkdtempSync(join(tmpdir(), "piship-core-access-"));
});
afterEach(() => rmSync(temp, { recursive: true, force: true }));

describe("configuration precedence", () => {
  it("resolves enforced > defaults > permitted user preferences with visible notices", () => {
    const effective = resolveEffectiveConfig(
      access,
      undefined,
      {
        schema: "piship-preferences/v1",
        values: {
          theme: "light",
          model: "acme/general",
          thinkingLevel: "high",
        },
      },
      undefined,
    );
    expect(effective.values).toEqual({
      model: "acme/general",
      theme: "dark",
      thinkingLevel: "high",
    });
    expect(
      effective.entries.find((entry) => entry.key === "theme"),
    ).toMatchObject({ source: "distribution-enforced", overridable: false });
    expect(
      effective.entries.find((entry) => entry.key === "model"),
    ).toMatchObject({ source: "user-preference" });
    expect(effective.notices).toEqual([
      "Preference theme=light is ignored: the distribution enforces dark; run config unset theme",
    ]);
    const defaults = resolveEffectiveConfig(access, undefined, {
      schema: "piship-preferences/v1",
      values: {},
    });
    expect(defaults.values).toEqual({
      model: "acme/coder",
      theme: "dark",
      thinkingLevel: "off",
    });
  });
  it("intersects model allowlists and never lets a user widen them", () => {
    const effective = resolveEffectiveConfig(
      access,
      undefined,
      {
        schema: "piship-preferences/v1",
        values: {},
        modelsAllowed: ["acme/coder", "acme/review"],
      },
      ["acme/coder", "acme/general"],
    );
    expect(effective.allowedModels).toEqual(["acme/coder"]);
    expect(effective.entries.at(-1)).toMatchObject({
      key: "models.allowed",
      source: "intersection",
    });
  });
  it("makes an enforced model the only selectable model", () => {
    const enforced = {
      ...access,
      config: {
        ...access.config,
        enforced: { model: "acme/coder" },
        userOverridable: ["thinkingLevel" as const],
      },
    } as AccessManifest;
    const effective = resolveEffectiveConfig(enforced, undefined, {
      schema: "piship-preferences/v1",
      values: { model: "acme/general" },
    });
    expect(effective.values.model).toBe("acme/coder");
    expect(effective.allowedModels).toEqual(["acme/coder"]);
    expect(effective.notices).toEqual([
      "Preference model=acme/general is ignored: the distribution enforces acme/coder; run config unset model",
    ]);
    expect(() =>
      setPreference(
        join(temp, "p.json"),
        enforced,
        undefined,
        "model",
        "acme/general",
      ),
    ).toThrow("enforced");
  });

  it("lets a stranded preference be unset and says what launch will do with it", () => {
    const path = join(temp, "config", "preferences.json");
    mkdirSync(join(temp, "config"), { recursive: true });
    // Values stored before the administrator enforced theme and dropped the model.
    writeFileSync(
      path,
      JSON.stringify({
        schema: "piship-preferences/v1",
        values: { theme: "light", model: "openai/gpt-5" },
      }),
    );
    const stale = resolveEffectiveConfig(
      access,
      undefined,
      readPreferences(path),
    );
    expect(stale.notices).toContain(
      "Preference model=openai/gpt-5 is not allowed by this distribution, so launch refuses it; run config unset model",
    );
    expect(stale.entries.find((entry) => entry.key === "model")).toMatchObject({
      value: "openai/gpt-5",
      note: expect.stringContaining("launch refuses it"),
    });
    // Removing a preference never widens anything, so it always succeeds.
    setPreference(path, access, undefined, "theme", undefined);
    setPreference(path, access, undefined, "model", undefined);
    expect(readPreferences(path).values).toEqual({});
    // An entitlement that drops the preferred model is named as the sign-in's.
    expect(
      resolveEffectiveConfig(
        access,
        undefined,
        { schema: "piship-preferences/v1", values: { model: "acme/general" } },
        ["acme/coder"],
      ).notices,
    ).toContain(
      "Preference model=acme/general is not allowed for your sign-in, so launch refuses it; run config unset model",
    );
  });

  it("names a key that is merely not user-overridable, and notices a value written for it", () => {
    const narrow = {
      ...access,
      config: {
        ...access.config,
        defaults: {},
        userOverridable: ["model" as const],
      },
    } as AccessManifest;
    const path = join(temp, "p.json");
    expect(() =>
      setPreference(path, narrow, undefined, "thinkingLevel", "high"),
    ).toThrow("thinkingLevel is not user-overridable in this distribution");
    const effective = resolveEffectiveConfig(narrow, undefined, {
      schema: "piship-preferences/v1",
      values: { thinkingLevel: "high" },
    });
    expect(effective.values.thinkingLevel).toBeUndefined();
    expect(effective.notices).toContain(
      "Preference thinkingLevel=high is ignored: thinkingLevel is not user-overridable in this distribution; run config unset thinkingLevel",
    );
  });

  it("explains a models.allowed preference that excludes every allowed model", () => {
    const effective = resolveEffectiveConfig(
      access,
      undefined,
      {
        schema: "piship-preferences/v1",
        values: {},
        modelsAllowed: ["acme/general"],
      },
      ["acme/coder"],
    );
    expect(effective.allowedModels).toEqual([]);
    expect(effective.notices).toContain(
      "Your models.allowed preference excludes every model available to you (acme/coder); run config unset models.allowed, or set it to include one of them",
    );
    expect(
      effective.entries.find((entry) => entry.key === "models.allowed")?.note,
    ).toContain("your preference (acme/general) excludes every one");
    expect(effective.notices).toHaveLength(1);
  });

  it("keeps an enforced model when a user narrows an otherwise open allowlist", () => {
    const open = {
      ...access,
      models: { ...access.models, allowed: [] },
      config: { ...access.config, enforced: { model: "openai/gpt-x" } },
    } as AccessManifest;
    const narrowed = resolveEffectiveConfig(open, undefined, {
      schema: "piship-preferences/v1",
      values: {},
      modelsAllowed: ["anthropic/other"],
    });
    expect(narrowed).toMatchObject({
      allowedModels: [],
      modelsRestricted: true,
      userNarrowedFrom: ["openai/gpt-x"],
    });
    const kept = resolveEffectiveConfig(open, undefined, {
      schema: "piship-preferences/v1",
      values: {},
      modelsAllowed: ["openai/gpt-x", "anthropic/other"],
    });
    expect(kept.allowedModels).toEqual(["openai/gpt-x"]);
    const unrestricted = {
      ...open,
      config: { ...open.config, enforced: {} },
    } as AccessManifest;
    expect(
      resolveEffectiveConfig(unrestricted, undefined, {
        schema: "piship-preferences/v1",
        values: {},
      }),
    ).toMatchObject({ allowedModels: [], modelsRestricted: false });
    // config explain shows an open allowlist as "any", not as no model.
    expect(
      resolveEffectiveConfig(unrestricted, undefined, {
        schema: "piship-preferences/v1",
        values: {},
      }).entries.find((entry) => entry.key === "models.allowed")?.value,
    ).toBe("any");
    expect(
      resolveEffectiveConfig(unrestricted, undefined, {
        schema: "piship-preferences/v1",
        values: {},
        modelsAllowed: ["anthropic/other"],
      }),
    ).toMatchObject({
      allowedModels: ["anthropic/other"],
      modelsRestricted: true,
      userNarrowedFrom: "any",
    });
  });

  it("enforces the effective allowlist for Pi-native personal distributions", async () => {
    const personal = parseManifest({
      schema: PISHIP_SCHEMA_V1ALPHA2,
      app: { id: "mypi", name: "MyPi", command: "mypi", version: "1.0.0" },
      runtime: { pi: "1.11.0" },
      deployment: { mode: "personal" },
      config: { enforced: { model: "openai/gpt-x" } },
    });
    const distribution = DistributionAccess.open({
      app: personal.app,
      mode: "personal",
      access: personal.access as AccessManifest,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: {},
      secretStore: new MemorySecretStore(),
    });
    await expect(
      distribution.activate({ requestedModel: "anthropic/claude-whatever" }),
    ).rejects.toMatchObject({ code: "MODEL_DENIED" });
    await expect(
      distribution.activate({ requestedModel: "openai/gpt-x" }),
    ).resolves.toMatchObject({
      selectedModel: "openai/gpt-x",
      config: { allowedModels: ["openai/gpt-x"], modelsRestricted: true },
    });
  });

  it("points at the user's own models.allowed when it leaves no model", async () => {
    const personal = parseManifest({
      schema: PISHIP_SCHEMA_V1ALPHA2,
      app: { id: "mypi", name: "MyPi", command: "mypi", version: "1.0.0" },
      runtime: { pi: "1.11.0" },
      deployment: { mode: "personal" },
      config: { enforced: { model: "openai/gpt-x" } },
    });
    const distribution = DistributionAccess.open({
      app: personal.app,
      mode: "personal",
      access: personal.access as AccessManifest,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: {},
      secretStore: new MemorySecretStore(),
    });
    setPreference(
      distribution.paths.preferences,
      personal.access as AccessManifest,
      undefined,
      "models.allowed",
      "anthropic/other",
    );
    await expect(distribution.activate()).rejects.toMatchObject({
      code: "MODEL_DENIED",
      userAction:
        "Run mypi config unset models.allowed, or set it to include one of: openai/gpt-x",
    });
  });

  it("refuses enforced, security-sensitive, disallowed, and widening preferences", () => {
    const path = join(temp, "config", "preferences.json");
    expect(() =>
      setPreference(path, access, undefined, "theme", "light"),
    ).toThrow("enforced by the distribution");
    expect(() =>
      setPreference(
        path,
        access,
        undefined,
        "theme",
        "light",
        undefined,
        "acme",
      ),
    ).toThrow(
      expect.objectContaining({
        userAction:
          "acme config explain shows which settings you can change; ask your administrator to change theme",
      }),
    );
    // A personal user changes their own piship.yaml; there is no administrator.
    expect(() =>
      setPreference(
        path,
        access,
        undefined,
        "theme",
        "light",
        undefined,
        "acme",
        "personal",
      ),
    ).toThrow(
      expect.objectContaining({
        userAction:
          "acme config explain shows which settings you can change; to change theme, edit config.enforced or config.userOverridable in your piship.yaml",
      }),
    );
    expect(() =>
      setPreference(
        path,
        access,
        undefined,
        "inference.baseUrl",
        "x",
        undefined,
        "acme",
        "personal",
      ),
    ).toThrow(
      expect.objectContaining({
        userAction: expect.stringMatching(
          /^inference\.baseUrl is set in your piship\.yaml/,
        ),
      }),
    );
    for (const key of [
      "inference.baseUrl",
      "credential.provider",
      "identity.oidc.issuer",
      "network.privateOnly",
    ])
      expect(() => setPreference(path, access, undefined, key, "x")).toThrow(
        "security-sensitive",
      );
    expect(() =>
      setPreference(path, access, undefined, "model", "openai/gpt-4o"),
    ).toThrow("not allowed");
    expect(() =>
      setPreference(
        path,
        access,
        undefined,
        "models.allowed",
        "acme/coder,public/model",
      ),
    ).toThrow("only narrow");
    setPreference(path, access, undefined, "model", "acme/general");
    setPreference(
      path,
      access,
      undefined,
      "models.allowed",
      "acme/coder,acme/general",
    );
    expect(readPreferences(path)).toEqual({
      schema: "piship-preferences/v1",
      values: { model: "acme/general" },
      modelsAllowed: ["acme/coder", "acme/general"],
    });
    if (process.platform !== "win32")
      expect(statSync(path).mode & 0o777).toBe(0o600);
  });

  it("refuses a model preference outside the user's own models.allowed", () => {
    const path = join(temp, "config", "preferences.json");
    setPreference(path, access, undefined, "models.allowed", "acme/general");
    expect(() =>
      setPreference(path, access, undefined, "model", "acme/coder"),
    ).toThrow(
      expect.objectContaining({
        code: "MODEL_DENIED",
        message: expect.stringContaining(
          "excluded by your models.allowed preference",
        ),
        userAction: expect.stringContaining("Choose one of: acme/general"),
      }),
    );
    setPreference(path, access, undefined, "model", "acme/general");
    expect(readPreferences(path).values.model).toBe("acme/general");
  });

  it("sets and unsets a preference over a damaged file by moving it aside, never deleting it", () => {
    const path = join(temp, "config", "preferences.json");
    mkdirSync(join(temp, "config"), { recursive: true });
    writeFileSync(path, "{not json");
    const notices: string[] = [];
    setPreference(path, access, undefined, "model", undefined, (notice) =>
      notices.push(notice),
    );
    const aside = readdirSync(join(temp, "config")).filter((name) =>
      name.startsWith("preferences.json.damaged-"),
    );
    expect(aside).toHaveLength(1);
    expect(readFileSync(join(temp, "config", aside[0] as string), "utf8")).toBe(
      "{not json",
    );
    expect(notices).toHaveLength(1);
    expect(notices[0]).toContain(join(temp, "config", aside[0] as string));
    setPreference(path, access, undefined, "model", "acme/general");
    expect(readPreferences(path).values.model).toBe("acme/general");
  });

  it("does not replace a damaged file it could not move aside", () => {
    if (process.platform === "win32" || process.getuid?.() === 0) return;
    const directory = join(temp, "config");
    const path = join(directory, "preferences.json");
    mkdirSync(directory, { recursive: true });
    writeFileSync(path, "{not json");
    chmodSync(directory, 0o500);
    try {
      expect(() =>
        setPreference(path, access, undefined, "model", "acme/general"),
      ).toThrow("unreadable");
      expect(readFileSync(path, "utf8")).toBe("{not json");
    } finally {
      chmodSync(directory, 0o700);
    }
  });
});

describe("runtime references and network policy", () => {
  it("resolves declared variables at runtime and fails visibly when missing", () => {
    expect(() => resolveRuntimeReferences(access, {})).toThrow(
      "ACMECODE_OIDC_ISSUER",
    );
    const endpoints = resolveRuntimeReferences(access, {
      ACMECODE_OIDC_ISSUER: "https://idp.corp.example/realm",
      ACMECODE_OIDC_CLIENT_ID: "acme-cli",
      ACMECODE_CREDENTIAL_BROKER_URL:
        "https://broker.corp.example/v1/llm-credential",
      ACMECODE_CREDENTIAL_REVOKE_URL: "https://broker.corp.example/v1/revoke",
      ACMECODE_LLM_GATEWAY_URL: "https://llm.corp.example/v1",
    });
    expect(endpoints.baseUrl).toBe("https://llm.corp.example/v1");
    expect(networkPolicyFor(access, endpoints)).toMatchObject({
      privateOnly: true,
      allowHosts: [
        "broker.corp.example",
        "idp.corp.example",
        "llm.corp.example",
      ],
    });
    expect(() =>
      resolveRuntimeReferences(access, {
        ACMECODE_OIDC_ISSUER: "http://idp.public.example",
        ACMECODE_OIDC_CLIENT_ID: "a",
        ACMECODE_CREDENTIAL_BROKER_URL: "https://b.example",
        ACMECODE_CREDENTIAL_REVOKE_URL: "https://b.example",
        ACMECODE_LLM_GATEWAY_URL: "https://l.example",
      }),
    ).toThrow("unacceptable URL");
  });

  it("reports every unset variable at once with how to set them in the user's shell", () => {
    const thrown = (env: Record<string, string>) => {
      try {
        resolveRuntimeReferences(access, env);
      } catch (error) {
        return error as PiShipError;
      }
      throw new Error("expected a failure");
    };
    const all = thrown({ SHELL: "/bin/zsh" });
    expect(all.code).toBe("CONFIG_UNAVAILABLE");
    for (const name of [
      "ACMECODE_OIDC_ISSUER",
      "ACMECODE_OIDC_CLIENT_ID",
      "ACMECODE_CREDENTIAL_BROKER_URL",
      "ACMECODE_CREDENTIAL_REVOKE_URL",
      "ACMECODE_LLM_GATEWAY_URL",
    ]) {
      expect(all.message).toContain(name);
      expect(all.userAction).toContain(`export ${name}=`);
    }
    expect(all.userAction).toContain("administrator");
    // One name missing: the singular wording of before, still naming the field.
    const one = thrown({
      SHELL: "/bin/zsh",
      ACMECODE_OIDC_ISSUER: "https://idp.corp.example/realm",
      ACMECODE_OIDC_CLIENT_ID: "acme-cli",
      ACMECODE_CREDENTIAL_BROKER_URL: "https://broker.corp.example/v1/x",
      ACMECODE_CREDENTIAL_REVOKE_URL: "https://broker.corp.example/v1/r",
      ACMECODE_LLM_GATEWAY_URL: "  ",
    });
    expect(one.message).toBe(
      "Runtime variable ACMECODE_LLM_GATEWAY_URL for inference.baseUrl is not set",
    );
  });

  it("joins an explanation note with a dash and a sign the console may lack, or with ASCII", () => {
    const rows = [
      {
        key: "models.allowed",
        value: [],
        source: "distribution-enforced",
        overridable: false,
        note: "defaults ∩ manifest; users may only narrow",
      },
    ];
    expect(formatExplanation("Acme", rows, false)).toContain(
      "] — defaults ∩ manifest;",
    );
    const ascii = formatExplanation("Acme", rows, true);
    expect(ascii).toContain("] - defaults and manifest;");
    expect([...ascii].every((c) => c.charCodeAt(0) < 128)).toBe(true);
  });

  it("offers PowerShell syntax where the shell is PowerShell", () => {
    expect(setVariablesHint(["A_B", "C_D"], {}, "win32")).toBe(
      'PowerShell (lasts for this window):\n  $env:A_B="..."\n  $env:C_D="..."\ncmd.exe (lasts for this window):\n  set A_B=...\n  set C_D=...\nFor every new window, use setx in cmd.exe (setx A_B "...") or the Environment Variables dialog.',
    );
    expect(setVariablesHint(["A_B"], { PSModulePath: "/x" }, "linux")).toBe(
      'PowerShell (lasts for this window):\n  $env:A_B="..."',
    );
    expect(
      setVariablesHint(["A_B"], { SHELL: "/bin/bash" }, "win32"),
    ).toContain("export A_B=");
    expect(setVariablesHint(["A_B"], {}, "darwin")).toContain("export A_B=");
  });

  it("enforces publicFallback: deny as private-only in managed mode", () => {
    const endpoints = {
      additionalCA: [],
      baseUrl: "https://llm.corp.example/v1",
    };
    const declared = (
      privateOnly: boolean,
      publicFallback: "deny" | "allow",
    ): AccessManifest => ({
      ...access,
      network: { ...access.network, privateOnly, publicFallback },
    });
    // Managed mode requires deny, so it is always private-only.
    expect(
      networkPolicyFor(declared(false, "deny"), endpoints, "managed"),
    ).toMatchObject({ privateOnly: true, allowHosts: ["llm.corp.example"] });
    // Personal mode keeps network.privateOnly as declared.
    expect(
      networkPolicyFor(declared(false, "allow"), endpoints, "personal")
        .privateOnly,
    ).toBe(false);
    expect(
      networkPolicyFor(declared(false, "deny"), endpoints).privateOnly,
    ).toBe(false);
    expect(
      networkPolicyFor(declared(true, "allow"), endpoints, "personal")
        .privateOnly,
    ).toBe(true);
  });
});

function secretScan(root: string, secrets: readonly string[]): string[] {
  const hits: string[] = [];
  const visit = (directory: string) => {
    for (const name of readdirSync(directory)) {
      const path = join(directory, name);
      if (statSync(path).isDirectory()) visit(path);
      else {
        const text = readFileSync(path, "utf8");
        for (const secret of secrets)
          if (text.includes(secret))
            hits.push(`${path}: ${secret.slice(0, 8)}…`);
      }
    }
  };
  visit(root);
  return hits;
}

describe("Identity → Credential → Inference orchestration (fixtures)", () => {
  let services: Awaited<ReturnType<typeof startLocalServices>>;
  let options: Parameters<typeof DistributionAccess.open>[0];
  let store: MemorySecretStore;
  beforeEach(async () => {
    services = await startLocalServices();
    store = new MemorySecretStore();
    const localAccess = {
      ...access,
      identity: {
        ...access.identity,
        oidc: {
          ...(access.identity as { oidc: object }).oidc,
          redirectUri: "http://127.0.0.1/callback",
        },
      },
    } as AccessManifest;
    options = {
      app: demo.app as Manifest["app"],
      mode: "managed",
      access: localAccess,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: services.env(),
      secretStore: store,
    };
  });
  afterEach(() => services.close());

  it("logs in, activates the allowed catalog, refreshes, logs out, and never writes secrets to state", async () => {
    const distribution = DistributionAccess.open(options);
    await expect(distribution.activate()).rejects.toMatchObject({
      code: "IDENTITY_REQUIRED",
    });
    const login = await distribution.login({
      openUrl: (url) => void services.approve(url),
    });
    expect(login.identity?.subject).toBe("demo-user-1");
    const activated = await distribution.activate();
    expect(activated.selectedModel).toBe("acme/coder");
    expect(activated.config.allowedModels).toEqual([
      "acme/coder",
      "acme/general",
    ]);
    expect(
      activated.models.find((model) => model.id === "acme/review")?.availability
        .available,
    ).toBe(false);
    await expect(
      distribution.activate({ requestedModel: "acme/review" }),
    ).rejects.toMatchObject({ code: "MODEL_UNAVAILABLE" });
    await expect(
      distribution.activate({ requestedModel: "public/model" }),
    ).rejects.toMatchObject({ code: "MODEL_DENIED" });
    const first = await distribution.requestSecret();
    const forced = await distribution.requestSecret({ force: true });
    expect(forced?.reveal()).not.toBe(first?.reveal());
    const context = distribution.enterpriseContext(activated);
    expect(Object.isFrozen(context.inference)).toBe(true);
    expect(context.identity).toEqual({
      subject: "demo-user-1",
      issuer: services.issuer,
      displayName: "Demo Developer",
      email: "developer@demo.example",
    });
    const secrets = [
      ...services.state.credentials.keys(),
      ...services.state.accessTokens.keys(),
      ...services.state.refreshTokens.keys(),
    ];
    expect(secrets.length).toBeGreaterThan(3);
    expect(secretScan(join(temp, "state"), secrets)).toEqual([]);
    expect(JSON.stringify(context)).not.toMatch(/sk-demo|demo-at-|demo-rt-/);
    const explained = JSON.stringify(await explainConfiguration(options));
    for (const secret of secrets) expect(explained).not.toContain(secret);
    expect(await distribution.logout()).toEqual([]);
    expect(store.refs()).toEqual([]);
    expect(services.state.revokedCredentials).toEqual(["vk_demo_2"]);
    await expect(
      DistributionAccess.open(options).activate(),
    ).rejects.toMatchObject({ code: "IDENTITY_REQUIRED" });
  });

  it("signs in on the spot when a launch has no sign-in and its hook is set, and only then", async () => {
    let calls = 0;
    const distribution: DistributionAccess = DistributionAccess.open({
      ...options,
      loginInline: async () => {
        calls += 1;
        await distribution.login({
          openUrl: (url) => void services.approve(url),
        });
      },
    });
    const activated = await distribution.activate();
    expect(calls).toBe(1);
    expect(activated.identity?.subject).toBe("demo-user-1");
    expect(activated.selectedModel).toBe("acme/coder");
    // Signed in now: later launches never prompt, and a model refusal is not
    // a missing sign-in.
    await distribution.activate();
    await expect(
      distribution.activate({ requestedModel: "public/model" }),
    ).rejects.toMatchObject({ code: "MODEL_DENIED" });
    expect(calls).toBe(1);
  });

  it("never prompts for a sign-in mid-session, and says on one line what to do", async () => {
    let prompts = 0;
    const distribution = DistributionAccess.open({
      ...options,
      loginInline: async () => {
        prompts += 1;
      },
    });
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    await distribution.activate();
    await distribution.requestSecret();
    // The sign-in disappears (a logout in another process, say).
    await distribution.logout();
    const error = await distribution.requestSecret().then(
      () => undefined,
      (failure: unknown) => failure,
    );
    expect(error).toBeInstanceOf(PiShipError);
    expect((error as PiShipError).code).toBe("IDENTITY_REQUIRED");
    expect((error as PiShipError).message).toBe(
      `You are not signed in. Exit, run \`${demo.app.command} login\`, then start ${demo.app.command} again.`,
    );
    expect((error as PiShipError).message).not.toContain("\n");
    expect((error as PiShipError).userAction).toBe(
      `Run ${demo.app.command} login`,
    );
    expect(prompts).toBe(0);
  });

  it("leaves a failure that signing in cannot fix as it is", async () => {
    const distribution = DistributionAccess.open(options);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    await distribution.activate();
    await services.close();
    const error = await distribution.requestSecret({ force: true }).then(
      () => undefined,
      (failure: unknown) => failure,
    );
    expect(error).toBeInstanceOf(PiShipError);
    expect((error as PiShipError).message).not.toContain("login");
    expect((error as PiShipError).userAction ?? "").not.toMatch(/\blogin\b/);
  });

  it("surfaces the error of a failed or cancelled inline sign-in, and asks only once", async () => {
    let calls = 0;
    const cancelled = DistributionAccess.open({
      ...options,
      loginInline: async () => {
        calls += 1;
        throw new PiShipError("IDENTITY_REQUIRED", "Sign-in was cancelled", {
          component: "identity",
        });
      },
    });
    await expect(cancelled.activate()).rejects.toMatchObject({
      code: "IDENTITY_REQUIRED",
      message: "Sign-in was cancelled",
    });
    expect(calls).toBe(1);
    // A hook that returns without signing in leaves the original failure.
    const silent = DistributionAccess.open({
      ...options,
      loginInline: async () => {
        calls += 1;
      },
    });
    await expect(silent.activate()).rejects.toMatchObject({
      code: "IDENTITY_REQUIRED",
      message: "You are not signed in",
      userAction: expect.stringContaining("login"),
    });
    expect(calls).toBe(2);
  });

  it("identifies the distribution, its version, and PiShip to the broker and the gateway", async () => {
    const distribution = DistributionAccess.open(options);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    const activated = await distribution.activate();
    await distribution.logout();
    const client = `distribution="${demo.app.id}", version="${demo.app.version}", piship="${PISHIP_VERSION}", protocol=1`;
    const seen = services.state.requests
      .filter(
        (item: { path: string }) =>
          item.path.startsWith("/broker/") || item.path.startsWith("/gateway/"),
      )
      .map((item: { path: string; client: string | null }) => [
        item.path,
        item.client,
      ]);
    expect(seen.map(([path]: string[]) => path)).toEqual(
      expect.arrayContaining([
        "/broker/v1/llm-credential",
        "/gateway/v1/models",
        "/broker/v1/revoke",
      ]),
    );
    for (const [path, value] of seen) expect(value, path).toBe(client);
    expect(activated.runtime.headers).toEqual({ "piship-client": client });
  });

  it("adopts a credential another process renewed after the same rejection instead of issuing a second", async () => {
    const login = DistributionAccess.open(options);
    await login.login({ openUrl: (url) => void services.approve(url) });
    // Two processes hold the same credential, and the gateway rejects it for both.
    const first = DistributionAccess.open(options);
    const second = DistributionAccess.open(options);
    const rejected = (await first.requestSecret())?.reveal();
    expect((await second.requestSecret())?.reveal()).toBe(rejected);
    const renewed = (await first.requestSecret({ force: true }))?.reveal();
    expect(renewed).not.toBe(rejected);
    // The second renews the generation it saw rejected, which is already
    // replaced: it adopts the renewal instead of issuing another credential.
    expect((await second.requestSecret({ force: true }))?.reveal()).toBe(
      renewed,
    );
    expect(services.state.credentials.size).toBe(2);
  });

  it("reports corrupt preferences in explain output instead of crashing", async () => {
    const { mkdirSync, writeFileSync } = await import("node:fs");
    mkdirSync(join(temp, "state", "config"), { recursive: true });
    writeFileSync(
      join(temp, "state", "config", "preferences.json"),
      "{not json",
    );
    const rows = await explainConfiguration(options);
    expect(rows.find((row) => row.key === "preferences")?.note).toContain(
      "unreadable",
    );
  });

  it("moves damaged preferences aside at launch, runs with the defaults, and says where they went", async () => {
    const directory = join(temp, "state", "config");
    const path = join(directory, "preferences.json");
    mkdirSync(directory, { recursive: true });
    writeFileSync(path, "{not json");
    const distribution = DistributionAccess.open(options);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    const activated = await distribution.activate();
    const aside = readdirSync(directory).filter((name) =>
      name.startsWith("preferences.json.damaged-"),
    );
    expect(aside).toHaveLength(1);
    expect(readFileSync(join(directory, aside[0] as string), "utf8")).toBe(
      "{not json",
    );
    expect(existsSync(path)).toBe(false);
    expect(
      activated.notices.some(
        (notice) =>
          notice.includes("unreadable") &&
          notice.includes(join(directory, aside[0] as string)),
      ),
    ).toBe(true);
  });

  it("fails closed when the broker or gateway is unavailable", async () => {
    const distribution = DistributionAccess.open(options);
    services.knobs.brokerStatus = 503;
    await expect(
      distribution.login({ openUrl: (url) => void services.approve(url) }),
    ).rejects.toMatchObject({
      code: "CREDENTIAL_ACQUIRE_FAILED",
      retryable: true,
    });
    services.knobs.brokerStatus = undefined;
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    services.knobs.entitledModels = [];
    await DistributionAccess.open(options).requestSecret({ force: true });
    await expect(
      DistributionAccess.open(options).activate(),
    ).rejects.toMatchObject({ code: "MODEL_UNAVAILABLE" });
  });

  it("re-authenticates the identity when the broker rejects an expired access token", async () => {
    services.knobs.accessTokenTtl = 3600;
    const distribution = DistributionAccess.open(options);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    services.state.accessTokens.clear();
    const secret = await DistributionAccess.open(options).requestSecret({
      force: true,
    });
    expect(secret?.reveal()).toMatch(/^sk-demo-/);
    expect(
      services.state.requests.filter((item: { body: string }) =>
        item.body.includes("grant_type=refresh_token"),
      ),
    ).toHaveLength(1);
  });
});

describe("access metrics (fixtures)", () => {
  let services: Awaited<ReturnType<typeof startLocalServices>>;
  let options: Parameters<typeof DistributionAccess.open>[0];
  let metrics: LocalMetrics;
  let clock: number;
  beforeEach(async () => {
    services = await startLocalServices();
    metrics = new LocalMetrics(join(temp, "state"));
    clock = Date.now();
    options = {
      app: demo.app as Manifest["app"],
      mode: "managed",
      access: {
        ...access,
        identity: {
          ...access.identity,
          oidc: {
            ...(access.identity as { oidc: object }).oidc,
            redirectUri: "http://127.0.0.1/callback",
          },
        },
      } as AccessManifest,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: services.env(),
      secretStore: new MemorySecretStore(),
      // Each read of the clock advances it, so every duration is positive.
      now: () => (clock += 5),
      metrics,
    };
  });
  afterEach(() => services.close());

  it("records identity and credential durations, gateway reachability, and the live catalog", async () => {
    const distribution = DistributionAccess.open(options);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    // Sign-in and the broker acquisition.
    expect(metrics.snapshot().latency).toMatchObject({
      identity: { count: 1 },
      "credential.acquire": { count: 1 },
    });
    const activated = await DistributionAccess.open(options).activate();
    const snapshot = metrics.snapshot();
    // The session check is timed; reusing the stored credential is not.
    expect(snapshot.latency?.identity?.count).toBe(2);
    expect(snapshot.latency?.["credential.acquire"]?.count).toBe(1);
    expect(snapshot.latency?.["credential.refresh"]).toBeUndefined();
    expect(snapshot.gateway).toMatchObject({
      reachable: true,
      reachableCount: 1,
      unreachableCount: 0,
    });
    expect(snapshot.modelCatalog?.models).toBe(activated.models.length);
    await DistributionAccess.open(options).requestSecret({ force: true });
    expect(metrics.snapshot().latency?.["credential.refresh"]?.count).toBe(1);
    // Metadata only: no token, credential, URL, or subject.
    const text = JSON.stringify(metrics.snapshot());
    for (const secret of [
      ...services.state.credentials.keys(),
      ...services.state.accessTokens.keys(),
    ])
      expect(text).not.toContain(secret);
    expect(text).not.toContain("127.0.0.1");
    expect(text).not.toContain("demo-user-1");
  });

  it("records an unreachable gateway by error code and a doctor probe", async () => {
    await DistributionAccess.open(options).login({
      openUrl: (url) => void services.approve(url),
    });
    // Doctor probes after activation, which already fetched the live
    // catalog: one doctor run counts the gateway once.
    const doctor = DistributionAccess.open(options);
    await doctor.activate();
    expect(await doctor.probeGateway()).toContain("acme/coder");
    expect(metrics.snapshot().gateway?.reachableCount).toBe(1);
    // A probe on its own is recorded; a 401 answer is still reachable.
    await expect(
      DistributionAccess.open(options).probeGateway(),
    ).rejects.toMatchObject({ code: "CREDENTIAL_REVOKED" });
    expect(metrics.snapshot().gateway?.reachableCount).toBe(2);
    const unreachable = DistributionAccess.open({
      ...options,
      env: {
        ...services.env(),
        ACMECODE_LLM_GATEWAY_URL: "http://127.0.0.1:1/gateway/v1",
      },
    });
    await expect(unreachable.activate()).rejects.toMatchObject({
      code: "GATEWAY_UNREACHABLE",
    });
    expect(metrics.snapshot().gateway).toMatchObject({
      reachable: false,
      code: "GATEWAY_UNREACHABLE",
      reachableCount: 2,
      unreachableCount: 1,
    });
    expect(metrics.snapshot().gateway?.lastReachableAt).toBeDefined();
    expect(metrics.snapshot().modelCatalog?.models).toBe(3);
  });

  it("classifies gateway answers as reachable and transport failures as not", () => {
    const local = new LocalMetrics(temp);
    recordGatewayResult(local, new PiShipError("CREDENTIAL_REVOKED", "401"));
    expect(local.snapshot().gateway?.reachable).toBe(true);
    recordGatewayResult(local, new PiShipError("NETWORK_DENIED", "denied"));
    expect(local.snapshot().gateway).toMatchObject({
      reachable: false,
      code: "NETWORK_DENIED",
    });
    recordGatewayResult(local, new Error("timeout"));
    expect(local.snapshot().gateway).toMatchObject({
      reachable: false,
      code: "UNKNOWN",
    });
    recordGatewayResult(undefined, new Error("ignored"));
  });
});

describe("credential adapters", () => {
  let services: Awaited<ReturnType<typeof startLocalServices>>;
  beforeEach(async () => {
    services = await startLocalServices({
      knobs: { acceptedKeys: ["sk-adapter-issued-key"] },
    });
  });
  afterEach(() => services.close());
  const open = (adapter: string) => {
    const manifest = parseManifest({
      schema: PISHIP_SCHEMA_V1ALPHA2,
      app: { id: "mypi", name: "MyPi", command: "mypi", version: "1.0.0" },
      runtime: { pi: "1.11.0" },
      deployment: { mode: "personal" },
      credential: { provider: "adapter", adapter },
      inference: {
        provider: "openai-compatible",
        baseUrl: services.gatewayUrl,
      },
      models: {
        allowed: ["acme/coder"],
        catalog: {
          "acme/coder": {
            name: "Coder",
            contextWindow: 32000,
            maxOutputTokens: 2048,
          },
        },
      },
    });
    return DistributionAccess.open({
      app: manifest.app,
      mode: "personal",
      access: manifest.access as AccessManifest,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: {},
      secretStore: new MemorySecretStore(),
    });
  };
  const write = (name: string, source: string) => {
    mkdirSync(join(temp, "resources", "adapters"), { recursive: true });
    writeFileSync(join(temp, "resources", "adapters", name), source);
  };

  it("loads the adapter from the payload with a token-free context and uses its credential", async () => {
    write(
      "credential.mjs",
      `export default (context) => {
        globalThis.__pishipAdapterContext = context;
        return {
          mode: "adapter",
          requiresIdentity: false,
          async acquire() {
            return {
              kind: "api_key",
              secret: { reveal: () => "sk-adapter-issued-key" },
            };
          },
        };
      };`,
    );
    const distribution = open("./adapters/credential.mjs");
    const activated = await distribution.activate({
      requestedModel: "acme/coder",
    });
    expect(activated.selectedModel).toBe("acme/coder");
    expect(activated.credential.secret?.reveal()).toBe("sk-adapter-issued-key");
    // The adapter's duck-typed secret is re-wrapped, so it always redacts.
    expect(activated.credential.secret).toBeInstanceOf(SecretValue);
    expect(JSON.stringify(activated.credential)).not.toContain("sk-adapter");
    expect(inspect(activated.credential, { depth: 10 })).not.toContain(
      "sk-adapter",
    );
    const context = (globalThis as Record<string, unknown>)
      .__pishipAdapterContext as Record<string, unknown>;
    expect(context).toMatchObject({
      distributionId: "mypi",
      endpoints: { baseUrl: services.gatewayUrl },
    });
    expect(typeof context.fetch).toBe("function");
    expect(JSON.stringify(context)).not.toContain("sk-adapter");
  });

  it("counts adapter load failures as provider load failures", async () => {
    const metrics = new LocalMetrics(join(temp, "state"));
    const distribution = DistributionAccess.open({
      ...open("./adapters/missing.mjs").options,
      metrics,
    });
    await expect(distribution.activate()).rejects.toMatchObject({
      code: "CONFIG_INVALID",
    });
    write("throws.mjs", "throw new Error('adapter crashed');");
    await expect(
      DistributionAccess.open({
        ...open("./adapters/throws.mjs").options,
        metrics,
      }).activate(),
    ).rejects.toThrow("adapter crashed");
    expect(metrics.snapshot().providerLoadFailures).toEqual({
      CONFIG_INVALID: 2,
    });
    expect(metrics.snapshot().resourceLoadFailures).toBeUndefined();
  });

  it("fails visibly for a missing or malformed adapter", async () => {
    await expect(
      open("./adapters/missing.mjs").activate(),
    ).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining("missing from the verified payload"),
    });
    write("object.mjs", "export default { acquire() {} };");
    await expect(
      open("./adapters/object.mjs").activate(),
    ).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining("default-export a factory"),
    });
    write("empty.mjs", "export default () => null;");
    await expect(open("./adapters/empty.mjs").activate()).rejects.toMatchObject(
      {
        code: "CONFIG_INVALID",
        message: expect.stringContaining("returned no provider"),
      },
    );
  });

  it("stops waiting for an adapter whose acquire never settles, releases the lock, and repeats the key", {
    timeout: 5_000,
  }, async () => {
    write(
      "hangs.mjs",
      `export default () => ({
        mode: "adapter",
        requiresIdentity: false,
        acquire(_identity, ctx) {
          (globalThis.__pishipHungAcquire ??= []).push(ctx);
          return new Promise(() => {});
        },
      });`,
    );
    const options = {
      ...open("./adapters/hangs.mjs").options,
      adapterTimeoutMs: 50,
    };
    const timedOut = {
      code: "CREDENTIAL_ACQUIRE_FAILED",
      retryable: true,
      message:
        "The credential adapter ./adapters/hangs.mjs did not answer acquire() within 1 s",
      sanitizedDetail: expect.objectContaining({
        adapter: "./adapters/hangs.mjs",
        phase: "acquire",
        reason: "timeout",
        outcome: "unknown",
      }),
    };
    await expect(
      DistributionAccess.open(options).activate(),
    ).rejects.toMatchObject(timedOut);
    // The lock is free (a held one would keep the next launch waiting) and
    // the request whose answer never came keeps its idempotency key.
    const locks = readdirSync(join(temp, "state"), { recursive: true }).filter(
      (name) => String(name).endsWith(".lock"),
    );
    expect(locks).toEqual([]);
    await expect(
      DistributionAccess.open(options).activate(),
    ).rejects.toMatchObject(timedOut);
    const calls = (globalThis as Record<string, unknown>)
      .__pishipHungAcquire as {
      idempotencyKey?: string;
      signal?: AbortSignal;
    }[];
    expect(calls).toHaveLength(2);
    expect(calls.every((ctx) => ctx.signal?.aborted)).toBe(true);
    expect(calls[0]?.idempotencyKey).toBeTruthy();
    expect(calls[1]?.idempotencyKey).toBe(calls[0]?.idempotencyKey);
  });

  it("stops waiting for an adapter module or factory that never settles", {
    timeout: 5_000,
  }, async () => {
    write("factory.mjs", "export default () => new Promise(() => {});");
    await expect(
      DistributionAccess.open({
        ...open("./adapters/factory.mjs").options,
        adapterTimeoutMs: 50,
      }).activate(),
    ).rejects.toMatchObject({
      code: "CONFIG_UNAVAILABLE",
      retryable: true,
      message:
        "The credential adapter ./adapters/factory.mjs did not load within 1 s",
    });
    // The import has its own deadline: adapterTimeoutMs bounds the factory.
    write("top-level.mjs", "await new Promise(() => {});");
    await expect(
      loadAdapter(
        temp,
        "./adapters/top-level.mjs",
        "credential",
        {} as AdapterContext,
        50,
        50,
      ),
    ).rejects.toMatchObject({ code: "CONFIG_UNAVAILABLE", retryable: true });
  });

  it("names the adapter whose module or factory fails to load", async () => {
    const load = (file: string) =>
      loadAdapter(
        temp,
        `./adapters/${file}`,
        "credential",
        {} as AdapterContext,
      );
    write("sibling.mjs", 'import "./helpers.mjs"; export default () => ({});');
    await expect(load("sibling.mjs")).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringMatching(
        /^The credential adapter \.\/adapters\/sibling\.mjs failed to load: .*helpers\.mjs/,
      ),
      userAction: expect.stringContaining("adapter-sdk.md"),
    });
    write("syntax.mjs", "export default (");
    await expect(load("syntax.mjs")).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining(
        "The credential adapter ./adapters/syntax.mjs failed to load:",
      ),
    });
    write(
      "throws.mjs",
      'export default () => { throw new Error("token sk-live-0123456789abcdef0123456789 rejected"); };',
    );
    const error = await load("throws.mjs").catch((caught: unknown) => caught);
    expect(error).toMatchObject({ code: "CONFIG_INVALID" });
    expect((error as Error).message).not.toContain("sk-live-0123456789");
  });
});

describe("credential adapter deadlines", () => {
  const credential = {
    kind: "api_key" as const,
    secret: new SecretValue("sk-late-credential-0001"),
  };
  const late = () => {
    let issue: (value: typeof credential) => void = () => {};
    const revoked: unknown[] = [];
    const provider = boundedCredentialProvider(
      {
        mode: "adapter",
        requiresIdentity: false,
        acquire: () =>
          new Promise((resolve) => {
            issue = resolve;
          }),
        revoke: async (value) => {
          revoked.push(value);
        },
      },
      "./adapters/late.mjs",
      { timeoutMs: 20 },
    );
    return { provider, issue: (value = credential) => issue(value), revoked };
  };
  const settled = () => new Promise((resolve) => setTimeout(resolve, 10));

  it("revokes a credential issued after the deadline for a request no key can repeat", async () => {
    const { provider, issue, revoked } = late();
    await expect(
      provider.acquire(null, { distributionId: "mypi" }),
    ).rejects.toMatchObject({
      code: "CREDENTIAL_ACQUIRE_FAILED",
      retryable: true,
    });
    issue();
    await settled();
    expect(revoked).toEqual([credential]);
  });

  it("leaves a late credential to the idempotency key that recovers it", async () => {
    const { provider, issue, revoked } = late();
    await expect(
      provider.acquire(null, { distributionId: "mypi", idempotencyKey: "k-1" }),
    ).rejects.toMatchObject({
      code: "CREDENTIAL_ACQUIRE_FAILED",
      retryable: true,
    });
    issue();
    await settled();
    expect(revoked).toEqual([]);
  });

  it("ends a cancelled call that ignores its signal, and keeps the provider's declarations", async () => {
    const provider = boundedCredentialProvider(
      Object.assign(
        {
          mode: "adapter" as const,
          requiresIdentity: true,
          acquire: () => new Promise<never>(() => {}),
        },
        { revocable: false },
      ),
      "./adapters/hangs.mjs",
    );
    const controller = new AbortController();
    const acquire = provider.acquire(null, {
      distributionId: "mypi",
      signal: controller.signal,
    });
    controller.abort();
    await expect(acquire).rejects.toMatchObject({
      code: "CREDENTIAL_ACQUIRE_FAILED",
      retryable: false,
      sanitizedDetail: expect.objectContaining({ outcome: "unknown" }),
    });
    expect(provider).toMatchObject({
      mode: "adapter",
      requiresIdentity: true,
      revocable: false,
    });
    expect(provider.refresh).toBeUndefined();
    expect(provider.revoke).toBeUndefined();
  });
});

describe("access lifecycle events and identity refresh (fixtures)", () => {
  let services: Awaited<ReturnType<typeof startLocalServices>>;
  let options: Parameters<typeof DistributionAccess.open>[0];
  let store: MemorySecretStore;
  let events: AccessEvent[];
  beforeEach(async () => {
    services = await startLocalServices();
    store = new MemorySecretStore();
    events = [];
    options = {
      app: demo.app as Manifest["app"],
      mode: "managed",
      access: {
        ...access,
        identity: {
          ...access.identity,
          oidc: {
            ...(access.identity as { oidc: object }).oidc,
            redirectUri: "http://127.0.0.1/callback",
          },
        },
      } as AccessManifest,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: services.env(),
      secretStore: store,
      onEvent: (event) => events.push(event),
    };
  });
  afterEach(() => services.close());
  const names = () => events.map((event) => event.event);

  it("records acquisitions, renewals, replacement revokes, and sign-out accurately without secrets", async () => {
    const distribution = DistributionAccess.open(options);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    expect(names()).toEqual(["identity.login", "credential.acquire"]);
    // A launch that reuses the stored credential acquires nothing.
    events.length = 0;
    await DistributionAccess.open(options).activate();
    expect(names()).toEqual([]);
    // Login again: the previous credential is revoked before it is replaced.
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    // The previous credential is revoked and deleted before the new
    // identity is stored.
    expect(events).toEqual([
      {
        event: "credential.revoke",
        detail: expect.objectContaining({
          mode: "http-broker",
          reason: "replace",
          revocation: "revoked",
          credentialId: "vk_demo_1",
        }),
      },
      { event: "identity.login", detail: { expiresAt: expect.any(String) } },
      {
        event: "credential.acquire",
        detail: expect.objectContaining({ credentialId: "vk_demo_2" }),
      },
    ]);
    expect(services.state.revokedCredentials).toEqual(["vk_demo_1"]);
    // A gateway rejection renews the credential: a refresh, not an acquire.
    events.length = 0;
    for (const entry of services.state.credentials.values())
      entry.revoked = true;
    services.knobs.gatewayModels = ["acme/coder", "acme/general"];
    await DistributionAccess.open(options).requestSecret({ force: true });
    expect(events).toEqual([
      {
        event: "credential.refresh",
        detail: expect.objectContaining({ reason: "rejected" }),
      },
    ]);
    events.length = 0;
    expect(await distribution.logout()).toEqual([]);
    expect(events).toEqual([
      {
        event: "credential.revoke",
        detail: expect.objectContaining({
          reason: "logout",
          revocation: "revoked",
        }),
      },
      { event: "identity.logout", detail: { revocation: "completed" } },
    ]);
    // Signing out again finds nothing and records nothing.
    events.length = 0;
    expect(await distribution.logout()).toEqual([]);
    expect(events).toEqual([]);
    const secrets = [
      ...services.state.credentials.keys(),
      ...services.state.accessTokens.keys(),
      ...services.state.refreshTokens.keys(),
    ];
    const text = JSON.stringify(events);
    for (const secret of secrets) expect(text).not.toContain(secret);
  });

  it("reports unsupported revocation for a broker without a revoke endpoint", async () => {
    const noRevoke = {
      ...options,
      access: {
        ...options.access,
        credential: {
          ...(options.access as AccessManifest).credential,
          broker: {
            endpoint: (options.access as AccessManifest).credential.broker
              ?.endpoint,
          },
        },
      } as AccessManifest,
    };
    const distribution = DistributionAccess.open(noRevoke);
    await distribution.login({ openUrl: (url) => void services.approve(url) });
    events.length = 0;
    await distribution.logout();
    expect(events[0]).toMatchObject({
      event: "credential.revoke",
      detail: { revocation: "unsupported" },
    });
    expect(services.state.revokedCredentials).toEqual([]);
  });

  it("shares one identity refresh between concurrent launches with rotating refresh tokens", async () => {
    // Access tokens that expire within the 60-second refresh window.
    services.knobs.accessTokenTtl = 30;
    await DistributionAccess.open(options).login({
      openUrl: (url) => void services.approve(url),
    });
    events.length = 0;
    const [first, second] = await Promise.all([
      DistributionAccess.open(options).currentIdentity({ required: true }),
      DistributionAccess.open(options).currentIdentity({ required: true }),
    ]);
    const refreshes = services.state.requests.filter((item: { body: string }) =>
      item.body.includes("grant_type=refresh_token"),
    );
    expect(refreshes).toHaveLength(1);
    expect(first?.accessToken?.reveal()).toBe(second?.accessToken?.reveal());
    expect(names()).toEqual(["identity.refresh"]);
    expect(events[0]?.detail).toMatchObject({ reason: "expiring" });
    // Only the current identity generation (and none of the replaced one) is stored.
    expect(store.refs().filter((ref) => ref.includes(":identity#"))).toEqual([
      "piship:acmecode:identity#2",
    ]);
    // A later launch keeps working with the rotated refresh token.
    await expect(
      DistributionAccess.open(options).currentIdentity({ required: true }),
    ).resolves.toMatchObject({ subject: "demo-user-1" });
  });

  describe("in-session identity renewal", () => {
    let offset: number;
    let session: DistributionAccess;
    const leaks = () => [
      ...services.state.credentials.keys(),
      ...services.state.accessTokens.keys(),
      ...services.state.refreshTokens.keys(),
    ];
    const refreshCount = () =>
      services.state.requests.filter((item: { body: string }) =>
        item.body.includes("grant_type=refresh_token"),
      ).length;
    const failure = async () => {
      const error = await session.requestSecret().catch((caught) => caught);
      expect(error).toBeInstanceOf(PiShipError);
      const text = `${error.message}\n${error.stack}\n${JSON.stringify(error)}\n${JSON.stringify(events)}`;
      for (const secret of leaks()) expect(text).not.toContain(secret);
      return error as PiShipError;
    };
    beforeEach(async () => {
      // The access token is always inside its 60 s refresh window and the
      // credential inside `refresh.beforeExpiry` (5 m), so every request renews.
      services.knobs.accessTokenTtl = 30;
      services.knobs.credentialTtl = 120;
      offset = 0;
      session = DistributionAccess.open({
        ...options,
        now: () => Date.now() + offset,
      });
      await session.login({ openUrl: (url) => void services.approve(url) });
    });

    it("does not store a refreshed identity already expired by the session clock", async () => {
      const identityRefs = store
        .refs()
        .filter((ref) => ref.includes(":identity#"));
      const issued = services.state.credentialCount;
      offset = 31_000; // New 30-second tokens are expired for this session.
      expect(await failure()).toMatchObject({ code: "IDENTITY_EXPIRED" });
      expect(store.refs().filter((ref) => ref.includes(":identity#"))).toEqual(
        identityRefs,
      );
      expect(services.state.credentialCount).toBe(issued);
      expect(names()).not.toContain("identity.refresh");
    });

    it("shares one renewal across concurrent requests in a running session", async () => {
      const [first, second, third] = await Promise.all([
        session.requestSecret(),
        session.requestSecret(),
        session.requestSecret(),
      ]);
      // Short-lived broker credentials may rotate separately; only the
      // identity refresh must be shared by these requests.
      for (const credential of [first, second, third])
        expect(credential?.reveal()).toBeTruthy();
      expect(
        services.state.requests.filter((item: { body: string }) =>
          item.body.includes("grant_type=refresh_token"),
        ),
      ).toHaveLength(1);
      expect(
        names().filter((name) => name === "identity.refresh"),
      ).toHaveLength(1);
    });

    it("shares retries across concurrent live-session requests during an IdP outage", async () => {
      services.knobs.tokenFaults.push({ status: 503 }, { status: 503 });
      const credentials = await Promise.all([
        session.requestSecret(),
        session.requestSecret(),
        session.requestSecret(),
      ]);
      for (const credential of credentials)
        expect(credential?.reveal()).toBeTruthy();
      expect(refreshCount()).toBe(3);
      expect(
        names().filter((name) => name === "identity.refresh"),
      ).toHaveLength(1);
      const audit = JSON.stringify(events);
      for (const secret of leaks()) expect(audit).not.toContain(secret);
    });

    it("recovers from transient provider failures during a live-session renewal", async () => {
      services.knobs.tokenFaults.push({ status: 503 }, { status: 503 });
      const credential = await session.requestSecret();
      expect(credential?.reveal()).toBeTruthy();
      expect(
        services.state.requests.filter((item: { body: string }) =>
          item.body.includes("grant_type=refresh_token"),
        ),
      ).toHaveLength(3);
      expect(
        names().filter((name) => name === "identity.refresh"),
      ).toHaveLength(1);
      const audit = JSON.stringify(events);
      for (const secret of leaks()) expect(audit).not.toContain(secret);
    });

    it("keeps rotated refresh tokens out of session state and audit", async () => {
      const previous = [...services.state.refreshTokens.keys()];
      await session.requestSecret();
      const current = [...services.state.refreshTokens.keys()];
      expect(current).not.toEqual(previous);
      const secrets = [...new Set([...previous, ...leaks()])];
      expect(secretScan(join(temp, "state"), secrets)).toEqual([]);
      const audit = JSON.stringify(events);
      for (const secret of secrets) expect(audit).not.toContain(secret);
    });

    it("stops live-session renewal after three transient failures without issuing a credential", async () => {
      const issued = services.state.credentialCount;
      services.knobs.tokenFaults.push(
        { status: 503 },
        { status: 503 },
        { status: 503 },
        { status: 503 },
      );
      offset = 130_000; // The existing credential is expired; no fallback is safe.
      expect(await failure()).toMatchObject({
        code: "GATEWAY_UNREACHABLE",
        retryable: true,
      });
      expect(refreshCount()).toBe(3);
      expect(services.knobs.tokenFaults).toHaveLength(1);
      expect(services.state.credentialCount).toBe(issued);
    });

    it("renews the sign-in silently and keeps the credential through an identity provider outage", async () => {
      const first = (await session.requestSecret())?.reveal();
      expect(names()).toContain("identity.refresh");
      services.knobs.tokenStatus = 503;
      // Still valid: the outage does not end the session.
      expect((await session.requestSecret())?.reveal()).toBe(first);
      expect((await session.requestSecret())?.reveal()).toBe(first);
      // Once the provider answers again, the next request renews.
      services.knobs.tokenStatus = undefined;
      const renewed = (await session.requestSecret())?.reveal();
      expect(renewed).toBeTruthy();
      expect(renewed).not.toBe(first);
    });

    it("fails closed on an outage once the credential has expired", async () => {
      await session.requestSecret();
      services.knobs.tokenStatus = 503;
      offset = 130_000;
      expect(await failure()).toMatchObject({ retryable: true });
    });

    it("never keeps a credential across a forced renewal the provider cannot answer", async () => {
      await session.requestSecret();
      services.knobs.tokenStatus = 503;
      await expect(session.requestSecret({ force: true })).rejects.toThrow();
    });

    it("ends the session's credential when the sign-in was revoked", async () => {
      await session.requestSecret();
      const before = refreshCount();
      // Revoke the refresh tokens, keeping them for the leak scan.
      const revoked = [...services.state.refreshTokens.keys()];
      services.state.refreshTokens.clear();
      const error = await failure();
      for (const token of revoked)
        expect(
          `${error.message}\n${error.stack}\n${JSON.stringify(error)}\n${JSON.stringify(events)}`,
        ).not.toContain(token);
      expect(error).toMatchObject({ code: "IDENTITY_EXPIRED" });
      expect(refreshCount()).toBe(before + 1);
      // A later outage does not bring the old credential back.
      services.knobs.tokenStatus = 503;
      expect(await failure()).toMatchObject({ retryable: true });
    });

    it("ends the session's credential when the renewed sign-in names another subject", async () => {
      await session.requestSecret();
      const before = refreshCount();
      const issued = services.state.credentialCount;
      services.knobs.refreshSubject = "demo-user-2";
      expect(await failure()).toMatchObject({ code: "IDENTITY_INVALID" });
      expect(refreshCount()).toBe(before + 1);
      expect(services.state.credentialCount).toBe(issued);
      services.knobs.tokenStatus = 503;
      expect(await failure()).toMatchObject({ retryable: true });
    });
  });

  describe("launch during an identity provider outage", () => {
    let offset: number;
    const launch = () =>
      DistributionAccess.open({
        ...options,
        now: () => Date.now() + offset,
      }).activate();
    beforeEach(async () => {
      // The identity token outlives nothing; the credential is valid for an hour.
      services.knobs.accessTokenTtl = 30;
      services.knobs.credentialTtl = 3600;
      offset = 0;
      await DistributionAccess.open(options).login({
        openUrl: (url) => void services.approve(url),
      });
      offset = 31_000; // The identity token has expired; the credential has not.
    });

    it("continues with the valid credential and says until when", async () => {
      const issued = services.state.credentialCount;
      services.knobs.tokenStatus = 503;
      const activated = await launch();
      expect(activated.identity).toMatchObject({ subject: "demo-user-1" });
      // The identity token that could not be refreshed is not carried along.
      expect(activated.identity?.accessToken).toBeUndefined();
      expect(activated.identity?.refreshToken).toBeUndefined();
      expect(activated.notices.join("\n")).toMatch(
        /Sign-in could not be refreshed \(.*HTTP 503.*\); continuing with the current credential until it expires at \d{4}-/,
      );
      expect(services.state.credentialCount).toBe(issued);
      expect(names()).not.toContain("credential.refresh");
      // Once the provider answers, the next launch refreshes the sign-in.
      services.knobs.tokenStatus = undefined;
      offset = 0; // Fresh 30-second tokens must not be expired by the launch clock.
      const renewed = await launch();
      expect(renewed.identity?.accessToken).toBeDefined();
      expect(renewed.notices.join("\n")).not.toContain(
        "could not be refreshed",
      );
    });

    it("still fails when the sign-in was revoked (invalid_grant)", async () => {
      services.state.refreshTokens.clear();
      await expect(launch()).rejects.toMatchObject({
        code: "IDENTITY_EXPIRED",
      });
    });

    it("never falls back to the credential when the inline sign-in after a revoked refresh fails temporarily", async () => {
      services.state.refreshTokens.clear();
      let signIns = 0;
      const activation = DistributionAccess.open({
        ...options,
        now: () => Date.now() + offset,
        loginInline: async () => {
          signIns++;
          throw new PiShipError("GATEWAY_UNREACHABLE", "IdP down", {
            component: "identity",
            retryable: true,
          });
        },
      }).activate();
      await expect(activation).rejects.toMatchObject({
        code: "GATEWAY_UNREACHABLE",
      });
      expect(signIns).toBe(1);
    });

    it("still fails when the refreshed identity is already expired", async () => {
      offset = 62_000; // New 30-second tokens are expired by the launch clock.
      await expect(launch()).rejects.toMatchObject({
        code: "IDENTITY_EXPIRED",
      });
    });

    it("still fails when the refresh names another principal", async () => {
      services.knobs.refreshSubject = "demo-user-2";
      await expect(launch()).rejects.toMatchObject({
        code: "IDENTITY_INVALID",
      });
    });

    it("fails on the outage when the credential is bound to another principal", async () => {
      const path = join(
        temp,
        "state",
        "credentials-metadata",
        "inference.json",
      );
      const metadata = JSON.parse(readFileSync(path, "utf8"));
      writeFileSync(
        path,
        JSON.stringify({
          ...metadata,
          principal: { ...metadata.principal, subject: "demo-user-2" },
        }),
      );
      services.knobs.tokenStatus = 503;
      await expect(launch()).rejects.toMatchObject({
        code: "GATEWAY_UNREACHABLE",
        retryable: true,
      });
    });

    it("fails on the outage once the credential needs renewal", async () => {
      const issued = services.state.credentialCount;
      services.knobs.tokenStatus = 503;
      offset = 3_400_000; // Inside refresh.beforeExpiry (5 m).
      await expect(launch()).rejects.toMatchObject({
        code: "GATEWAY_UNREACHABLE",
        retryable: true,
      });
      offset = 3_700_000; // Expired.
      await expect(launch()).rejects.toMatchObject({ retryable: true });
      expect(services.state.credentialCount).toBe(issued);
    });
  });
});

describe("identity requirements of credential providers", () => {
  it("rejects an adapter that requires identity when identity.mode is none", async () => {
    const manifest = parseManifest({
      schema: PISHIP_SCHEMA_V1ALPHA2,
      app: { id: "mypi", name: "MyPi", command: "mypi", version: "1.0.0" },
      runtime: { pi: "1.11.0" },
      deployment: { mode: "personal" },
      credential: { provider: "adapter", adapter: "./adapters/needs-id.mjs" },
      inference: {
        provider: "openai-compatible",
        baseUrl: "http://127.0.0.1:9/v1",
      },
      models: {
        allowed: ["acme/coder"],
        catalog: {
          "acme/coder": {
            name: "Coder",
            contextWindow: 32000,
            maxOutputTokens: 2048,
          },
        },
      },
    });
    mkdirSync(join(temp, "resources", "adapters"), { recursive: true });
    writeFileSync(
      join(temp, "resources", "adapters", "needs-id.mjs"),
      `export default () => ({
        mode: "adapter",
        requiresIdentity: true,
        async acquire(identity) {
          globalThis.__pishipNullIdentity = identity === null;
          return { kind: "api_key", secret: "sk-never-issued-000" };
        },
      });`,
    );
    const distribution = DistributionAccess.open({
      app: manifest.app,
      mode: "personal",
      access: manifest.access as AccessManifest,
      stateDir: join(temp, "state"),
      distributionDir: temp,
      env: {},
      secretStore: new MemorySecretStore(),
    });
    await expect(distribution.activate()).rejects.toMatchObject({
      code: "CONFIG_INVALID",
      message: expect.stringContaining("requires a signed-in identity"),
    });
    await expect(
      distribution.login({ openUrl: () => {} }),
    ).rejects.toMatchObject({ code: "CONFIG_INVALID" });
    expect(
      (globalThis as Record<string, unknown>).__pishipNullIdentity,
    ).toBeUndefined();
  });
});

describe("capability model requirements", () => {
  const capability = (
    requirements: CapabilityConfig["requirements"],
    enabled = true,
  ): CapabilityConfig => ({
    name: "workflow",
    enabled,
    settings: {},
    ...(requirements ? { requirements } : {}),
  });
  describe("at launch (fixtures)", () => {
    let services: Awaited<ReturnType<typeof startLocalServices>>;
    beforeEach(async () => {
      services = await startLocalServices();
    });
    afterEach(() => services.close());
    const open = (capabilities: readonly CapabilityConfig[]) =>
      DistributionAccess.open({
        app: demo.app as Manifest["app"],
        mode: "managed",
        access: {
          ...access,
          identity: {
            ...access.identity,
            oidc: {
              ...(access.identity as { oidc: object }).oidc,
              redirectUri: "http://127.0.0.1/callback",
            },
          },
        } as AccessManifest,
        stateDir: join(temp, "state"),
        distributionDir: temp,
        env: services.env(),
        secretStore: new MemorySecretStore(),
        capabilities,
      });

    it("refuses an incompatible selected model and never substitutes another", async () => {
      const distribution = open([capability({ minContextWindow: 100000 })]);
      await distribution.login({
        openUrl: (url) => void services.approve(url),
      });
      const activated = await distribution.activate();
      expect(activated.selectedModel).toBe("acme/coder");
      expect(activated.incompatibleModels).toEqual({
        "acme/general":
          "workflow: the context window 64000 is below the required 100000",
      });
      expect(() =>
        DistributionAccess.checkSelection(activated, "acme/general"),
      ).toThrow(expect.objectContaining({ code: "MODEL_INCOMPATIBLE" }));
      const error = await distribution
        .activate({ requestedModel: "acme/general" })
        .catch((caught: unknown) => caught);
      expect(error).toBeInstanceOf(PiShipError);
      expect(error).toMatchObject({
        code: "MODEL_INCOMPATIBLE",
        retryable: false,
        userAction: "Choose a compatible model with --model: acme/coder",
        sanitizedDetail: {
          model: "acmecode/acme/general",
          capabilities: [
            {
              capability: "workflow",
              reasons: [
                "the context window 64000 is below the required 100000",
              ],
            },
          ],
        },
      });
      expect((error as Error).message).toContain(
        "Model acmecode/acme/general does not meet the model requirements of capability workflow",
      );
      const secrets = [
        ...services.state.credentials.keys(),
        ...services.state.accessTokens.keys(),
      ];
      const text = JSON.stringify(error) + String((error as Error).message);
      for (const secret of secrets) expect(text).not.toContain(secret);
    });

    it("fails closed when no allowed model has the required metadata", async () => {
      const distribution = open([capability({ structuredOutput: true })]);
      await distribution.login({
        openUrl: (url) => void services.approve(url),
      });
      await expect(distribution.activate()).rejects.toMatchObject({
        code: "MODEL_INCOMPATIBLE",
        message: expect.stringContaining(
          "structured output support is unknown",
        ),
        userAction: expect.stringContaining(
          "capabilities.workflow.requirements",
        ),
      });
    });

    it("gives the capability report the same verdict as launch", async () => {
      const compatible = (distribution: DistributionAccess) =>
        computeCapabilityStates({
          capabilities: distribution.options.capabilities ?? [],
          policy: { providerTrust: {} } as never,
          piVersion: "1.11.0",
          platform: process.platform,
          model: configuredModel(distribution.options),
        }).find((state) => state.name === "workflow")?.axes.compatible;
      const meets = open([capability({ minContextWindow: 100000 })]);
      expect(configuredModel(meets.options)).toMatchObject({
        id: "acmecode/acme/coder",
        metadata: { id: "acme/coder" },
      });
      expect(compatible(meets)?.value).not.toBe("no");
      await meets.login({ openUrl: (url) => void services.approve(url) });
      await expect(meets.activate()).resolves.toMatchObject({
        selectedModel: "acme/coder",
      });
      const fails = open([capability({ structuredOutput: true })]);
      expect(compatible(fails)).toEqual({
        value: "no",
        reason:
          "Model acmecode/acme/coder does not meet the model requirements: structured output support is unknown",
      });
      await fails.login({ openUrl: (url) => void services.approve(url) });
      await expect(fails.activate()).rejects.toMatchObject({
        code: "MODEL_INCOMPATIBLE",
        message: expect.stringContaining(
          "capability workflow (structured output support is unknown)",
        ),
      });
    });

    it("reports unreadable preferences offline without moving them", () => {
      const distribution = open([]);
      const path = accessStatePaths(distribution.options.stateDir).preferences;
      mkdirSync(join(path, ".."), { recursive: true });
      writeFileSync(path, "{");
      expect(() => configuredModel(distribution.options)).toThrow(
        expect.objectContaining({ code: "CONFIG_INVALID" }),
      );
      expect(readFileSync(path, "utf8")).toBe("{");
    });

    it("ignores the requirements of a disabled capability", async () => {
      const distribution = open([
        capability({ structuredOutput: true }, false),
      ]);
      await distribution.login({
        openUrl: (url) => void services.approve(url),
      });
      await expect(distribution.activate()).resolves.toMatchObject({
        selectedModel: "acme/coder",
        incompatibleModels: {},
      });
    });
  });

  it("refuses Pi-native models, whose metadata PiShip cannot verify", async () => {
    const personal = parseManifest({
      schema: PISHIP_SCHEMA_V1ALPHA2,
      app: { id: "mypi", name: "MyPi", command: "mypi", version: "1.0.0" },
      runtime: { pi: "1.11.0" },
      deployment: { mode: "personal" },
    });
    const open = (capabilities: readonly CapabilityConfig[]) =>
      DistributionAccess.open({
        app: personal.app,
        mode: "personal",
        access: personal.access as AccessManifest,
        stateDir: join(temp, "state"),
        distributionDir: temp,
        env: {},
        secretStore: new MemorySecretStore(),
        capabilities,
      });
    const requiring = open([capability({ tools: true })]);
    await expect(
      requiring.activate({ requestedModel: "openai/gpt-x" }),
    ).rejects.toMatchObject({
      code: "MODEL_INCOMPATIBLE",
      message: expect.stringContaining("tool calling support is unknown"),
    });
    await expect(requiring.activate()).rejects.toMatchObject({
      code: "MODEL_INCOMPATIBLE",
    });
    await expect(
      open([capability(undefined)]).activate({
        requestedModel: "openai/gpt-x",
      }),
    ).resolves.toMatchObject({ selectedModel: "openai/gpt-x" });
  });
});
