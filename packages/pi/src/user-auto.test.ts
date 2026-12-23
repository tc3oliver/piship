// The user's auto mode (`policy.userAuto`) in governed sessions: what it
// approves, what it never touches, its audit, and how `/auto`, `policy
// explain`, and doctor report it.
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  type ExtensionFactory,
  type ExtensionToolContext,
  type InlineExtension,
  SessionManager,
  type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import {
  type AuditEvent,
  type ManagedFetch,
  PiShipError,
} from "@piship/contracts";
import { resolveLock, setUserAuto, userAutoPath } from "@piship/core";
import { afterEach, describe, expect, it } from "vitest";
import { governanceHooks } from "./builtins.js";
import { runPolicy } from "./commands/governance.js";
import { policyGroup } from "./doctor/policy.js";
import type { DoctorData } from "./doctor/data.js";
import { GovernanceSession, inspectGovernance } from "./governance-session.js";
import { governedTools } from "./governed-tools.js";
import type { LaunchContext } from "./launch/context.js";

const roots: string[] = [];
const sessions: GovernanceSession[] = [];
afterEach(async () => {
  for (const session of sessions.splice(0))
    await session.close().catch(() => undefined);
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});

const POLICY = [
  "policy:",
  "  id: unit",
  "  version: 1",
  "  default: ask",
  "  enforced:",
  '    - { id: secrets, action: filesystem.read, resource: "~/.ssh/**", effect: deny }',
  '    - { id: keep-asking, action: filesystem.write, resource: "workspace/kept/**", effect: ask }',
  '    - { id: push, action: shell.execute, resource: "git push**", effect: ask }',
  "    - { id: read-tool, action: tool.execute, resource: read, effect: ask, reason: Read-tool-canary }",
  "  defaults:",
  '    - { id: read, action: filesystem.read, resource: "workspace/**", effect: allow }',
  '    - { id: write, action: filesystem.write, resource: "workspace/**", effect: ask }',
  '    - { id: no-rm, action: shell.execute, resource: "rm **", effect: deny }',
  '    - { id: tools, action: tool.execute, resource: "*", effect: allow }',
  "audit:",
  "  enabled: true",
  "  sinks:",
  "    - { id: local, type: file, required: false }",
];

interface Setup {
  readonly userAuto?: "allowed" | "off";
  readonly mode?: "managed" | "personal";
  /** Switch auto mode on in the state before the session opens. */
  readonly on?: boolean;
  readonly userRules?: readonly unknown[];
}

/**
 * A governed distribution. The policy engine reads only the deployment mode,
 * so a v1alpha3 lock is switched to managed and given `policy.userAuto` (a
 * v1alpha5 field), as a managed v1alpha5 lock would carry it.
 */
function distribution(setup: Setup = {}) {
  const root = mkdtempSync(join(tmpdir(), "piship-user-auto-"));
  roots.push(root);
  const dir = join(root, "distribution");
  const workspace = join(root, "workspace");
  const home = join(root, "home");
  const stateDir = join(root, "state");
  for (const path of [dir, join(workspace, "kept"), join(home, ".ssh")])
    mkdirSync(path, { recursive: true });
  writeFileSync(join(home, ".ssh", "id_rsa"), "private-key-canary\n");
  writeFileSync(join(workspace, "notes.txt"), "source-canary\n");
  if (setup.userRules) {
    mkdirSync(join(stateDir, "config"), { recursive: true });
    writeFileSync(
      join(stateDir, "config", "policy.json"),
      JSON.stringify(setup.userRules),
    );
  }
  const manifest = join(dir, "piship.yaml");
  writeFileSync(
    manifest,
    [
      "schema: piship/v1alpha3",
      "app: { id: unit, name: Unit, command: unit, version: 0.1.0 }",
      'runtime: { pi: "1.11.0" }',
      "deployment: { mode: personal }",
      ...POLICY,
      "",
    ].join("\n"),
  );
  const resolved = resolveLock(manifest);
  const governance = resolved.governance;
  if (!governance) throw new Error("no governance");
  const lock = {
    ...resolved,
    deployment: { ...resolved.deployment, mode: setup.mode ?? "managed" },
    governance: {
      ...governance,
      manifest: {
        ...governance.manifest,
        policy: {
          ...governance.manifest.policy,
          ...(setup.userAuto ? { userAuto: setup.userAuto } : {}),
        },
      },
    },
  } as Parameters<typeof GovernanceSession.open>[0]["lock"];
  if (setup.on) setUserAuto(stateDir, true);
  const options = {
    lock,
    distributionDir: dir,
    stateDir,
    cwd: workspace,
    piVersion: "1.11.0",
    interactive: false,
    fetch: (() => {
      throw new Error("no network in unit tests");
    }) as unknown as ManagedFetch,
    resolveTemplate: (_key: string, template: string) => template,
    homeDir: home,
    user: "alice",
  };
  const events = () =>
    readFileSync(join(stateDir, "logs", "audit.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as AuditEvent);
  return { root, dir, workspace, home, stateDir, lock, options, events };
}

async function open(setup: Setup = {}) {
  const built = distribution(setup);
  const session = await GovernanceSession.open(built.options);
  sessions.push(session);
  return { ...built, session };
}

/** A tool context; with `confirm`, an interactive one whose prompts count. */
function context(confirm?: () => Promise<boolean>) {
  const notices: string[] = [];
  const status: (string | undefined)[] = [];
  const ctx = {
    hasUI: !!confirm,
    sessionManager: SessionManager.inMemory(tmpdir()),
    ui: {
      confirm: confirm ?? (async () => false),
      // The approval prompt offers three answers through `select`; the test's
      // `confirm` still decides, and counts each prompt.
      select: async (_title: string, options: string[]) =>
        (await (confirm ?? (async () => false))()) ? options[0] : "Deny",
      setStatus: (_key: string, text: string | undefined) => status.push(text),
      notify: (message: string) => notices.push(message),
    },
  } as unknown as ExtensionToolContext;
  return { ctx, notices, status };
}

const factoryOf = (extension: InlineExtension): ExtensionFactory =>
  typeof extension === "function" ? extension : extension.factory;

function hooks(session: GovernanceSession) {
  const handlers = new Map<string, (event: unknown, ctx: unknown) => unknown>();
  const commands = new Map<
    string,
    { handler: (args: string, ctx: unknown) => Promise<void> }
  >();
  factoryOf(governanceHooks(session))({
    on: (event: string, handler: (event: unknown, ctx: unknown) => unknown) =>
      handlers.set(event, handler),
    registerCommand: (
      name: string,
      options: { handler: (args: string, ctx: unknown) => Promise<void> },
    ) => commands.set(name, options),
  } as never);
  return { handlers, commands };
}

function tool(session: GovernanceSession, workspace: string, name: string) {
  const found = governedTools(session, workspace).find(
    (item) => item.name === name,
  ) as ToolDefinition;
  return (params: unknown, ctx: ExtensionToolContext) =>
    found.execute("call", params as never, undefined, undefined, ctx);
}

describe("user auto mode in a governed session", () => {
  it("is off by default and leaves ask, headless and interactive, unchanged", async () => {
    const { session, workspace } = await open({ userAuto: "allowed" });
    expect(session.userAuto).toEqual({
      allowed: true,
      state: "off",
      active: false,
    });
    const write = tool(session, workspace, "write");
    await expect(
      write({ path: "a.txt", content: "x" }, context().ctx),
    ).rejects.toThrow(/rule write .*approval needs an interactive session/);
    let prompts = 0;
    await write(
      { path: "a.txt", content: "x" },
      context(async () => {
        prompts += 1;
        return true;
      }).ctx,
    );
    expect(prompts).toBeGreaterThan(0);
  });

  it("approves an ask from the distribution defaults without a prompt, headless and interactive", async () => {
    const { session, workspace, events } = await open({
      userAuto: "allowed",
      on: true,
    });
    expect(session.userAuto.active).toBe(true);
    const write = tool(session, workspace, "write");
    // Headless: no approval channel, and the ask resolves to allow.
    await write({ path: "headless.txt", content: "x" }, context().ctx);
    expect(readFileSync(join(workspace, "headless.txt"), "utf8")).toBe("x");
    // Interactive: the governed tools' confirm path is never reached.
    let prompts = 0;
    await write(
      { path: "interactive.txt", content: "y" },
      context(async () => {
        prompts += 1;
        return false;
      }).ctx,
    );
    expect(prompts).toBe(0);
    expect(existsSync(join(workspace, "interactive.txt"))).toBe(true);
    // policy.default ask (no rule) is approved too.
    const resolved = await session.decide(
      "web.request",
      "example.org",
      undefined,
    );
    expect(resolved).toMatchObject({ outcome: "allow", approval: "auto" });
    await session.close();
    const auto = events().filter(
      (event) => event.event === "policy.auto_approved",
    );
    expect(auto.length).toBeGreaterThanOrEqual(3);
    expect(auto[0]).toMatchObject({
      user: "alice",
      resource: "write",
      decision: "approved",
      policy: "unit@1",
      rule: "write",
      detail: {
        action: "filesystem.write",
        path: "workspace",
        approval: "auto",
      },
    });
    // Metadata only: no file content, path, or content capture.
    const text = JSON.stringify(auto);
    expect(text).not.toContain(workspace);
    expect(text).not.toContain('"content"');
    expect(
      events().find((event) => event.event === "policy.loaded"),
    ).toMatchObject({ detail: { userAuto: true } });
  });

  it("never touches deny, an enforced rule, or an explicit ask", async () => {
    const { session, workspace, home } = await open({
      userAuto: "allowed",
      on: true,
      userRules: [
        {
          id: "mine",
          action: "filesystem.write",
          resource: "workspace/mine/**",
          effect: "ask",
        },
      ],
    });
    mkdirSync(join(workspace, "mine"));
    await expect(
      tool(
        session,
        workspace,
        "read",
      )({ path: join(home, ".ssh", "id_rsa") }, context().ctx),
    ).rejects.toThrow(/rule secrets/);
    const shell = await session.decide("shell.execute", "rm -rf /", undefined);
    expect(shell).toMatchObject({ outcome: "deny", ruleId: "no-rm" });
    // An enforced ask and the user's own ask keep their prompt.
    for (const path of ["kept/a.txt", "mine/a.txt"]) {
      let prompts = 0;
      await expect(
        tool(
          session,
          workspace,
          "write",
        )(
          { path, content: "x" },
          context(async () => {
            prompts += 1;
            return false;
          }).ctx,
        ),
      ).rejects.toThrow(/declined by the user/);
      expect(prompts).toBeGreaterThan(0);
      expect(existsSync(join(workspace, path))).toBe(false);
    }
  });

  it("keeps a tool ask the user's own rule wrote, in the one prompt of the call, and never touches a tool deny", async () => {
    const { session, workspace } = await open({
      userAuto: "allowed",
      on: true,
      userRules: [
        { id: "mine", action: "tool.execute", resource: "bash", effect: "ask" },
        {
          id: "no-edit",
          action: "tool.execute",
          resource: "edit",
          effect: "deny",
        },
      ],
    });
    const bash = governedTools(session, workspace).find(
      (item) => item.name === "bash",
    ) as ToolDefinition;
    const hook = hooks(session).handlers.get("tool_call") as (
      event: unknown,
      ctx: unknown,
    ) => Promise<unknown>;
    // `echo` is a policy.default ask, which auto mode approves; the tool's
    // own ask still asks, once.
    for (const answer of [false, true]) {
      let prompts = 0;
      const { ctx } = context(async () => {
        prompts += 1;
        return answer;
      });
      const id = `call-${answer}`;
      expect(
        await hook({ toolName: "bash", toolCallId: id, input: {} }, ctx),
      ).toBeUndefined();
      const ran = bash
        .execute(id, { command: "echo hi" } as never, undefined, undefined, ctx)
        .then(
          () => true,
          () => false,
        );
      expect(await ran).toBe(answer);
      expect(prompts).toBe(1);
    }
    expect(
      await hook(
        { toolName: "edit", toolCallId: "e", input: {} },
        context(async () => true).ctx,
      ),
    ).toEqual(expect.objectContaining({ block: true }));
  });

  it("keeps an enforced tool ask, shown with its reason, in one prompt under auto mode and --yolo", async () => {
    for (const yolo of [false, true]) {
      const built = distribution({ userAuto: "allowed", on: !yolo });
      const session = await GovernanceSession.open({ ...built.options, yolo });
      sessions.push(session);
      const read = governedTools(session, built.workspace).find(
        (item) => item.name === "read",
      ) as ToolDefinition;
      const hook = hooks(session).handlers.get("tool_call") as (
        event: unknown,
        ctx: unknown,
      ) => Promise<unknown>;
      for (const answer of [false, true]) {
        const prompts: string[] = [];
        // An enforced ask offers no session scope: a yes/no confirm.
        const { ctx } = context((async (_title: string, message: string) => {
          prompts.push(message);
          return answer;
        }) as () => Promise<boolean>);
        const id = `call-${yolo}-${answer}`;
        expect(
          await hook({ toolName: "read", toolCallId: id, input: {} }, ctx),
        ).toBeUndefined();
        const ran = await read
          .execute(
            id,
            { path: "notes.txt" } as never,
            undefined,
            undefined,
            ctx,
          )
          .then(
            () => true,
            () => false,
          );
        expect(ran).toBe(answer);
        expect(prompts).toEqual([
          expect.stringMatching(
            /tool\.execute read\nRead-tool-canary\nRule: read-tool\nfilesystem\.read read: \S*notes\.txt$/,
          ),
        ]);
      }
    }
  });

  it("keeps an explicit shell ask when the command chains past its pattern", async () => {
    const { session } = await open({
      userAuto: "allowed",
      on: true,
      userRules: [
        {
          id: "mine",
          action: "shell.execute",
          resource: "npm publish**",
          effect: "ask",
        },
      ],
    });
    for (const [command, ruleId] of [
      ["git push origin main; true", "push"],
      ["git push origin main && echo ok", "push"],
      ["npm publish; true", "mine"],
    ] as const) {
      // Headless: no approval channel, so the kept ask is denied.
      expect(
        await session.decide("shell.execute", command, undefined),
      ).toMatchObject({ outcome: "deny", approval: "unavailable", ruleId });
      // Interactive: the prompt is shown.
      let prompts = 0;
      const resolved = await session.decide(
        "shell.execute",
        command,
        async () => {
          prompts += 1;
          return "denied";
        },
      );
      expect(prompts).toBe(1);
      expect(resolved).toMatchObject({ outcome: "deny", ruleId });
    }
  });

  it("has no effect while the release does not allow it, and is not offered", async () => {
    for (const userAuto of [undefined, "off"] as const) {
      const { session, workspace, stateDir } = await open({
        ...(userAuto ? { userAuto } : {}),
        on: true,
      });
      expect(session.userAuto).toEqual({
        allowed: false,
        state: "inert",
        active: false,
      });
      await expect(
        tool(
          session,
          workspace,
          "write",
        )({ path: "a.txt", content: "x" }, context().ctx),
      ).rejects.toThrow(/approval needs an interactive session/);
      // `/auto on` is refused with the policy error; nothing changes.
      const { commands } = hooks(session);
      const shown = context(async () => true);
      await commands.get("auto")?.handler("on", shown.ctx);
      expect(shown.notices.join("\n")).toMatch(
        /POLICY_DENIED.*does not allow auto mode/,
      );
      expect(session.userAuto.active).toBe(false);
      expect(existsSync(userAutoPath(stateDir))).toBe(true);
    }
  });

  it("is never on in personal mode, and /auto says how to own the policy", async () => {
    const { session, stateDir } = await open({ mode: "personal", on: true });
    expect(session.userAuto.active).toBe(false);
    const auto = hooks(session).commands.get("auto");
    if (!auto) throw new Error("/auto is not registered");
    const policyFile = join(stateDir, "config", "policy.json");
    const status = context(async () => false);
    await auto.handler("status", status.ctx);
    expect(status.notices.at(-1)).toContain(
      "Auto mode: off: auto mode is for managed distributions; in personal mode you own the policy.",
    );
    expect(status.notices.at(-1)).toContain(policyFile);
    expect(status.notices.at(-1)).toContain("--yolo");
    const on = context(async () => false);
    await auto.handler("on", on.ctx);
    expect(on.notices.at(-1)).toMatch(/^POLICY_DENIED.*you own the policy/);
    expect(on.notices.at(-1)).toContain(policyFile);
    expect(session.userAuto.active).toBe(false);
  });

  it("switches with /auto, audited, and stores the switch for later sessions", async () => {
    const { session, workspace, stateDir, events, options } = await open({
      userAuto: "allowed",
    });
    const { commands } = hooks(session);
    const auto = commands.get("auto");
    if (!auto) throw new Error("/auto is not registered");
    const on = context(async () => false);
    await auto.handler("on", on.ctx);
    expect(on.notices.at(-1)).toMatch(/^Auto mode is on/);
    expect(on.status.at(-1)).toBe("Auto");
    await tool(
      session,
      workspace,
      "write",
    )({ path: "a.txt", content: "x" }, on.ctx);
    const status = context(async () => false);
    await auto.handler("", status.ctx);
    expect(status.notices).toEqual([
      expect.stringMatching(
        /^Auto mode: on: asks from the distribution defaults are approved/,
      ),
    ]);
    // A later session starts with the stored switch.
    const later = await GovernanceSession.open(options);
    sessions.push(later);
    expect(later.userAuto.active).toBe(true);
    await later.close();
    const off = context(async () => false);
    await auto.handler("off", off.ctx);
    expect(off.status.at(-1)).toBeUndefined();
    expect(existsSync(userAutoPath(stateDir))).toBe(false);
    await session.close();
    // The write is decided before it runs and again on the file it opens.
    // The later session started with the switch on, and records that; the
    // two sessions deliver their events in the order they close.
    expect(
      [
        ...new Set(
          events()
            .filter((event) => event.event.startsWith("policy.auto_"))
            .map((event) => `${event.event} ${event.detail?.source ?? ""}`),
        ),
      ].sort(),
    ).toEqual([
      "policy.auto_approved ",
      "policy.auto_disabled session",
      "policy.auto_enabled session",
      "policy.auto_enabled state",
    ]);
  });

  it("records a session that starts with auto on, also when auto.json was written by hand", async () => {
    const built = distribution({ userAuto: "allowed" });
    // No `auto on` and no audit event: the file alone switches it on.
    mkdirSync(join(built.stateDir, "config"), { recursive: true });
    writeFileSync(
      userAutoPath(built.stateDir),
      JSON.stringify({
        schema: "piship-user-auto/v1",
        enabled: true,
        binding: null,
        changed_at: "2026-10-03T00:00:00.000Z",
      }),
    );
    const session = await GovernanceSession.open(built.options);
    sessions.push(session);
    expect(session.userAuto.active).toBe(true);
    await session.close();
    expect(
      built.events().filter((event) => event.event === "policy.auto_enabled"),
    ).toEqual([
      expect.objectContaining({
        user: "alice",
        policy: "unit@1",
        detail: { source: "state" },
      }),
    ]);
    // Off: nothing is recorded at the start.
    const off = await open({ userAuto: "allowed" });
    await off.session.close();
    expect(
      off.events().some((event) => event.event === "policy.auto_enabled"),
    ).toBe(false);
  });

  it("turns off even when a required audit sink is down, and switches on only once the event is delivered", async () => {
    const { session, stateDir } = await open({ userAuto: "allowed", on: true });
    const { commands } = hooks(session);
    const auto = commands.get("auto");
    if (!auto) throw new Error("/auto is not registered");
    const status = session.audit.status.bind(session.audit);
    const lost = () => ({
      ...status(),
      state: "failed" as const,
      sinks: [
        {
          id: "company",
          type: "http" as const,
          required: true,
          state: "failed" as const,
          delivered: 0,
          dropped: 0,
          pending: 1,
          lastError: "connection refused",
        },
      ],
    });
    const audit = session.audit as unknown as {
      status: typeof status;
      assertAvailable: () => void;
    };
    audit.status = lost;
    audit.assertAvailable = () => {
      throw new PiShipError(
        "AUDIT_UNAVAILABLE",
        "Audit is unavailable: required sink company is failing and the audit buffer is full",
      );
    };
    // Off applies at once, and says the event was not recorded.
    const off = context(async () => false);
    await auto.handler("off", off.ctx);
    expect(session.userAuto.active).toBe(false);
    expect(existsSync(userAutoPath(stateDir))).toBe(false);
    expect(off.notices.at(-1)).toMatch(
      /^Auto mode is off, but its audit was not recorded: AUDIT_UNAVAILABLE/,
    );
    // On is refused while the event cannot be delivered.
    audit.assertAvailable = () => {};
    const on = context(async () => false);
    await auto.handler("on", on.ctx);
    expect(on.notices.at(-1)).toMatch(
      /Auto mode was not switched on, because its audit was not recorded/,
    );
    expect(session.userAuto.active).toBe(false);
    expect(existsSync(userAutoPath(stateDir))).toBe(false);
    audit.status = status;
  });

  it("resets when another principal binds the state", async () => {
    const built = distribution({ userAuto: "allowed" });
    const principal = join(built.stateDir, "identity", "principal.json");
    const bind = (subject: string, at: string) => {
      mkdirSync(join(built.stateDir, "identity"), { recursive: true });
      writeFileSync(
        principal,
        JSON.stringify({
          schema: "piship-principal-binding/v1",
          issuer: "https://id.example",
          subject,
          bound_at: at,
        }),
      );
    };
    bind("alice", "2026-10-01T00:00:00.000Z");
    setUserAuto(built.stateDir, true);
    let session = await GovernanceSession.open(built.options);
    sessions.push(session);
    expect(session.userAuto.state).toBe("on");
    await session.close();
    // Bob signs in; then Alice again: each change rebinds the state.
    bind("bob", "2026-10-02T00:00:00.000Z");
    session = await GovernanceSession.open(built.options);
    sessions.push(session);
    expect(session.userAuto).toMatchObject({ state: "reset", active: false });
    await session.close();
    bind("alice", "2026-10-03T00:00:00.000Z");
    session = await GovernanceSession.open(built.options);
    sessions.push(session);
    expect(session.userAuto).toMatchObject({ state: "reset", active: false });
  });
});

describe("approval prompts of concurrent tool calls", () => {
  // Pi does not queue extension dialogs: a second confirm replaces the
  // first, whose promise never settles. GovernanceSession.decide does.
  it("open one at a time, and every call is decided", async () => {
    const { session, workspace } = await open();
    const log: string[] = [];
    let open_ = 0;
    const channel = async (_decision: unknown, detail: { message: string }) => {
      open_ += 1;
      log.push(`open ${open_}`);
      await new Promise((resolve) => setTimeout(resolve, 20));
      open_ -= 1;
      return detail.message.includes("b.txt") ? "denied" : "approved";
    };
    const decisions = await Promise.all(
      ["a.txt", "b.txt", "c.txt"].map((name) =>
        session.decide(
          "filesystem.write",
          join(workspace, name),
          channel as never,
        ),
      ),
    );
    expect(log).toEqual(["open 1", "open 1", "open 1"]);
    expect(decisions.map((item) => item.outcome)).toEqual([
      "allow",
      "deny",
      "allow",
    ]);
  });

  it("approves a waiting call without its prompt once auto mode is switched on", async () => {
    const { session, workspace } = await open({ userAuto: "allowed" });
    let prompts = 0;
    const channel = async () => {
      prompts += 1;
      await session.switchUserAuto(true);
      return "approved" as const;
    };
    const [first, second] = await Promise.all(
      ["a.txt", "b.txt"].map((name) =>
        session.decide("filesystem.write", join(workspace, name), channel),
      ),
    );
    expect(prompts).toBe(1);
    expect(first).toMatchObject({ outcome: "allow", approval: "approved" });
    expect(second).toMatchObject({ outcome: "allow", approval: "auto" });
  });

  it("moves on when a prompt fails", async () => {
    const { session, workspace } = await open();
    let calls = 0;
    const channel = async () => {
      calls += 1;
      if (calls === 1) throw new Error("dialog closed");
      return "approved" as const;
    };
    const [first, second] = await Promise.all(
      ["a.txt", "b.txt"].map((name) =>
        session.decide("filesystem.write", join(workspace, name), channel),
      ),
    );
    expect(first?.outcome).toBe("deny");
    expect(second?.outcome).toBe("allow");
    expect(calls).toBe(2);
  });
});

describe("policy explain and doctor with auto mode", () => {
  function launchContext(built: ReturnType<typeof distribution>) {
    const out: string[] = [];
    const ctx = {
      metadata: built.lock,
      distributionDir: built.dir,
      stateDir: built.stateDir,
      agentDir: join(built.stateDir, "agent"),
      mode: built.lock.deployment.mode,
      out: (message: string) => out.push(message),
      err: () => {},
    } as unknown as LaunchContext;
    return { ctx, out };
  }

  it("policy explain reports an ask as auto-approved by the user, and nothing else", async () => {
    const built = distribution({ userAuto: "allowed", on: true });
    const { ctx, out } = launchContext(built);
    await runPolicy(ctx, ["explain", "shell.execute", "ls"]);
    expect(out.at(-1)).toMatch(
      /^AUTO-APPROVED\n\nEffect:\n {2}ask \(auto-approved by user\)/,
    );
    await runPolicy(ctx, ["explain", "shell.execute", "ls", "--json"]);
    expect(JSON.parse(out.at(-1) as string)).toMatchObject({
      effect: "ask",
      autoApproved: true,
    });
    // Deny is unchanged, and an explicit ask keeps its prompt.
    await runPolicy(ctx, ["explain", "shell.execute", "rm -rf /"]);
    expect(out.at(-1)).toMatch(/^DENIED/);
    // An unquoted resource with spaces is explained as one, as if quoted.
    await runPolicy(ctx, ["explain", "shell.execute", "rm", "-rf", "/"]);
    expect(out.at(-1)).toBe(out.at(-2));
    await runPolicy(ctx, [
      "explain",
      "shell.execute",
      "git push origin main; true",
      "--json",
    ]);
    expect(JSON.parse(out.at(-1) as string)).not.toHaveProperty("autoApproved");
    // An ask the session never resolves through auto mode: a mid-session
    // model switch, and actions without a runtime hook.
    for (const [action, resource] of [
      ["model.select", "acme/other"],
      ["network.connect", "example.org:443"],
      ["web.request", "example.org"],
    ] as const) {
      await runPolicy(ctx, ["explain", action, resource, "--json"]);
      const shown = JSON.parse(out.at(-1) as string);
      expect(shown.effect, action).toBe("ask");
      expect(shown, action).not.toHaveProperty("autoApproved");
    }
    // Off: the plain ask.
    setUserAuto(built.stateDir, false);
    await runPolicy(ctx, ["explain", "shell.execute", "ls", "--json"]);
    expect(JSON.parse(out.at(-1) as string)).not.toHaveProperty("autoApproved");
  });

  it("policy explain adds the project trust decision for a project: resource", async () => {
    const built = distribution();
    const trust = built.lock.governance.manifest.policy.projectTrust;
    (trust as { unknown: unknown }).unknown = {
      dimensions: { ...trust.unknown.dimensions, hooks: "deny", mcp: "ask" },
    };
    const { ctx, out } = launchContext(built);
    await runPolicy(ctx, ["explain", "resource.load", "project:.mcp.json"]);
    expect(out.at(-1)).toContain(
      "Project trust:\n  ask: Project trust for unknown projects requires approval for mcp (policy.projectTrust.unknown.mcp)",
    );
    await runPolicy(ctx, [
      "explain",
      "resource.load",
      "project:.pi/settings.json",
      "--json",
    ]);
    expect(JSON.parse(out.at(-1) as string).projectTrust).toEqual({
      dimension: "hooks",
      origin: "unknown",
      effect: "deny",
    });
    await runPolicy(ctx, [
      "explain",
      "resource.load",
      "project:sub/.claude/hooks/pre.sh",
      "--json",
    ]);
    expect(JSON.parse(out.at(-1) as string).projectTrust.dimension).toBe(
      "claudeHooks",
    );
    // Not a project resource: no trust line.
    await runPolicy(ctx, ["explain", "shell.execute", "ls"]);
    expect(out.at(-1)).not.toContain("Project trust:");
  });

  it("policy explain expands a path's leading workspace, tmp, and ~ as a rule does", async () => {
    const built = distribution();
    const { ctx, out } = launchContext(built);
    const shown = async (path: string) => {
      await runPolicy(ctx, ["explain", "filesystem.write", path, "--json"]);
      return JSON.parse(out.at(-1) as string);
    };
    // `workspace/kept/**` decides, not `workspace/**` on <cwd>/workspace/kept.
    expect((await shown("workspace/kept/a.txt")).ruleId).toBe("keep-asking");
    expect((await shown("kept/a.txt")).ruleId).toBe("keep-asking");
    // `tmp/x` is the temporary directory's x, not <cwd>/tmp/x.
    expect((await shown("tmp/x")).resource).not.toBe(
      (await shown("./tmp/x")).resource,
    );
  });

  it("doctor shows the switch, and says when the release makes it inert", async () => {
    const lines = async (setup: Setup) => {
      const built = distribution(setup);
      const inspection = await inspectGovernance(built.options);
      const shown: string[] = [];
      const record = (status: string) => (label: string, value: string) =>
        shown.push(`${status} ${label}: ${value}`);
      policyGroup(
        {
          ctx: { mode: built.lock.deployment.mode, metadata: built.lock },
          governance: { manifest: built.lock.governance.manifest, inspection },
        } as unknown as DoctorData,
        {
          ok: record("ok"),
          warn: record("warn"),
          bad: record("fail"),
          info: record("info"),
        } as never,
      );
      return shown.filter((line) => line.includes(" auto:"));
    };
    expect(await lines({ userAuto: "allowed", on: true })).toEqual([
      expect.stringMatching(
        /^ok auto: on: asks from the distribution defaults are approved/,
      ),
    ]);
    expect(await lines({ userAuto: "allowed" })).toEqual([
      "ok auto: off (the distribution allows it)",
    ]);
    expect(await lines({ userAuto: "off", on: true })).toEqual([
      expect.stringMatching(
        /^warn auto: off: the switch is on, but this release does not allow auto mode/,
      ),
    ]);
    expect(await lines({})).toEqual([]);
  });
});

describe("approval metrics", () => {
  it("counts prompted, approved, denied and auto decisions by action only", async () => {
    const off = await open({ userAuto: "allowed" });
    const write = tool(off.session, off.workspace, "write");
    const secret = "distinctive-secret-name";
    await expect(
      write({ path: `${secret}.txt`, content: "text-canary" }, context().ctx),
    ).rejects.toThrow();
    await write(
      { path: `${secret}-a.txt`, content: "text-canary" },
      context(async () => true).ctx,
    );
    await expect(
      write(
        { path: `${secret}-b.txt`, content: "text-canary" },
        context(async () => false).ctx,
      ),
    ).rejects.toThrow();
    const counts = off.session.metrics.snapshot().approvals ?? {};
    // A write decides twice, so the approved write counts twice.
    expect(counts).toEqual({
      "filesystem.write:prompted": 3,
      "filesystem.write:approved": 2,
      "filesystem.write:denied": 2,
    });

    const on = await open({ userAuto: "allowed", on: true });
    await tool(
      on.session,
      on.workspace,
      "write",
    )({ path: `${secret}.txt`, content: "text-canary" }, context().ctx);
    expect(on.session.metrics.snapshot().approvals).toEqual({
      "filesystem.write:auto": 2,
    });
    const text = JSON.stringify([
      off.session.metrics.snapshot(),
      on.session.metrics.snapshot(),
    ]);
    for (const leak of [secret, "text-canary", off.workspace])
      expect(text).not.toContain(leak);
  });

  it("never lets a failing metrics writer change a decision", async () => {
    const { session } = await open({ userAuto: "allowed", on: true });
    session.metrics.recordApproval = () => {
      throw new Error("disk full");
    };
    await expect(
      session.decide("web.request", "example.org", undefined),
    ).resolves.toMatchObject({ outcome: "allow", approval: "auto" });
  });

  it("counts each confirmation dialog once, by answer", async () => {
    const { session, workspace } = await open({ userAuto: "allowed" });
    const write = tool(session, workspace, "write");
    const secret = "distinctive-prompt-name";
    // Headless: no dialog, nothing shown.
    await expect(
      write({ path: `${secret}.txt`, content: "text-canary" }, context().ctx),
    ).rejects.toThrow();
    expect(session.metrics.snapshot().prompts).toBeUndefined();
    let dialogs = 0;
    await write(
      { path: `${secret}-a.txt`, content: "text-canary" },
      context(async () => {
        dialogs++;
        return true;
      }).ctx,
    );
    // Counts the dialogs the user saw, not the decision records the write
    // makes (`approvals` counts two for it).
    expect(dialogs).toBeGreaterThan(0);
    expect(session.metrics.snapshot().prompts).toEqual({
      shown: dialogs,
      allowed: dialogs,
    });
    const before = dialogs;
    await expect(
      write(
        { path: `${secret}-b.txt`, content: "text-canary" },
        context(async () => false).ctx,
      ),
    ).rejects.toThrow();
    const cancelled = context(async () => true);
    cancelled.ctx.ui.select = async () => undefined;
    await expect(
      write({ path: `${secret}-c.txt`, content: "text-canary" }, cancelled.ctx),
    ).rejects.toThrow();
    const counts = session.metrics.snapshot().prompts;
    expect(counts?.allowed).toBe(before);
    expect(counts?.denied).toBe(1);
    expect(counts?.cancelled).toBe(1);
    expect(counts?.shown).toBe(
      (counts?.allowed ?? 0) + (counts?.denied ?? 0) + (counts?.cancelled ?? 0),
    );
    const text = JSON.stringify(session.metrics.snapshot());
    for (const leak of [secret, "text-canary", workspace])
      expect(text).not.toContain(leak);
  });

  it("never lets a failing prompt counter change a decision", async () => {
    const { session, workspace } = await open({ userAuto: "allowed" });
    session.metrics.recordPrompt = () => {
      throw new Error("disk full");
    };
    const result = await tool(
      session,
      workspace,
      "write",
    )({ path: "a.txt", content: "x" }, context(async () => true).ctx);
    expect(result).toBeDefined();
  });
});
