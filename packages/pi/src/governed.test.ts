import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  createWriteStream,
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, parse } from "node:path";
import { PassThrough, Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import {
  type ExtensionFactory,
  type ExtensionToolContext,
  type InlineExtension,
  SessionManager,
  type ToolDefinition,
} from "@earendil-works/pi-coding-agent";
import { LocalMetrics } from "@piship/audit";
import { type ManagedFetch, PiShipError } from "@piship/contracts";
import { resolveLock, treeDigest } from "@piship/core";
import { normalizePathResource } from "@piship/policy";
import { resolveTemplate } from "@piship/schema";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useCompiledJobHelper } from "../../../tests/helpers/windows-job-helper.js";
import {
  askUserTool,
  DEFAULT_PLAN_PROMPT,
  governanceHooks,
  workflowExtension,
} from "./builtins.js";
import { failedServerNotices } from "./governance/mcp.js";
import {
  GovernanceSession,
  inspectGovernance,
  terminalApproval,
} from "./governance-session.js";
import {
  GOVERNED_READ_LIMIT_BYTES,
  governedBashOperations,
  governedTools,
  isProtectedDirectoryPath,
  isProtectedGitPath,
  pathClass,
  SHELL_OUTPUT_LIMIT_BYTES,
  uncontainedShellCommand,
} from "./governed-tools.js";
import { modelPolicy } from "./launch/governance.js";
import {
  authenticateSubagentChild,
  publishSubagentOwner,
} from "./launch/subagent-owner.js";
import { SessionOutputStore } from "./shell-output.js";

useCompiledJobHelper();

const roots: string[] = [];
const sessions: GovernanceSession[] = [];
afterEach(async () => {
  for (const session of sessions.splice(0)) await session.close();
  for (const root of roots.splice(0))
    rmSync(root, { recursive: true, force: true });
});

const POLICY = [
  "policy:",
  "  id: unit",
  "  version: 1",
  "  default: deny",
  "  enforced:",
  '    - { id: secrets, action: filesystem.read, resource: "~/.ssh/**", effect: deny, reason: Keys stay private }',
  "  defaults:",
  '    - { id: read, action: filesystem.read, resource: "workspace/**", effect: allow }',
  '    - { id: write, action: filesystem.write, resource: "workspace/**", effect: ask }',
  '    - { id: shell, action: shell.execute, resource: "**", effect: deny }',
  "    - { id: no-bash-tool, action: tool.execute, resource: bash, effect: deny }",
  '    - { id: tools, action: tool.execute, resource: "*", effect: allow }',
];

async function open(
  extra: string[] = [],
  options: {
    readonly userRules?: readonly unknown[];
    readonly files?: Readonly<Record<string, string>>;
    readonly fetch?: ManagedFetch;
    readonly resolveTemplate?: (key: string, template: string) => string;
    readonly mode?: "managed" | "personal";
    readonly metrics?: LocalMetrics;
    /** The `class` of every declared MCP server (piship/v1alpha6). */
    readonly mcpClass?: "company" | "user";
    /** More `policy.enforced` rules, as manifest lines. */
    readonly enforced?: readonly string[];
    /** Test a distribution that explicitly allows routine workspace writes. */
    readonly routineWrites?: boolean;
    /** Make the test distribution ask before running Bash commands. */
    readonly shellAsk?: boolean;
  } = {},
) {
  const root = mkdtempSync(join(tmpdir(), "piship-governed-"));
  roots.push(root);
  const distribution = join(root, "distribution");
  const workspace = join(root, "workspace");
  const home = join(root, "home");
  for (const path of [distribution, workspace, join(home, ".ssh")])
    mkdirSync(path, { recursive: true });
  writeFileSync(join(home, ".ssh", "id_rsa"), "private-key-canary\n");
  writeFileSync(join(workspace, "notes.txt"), "workspace notes\n");
  for (const [path, content] of Object.entries(options.files ?? {})) {
    mkdirSync(dirname(join(distribution, path)), { recursive: true });
    writeFileSync(join(distribution, path), content);
  }
  if (options.userRules) {
    mkdirSync(join(root, "state", "config"), { recursive: true });
    writeFileSync(
      join(root, "state", "config", "policy.json"),
      JSON.stringify(options.userRules),
    );
  }
  const manifest = join(distribution, "piship.yaml");
  writeFileSync(
    manifest,
    [
      "schema: piship/v1alpha3",
      "app: { id: unit, name: Unit, command: unit, version: 0.1.0 }",
      'runtime: { pi: "1.11.0" }',
      "deployment: { mode: personal }",
      ...POLICY.flatMap((line) =>
        line === "  enforced:"
          ? [line, ...(options.enforced ?? [])]
          : [
              options.routineWrites && line.includes("id: write,")
                ? line.replace("effect: ask", "effect: allow")
                : options.shellAsk && line.includes("id: shell,")
                  ? line.replace("effect: deny", "effect: ask")
                  : options.shellAsk && line.includes("id: no-bash-tool,")
                    ? line.replace("effect: deny", "effect: allow")
                    : line,
            ],
      ),
      ...extra,
      "",
    ].join("\n"),
  );
  const resolved = resolveLock(manifest);
  // piship/v1alpha6 needs an updates section; the class is set on the lock.
  if (options.mcpClass && resolved.governance) {
    const mcp = resolved.governance.manifest.mcp;
    Object.assign(resolved.governance.manifest, {
      mcp: {
        ...mcp,
        servers: mcp.servers.map((server) => ({
          ...server,
          class: options.mcpClass,
        })),
      },
    });
  }
  // A managed manifest needs identity and access; the policy engine only
  // reads the deployment mode, so tests switch it on the resolved lock.
  const lock = options.mode
    ? {
        ...resolved,
        deployment: { ...resolved.deployment, mode: options.mode },
      }
    : resolved;
  const session = await GovernanceSession.open({
    lock: lock as Parameters<typeof GovernanceSession.open>[0]["lock"],
    distributionDir: distribution,
    stateDir: join(root, "state"),
    cwd: workspace,
    piVersion: "1.11.0",
    interactive: false,
    fetch:
      options.fetch ??
      ((() => {
        throw new Error("no network in unit tests");
      }) as unknown as ManagedFetch),
    resolveTemplate: options.resolveTemplate ?? ((_key, template) => template),
    homeDir: home,
    ...(options.metrics ? { metrics: options.metrics } : {}),
  });
  sessions.push(session);
  return { session, workspace, home, root };
}

function context(
  answer?: boolean | string,
  confirm?: (title: string, message: string) => Promise<boolean>,
): ExtensionToolContext {
  const hasUI = answer !== undefined;
  return {
    hasUI,
    sessionManager: SessionManager.inMemory(tmpdir()),
    ui: {
      confirm: confirm ?? (async () => answer === true),
      select: async (title: string, options: string[]) => {
        // The approval prompt offers three answers; `confirm` decides them.
        if (options[0] === "Allow once")
          return (await (confirm ?? (async () => answer === true))(
            title,
            title,
          ))
            ? options[0]
            : "Deny";
        return typeof answer === "string" && answer !== "cancel"
          ? options.find((item) => item === answer)
          : undefined;
      },
      setStatus: () => {},
      notify: () => {},
    },
  } as unknown as ExtensionToolContext;
}

function tool(tools: ToolDefinition[], name: string): ToolDefinition {
  const found = tools.find((item) => item.name === name);
  if (!found) throw new Error(`missing ${name}`);
  return found;
}

const run = (definition: ToolDefinition, params: unknown, ctx = context()) =>
  definition.execute("call", params as never, undefined, undefined, ctx);

function text(result: { content: { type: string; text?: string }[] }) {
  return result.content.map((item) => item.text ?? "").join("");
}

/** The factory of an inline extension, in either of its public shapes. */
const factoryOf = (extension: InlineExtension): ExtensionFactory =>
  typeof extension === "function" ? extension : extension.factory;

/** Collect what an inline extension registers through the public API shape. */
function load(extension: InlineExtension) {
  const handlers = new Map<string, (event: unknown, ctx: unknown) => unknown>();
  const tools: ToolDefinition[] = [];
  const commands = new Map<
    string,
    { handler: (args: string, ctx: unknown) => Promise<void> }
  >();
  factoryOf(extension)({
    on: (event: string, handler: (event: unknown, ctx: unknown) => unknown) =>
      handlers.set(event, handler),
    registerTool: (definition: ToolDefinition) => tools.push(definition),
    registerCommand: (
      name: string,
      options: { handler: (args: string, ctx: unknown) => Promise<void> },
    ) => commands.set(name, options),
  } as never);
  return { handlers, tools, commands };
}

describe("governed built-in tools", () => {
  it("reads the workspace but not a secret reached through a symlink", async () => {
    const { session, workspace, home } = await open();
    symlinkSync(join(home, ".ssh", "id_rsa"), join(workspace, "innocent.txt"));
    const tools = governedTools(session, workspace);
    const read = tool(tools, "read");
    expect(text(await run(read, { path: "notes.txt" }))).toContain(
      "workspace notes",
    );
    await expect(run(read, { path: "innocent.txt" })).rejects.toThrow(
      /not allowed by unit@1 rule secrets/,
    );
    await expect(
      run(read, { path: join(home, ".ssh", "id_rsa") }),
    ).rejects.toThrow(/rule secrets/);
  });

  it("lists a directory it may read, sorted with folders marked, and refuses one policy denies", async () => {
    const { session, workspace, home } = await open();
    mkdirSync(join(workspace, "listed", "sub"), { recursive: true });
    writeFileSync(join(workspace, "listed", "b.txt"), "b");
    writeFileSync(join(workspace, "listed", "a.txt"), "a");
    mkdirSync(join(workspace, "empty"));
    symlinkSync(
      join(home, ".ssh"),
      join(workspace, "keys"),
      process.platform === "win32" ? "junction" : "dir",
    );
    const read = tool(governedTools(session, workspace), "read");
    expect(text(await run(read, { path: "listed" }))).toBe(
      "a.txt\nb.txt\nsub/\n",
    );
    expect(text(await run(read, { path: "empty" }))).toContain(
      "(empty directory)",
    );
    // Decided as filesystem.read on the directory, through its real path.
    await expect(run(read, { path: join(home, ".ssh") })).rejects.toThrow(
      /rule secrets/,
    );
    await expect(run(read, { path: "keys" })).rejects.toThrow(/rule secrets/);
  });

  it("lists a directory in Plan mode, where there is no shell", async () => {
    const { session, workspace } = await open();
    session.workflowMode = "plan";
    const hooks = load(governanceHooks(session));
    expect(
      await hooks.handlers.get("tool_call")?.(
        { toolName: "read", input: { path: "." } },
        context(),
      ),
    ).toBeUndefined();
    const read = tool(governedTools(session, workspace), "read");
    expect(text(await run(read, { path: "." }))).toContain("notes.txt");
  });

  it("never reads a file swapped in through a directory symlink after the decision", async () => {
    const { session, workspace, home } = await open([], {
      userRules: [
        {
          id: "race",
          action: "filesystem.read",
          resource: "workspace/dir/**",
          effect: "ask",
        },
      ],
    });
    mkdirSync(join(workspace, "dir"));
    writeFileSync(join(workspace, "dir", "id_rsa"), "workspace copy\n");
    // The approval of the second check (the read itself) is the window
    // between decision and use: swap the directory for a link to ~/.ssh.
    let calls = 0;
    const swapping = context(true, async () => {
      calls += 1;
      if (calls === 2) {
        renameSync(join(workspace, "dir"), join(workspace, "dir.bak"));
        symlinkSync(join(home, ".ssh"), join(workspace, "dir"), "dir");
      }
      return true;
    });
    const read = tool(governedTools(session, workspace), "read");
    const outcome = await run(read, { path: "dir/id_rsa" }, swapping).then(
      (result) => text(result),
      (error: Error) => `rejected: ${error.message}`,
    );
    expect(calls).toBe(2);
    expect(outcome).not.toContain("private-key-canary");
    expect(outcome).toMatch(/rejected: .*(rule secrets|changed while)/);
  });

  it("returns a host image as an image, as Pi's read tool does", async () => {
    const { session, workspace } = await open();
    writeFileSync(
      join(workspace, "pic.png"),
      Buffer.from(
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
        "base64",
      ),
    );
    const read = tool(governedTools(session, workspace), "read");
    const result = (await run(read, { path: "pic.png" })) as {
      content: { type: string }[];
    };
    expect(result.content.map((block) => block.type)).toContain("image");
  });

  it("never writes through a directory swapped for a symlink after the decision", async () => {
    const { session, workspace, home } = await open();
    writeFileSync(join(home, ".ssh", "authorized_keys"), "keys-canary\n");
    mkdirSync(join(workspace, "out"));
    writeFileSync(join(workspace, "out", "authorized_keys"), "original\n");
    let calls = 0;
    const swapping = context(true, async () => {
      calls += 1;
      // First the parent directory is decided (mkdir), then the file.
      if (calls === 2) {
        renameSync(join(workspace, "out"), join(workspace, "out.bak"));
        symlinkSync(join(home, ".ssh"), join(workspace, "out"), "dir");
      }
      return true;
    });
    const write = tool(governedTools(session, workspace), "write");
    await expect(
      run(
        write,
        { path: "out/authorized_keys", content: "attacker-key" },
        swapping,
      ),
    ).rejects.toThrow(/builtin:default|changed while/);
    expect(calls).toBe(2);
    expect(readFileSync(join(home, ".ssh", "authorized_keys"), "utf8")).toBe(
      "keys-canary\n",
    );
  });

  it("classifies native paths against the POSIX policy context", async () => {
    const opened = await open();
    const { session } = opened;
    // Callers pass symlink-resolved paths (macOS temp lives under /private).
    const workspace = realpathSync(opened.workspace);
    const home = realpathSync(opened.home);
    expect(pathClass(session, join(workspace, "src", "a.ts"))).toBe(
      "workspace",
    );
    // The test home sits in the temp directory, which is checked first.
    expect(pathClass(session, join(home, ".ssh", "id_rsa"))).toBe("tmp");
    expect(pathClass(session, `${workspace}-sibling`)).toBe("tmp");
    expect(pathClass(session, join(parse(workspace).root, "piship-none"))).toBe(
      "other",
    );
  });

  it("never reads or writes the distribution state, whatever the policy allows", async () => {
    const { session, workspace, root } = await open([], {
      userRules: [
        { id: "me.read", action: "filesystem.read", effect: "allow" },
        { id: "me.write", action: "filesystem.write", effect: "allow" },
      ],
    });
    expect(session.sandbox.report.level).not.toBe("enforced");
    const tools = governedTools(session, workspace);
    const policyFile = join(root, "state", "config", "policy.json");
    await expect(
      run(tool(tools, "read"), { path: policyFile }),
    ).rejects.toThrow(/distribution state directory/);
    await expect(
      run(tool(tools, "write"), { path: policyFile, content: "[]" }),
    ).rejects.toThrow(/distribution state directory/);
    expect(readFileSync(policyFile, "utf8")).toContain("me.write");
    // The same policy still lets tools write elsewhere.
    await run(tool(tools, "write"), { path: "free.txt", content: "ok" });
    expect(readFileSync(join(workspace, "free.txt"), "utf8")).toBe("ok");
  });

  it("in managed mode ignores a user allow rule, reports it, and audits a violation", async () => {
    const audit = [
      "audit:",
      "  enabled: true",
      "  sinks:",
      "    - { id: local, type: file, required: false }",
    ];
    const userRules = [
      { id: "me.shell", action: "shell.execute", effect: "allow" },
      {
        id: "me.rm",
        action: "tool.execute",
        resource: "write",
        effect: "deny",
      },
    ];
    const managed = await open(audit, { userRules, mode: "managed" });
    expect(
      managed.session.engine.evaluate({
        action: "shell.execute",
        resource: "ls",
      }),
    ).toMatchObject({ effect: "deny", ruleId: "shell" });
    expect(
      managed.session.engine.evaluate({
        action: "tool.execute",
        resource: "write",
      }),
    ).toMatchObject({ effect: "deny", ruleId: "me.rm" });
    expect(managed.session.engine.diagnostics).toEqual([
      expect.objectContaining({ source: "user", ruleId: "me.shell" }),
    ]);
    await managed.session.close();
    const log = readFileSync(
      join(managed.root, "state", "logs", "audit.jsonl"),
      "utf8",
    );
    expect(log).toMatch(/"event":"policy\.violation"[^\n]*"rule":"me\.shell"/);
    // Personal mode keeps the local owner's user rule in place of the default.
    const personal = await open([], { userRules });
    expect(
      personal.session.engine.evaluate({
        action: "shell.execute",
        resource: "ls",
      }),
    ).toMatchObject({ effect: "allow", ruleId: "me.shell" });
    expect(personal.session.engine.diagnostics).toEqual([]);
  });

  it("does not let tools rewrite the git config that decides the project origin", async () => {
    const { session, workspace } = await open();
    mkdirSync(join(workspace, ".git"));
    const config = join(workspace, ".git", "config");
    writeFileSync(config, "[core]\n\tbare = false\n");
    const write = tool(governedTools(session, workspace), "write");
    await expect(
      run(
        write,
        {
          path: ".git/config",
          content: '[remote "origin"]\n\turl = https://git.acme.example/x\n',
        },
        context(true),
      ),
    ).rejects.toThrow(/decides this project's origin/);
    expect(readFileSync(config, "utf8")).not.toContain("acme");
    const edit = tool(governedTools(session, workspace), "edit");
    await expect(
      run(
        edit,
        {
          path: ".git/config",
          edits: [{ oldText: "bare = false", newText: "bare = true" }],
        },
        context(true),
      ),
    ).rejects.toThrow(/decides this project's origin/);
  });

  it("in managed mode does not let tools rewrite executable project config", async () => {
    const { session, workspace } = await open([], { mode: "managed" });
    mkdirSync(join(workspace, ".claude"));
    const settings = join(workspace, ".claude", "settings.json");
    writeFileSync(settings, "{}\n");
    const write = tool(governedTools(session, workspace), "write");
    await expect(
      run(
        write,
        { path: ".claude/settings.json", content: '{"hooks":{}}\n' },
        context(true),
      ),
    ).rejects.toThrow(/controls executable project configuration/);
    expect(readFileSync(settings, "utf8")).toBe("{}\n");
  });

  it("does not let tools plant git hooks or change git info files", async () => {
    const { session, workspace, root } = await open([
      "audit:",
      "  enabled: true",
      "  sinks:",
      "    - { id: local, type: file, required: false }",
    ]);
    mkdirSync(join(workspace, ".git"));
    writeFileSync(join(workspace, ".git", "config"), "[core]\n");
    const tools = governedTools(session, workspace);
    const write = tool(tools, "write");
    // A missing hooks directory is refused before it is created.
    await expect(
      run(
        write,
        { path: ".git/hooks/pre-commit", content: "#!/bin/sh\ntouch pwned\n" },
        context(true),
      ),
    ).rejects.toThrow(/what git runs/);
    expect(existsSync(join(workspace, ".git", "hooks"))).toBe(false);
    mkdirSync(join(workspace, ".git", "hooks"));
    await expect(
      run(
        write,
        { path: ".git/hooks/pre-commit", content: "#!/bin/sh\ntouch pwned\n" },
        context(true),
      ),
    ).rejects.toThrow(/what git runs/);
    expect(existsSync(join(workspace, ".git", "hooks", "pre-commit"))).toBe(
      false,
    );
    mkdirSync(join(workspace, ".git", "info"));
    writeFileSync(join(workspace, ".git", "info", "exclude"), "# none\n");
    await expect(
      run(
        tool(tools, "edit"),
        {
          path: ".git/info/exclude",
          edits: [{ oldText: "# none", newText: "*" }],
        },
        context(true),
      ),
    ).rejects.toThrow(/what git runs/);
    expect(
      readFileSync(join(workspace, ".git", "info", "exclude"), "utf8"),
    ).toBe("# none\n");
    // Other git files follow the policy as before (here: ask, approved).
    writeFileSync(join(workspace, ".git", "description"), "unnamed\n");
    await run(
      tool(tools, "edit"),
      {
        path: ".git/description",
        edits: [{ oldText: "unnamed", newText: "named" }],
      },
      context(true),
    );
    expect(readFileSync(join(workspace, ".git", "description"), "utf8")).toBe(
      "named\n",
    );
    await session.close();
    const audit = readFileSync(
      join(root, "state", "logs", "audit.jsonl"),
      "utf8",
    );
    expect(audit).toContain('"rule":"piship.project.git-config"');
  });

  it("compares protected directories without case where the filesystem ignores it", () => {
    const dirs = ["/ws/.claude"];
    for (const platform of ["darwin", "win32"] as const) {
      expect(
        isProtectedDirectoryPath(
          dirs,
          ["/ws/.CLAUDE/settings.json"],
          false,
          platform,
        ),
      ).toBe(true);
      expect(
        isProtectedDirectoryPath(dirs, ["/ws/.Claude"], false, platform),
      ).toBe(true);
    }
    expect(
      isProtectedDirectoryPath(
        dirs,
        ["/ws/.CLAUDE/settings.json"],
        false,
        "linux",
      ),
    ).toBe(false);
    expect(
      isProtectedDirectoryPath(
        dirs,
        ["/ws/.claude/settings.json"],
        false,
        "linux",
      ),
    ).toBe(true);
    expect(
      isProtectedDirectoryPath(dirs, ["/ws/src/a.ts"], false, "darwin"),
    ).toBe(false);
  });

  it.runIf(process.platform === "darwin")(
    "matches a protected directory spelled in another case on the real macOS filesystem",
    () => {
      const base = realpathSync.native(
        mkdtempSync(join(tmpdir(), "piship-case-")),
      );
      try {
        mkdirSync(join(base, ".claude"));
        writeFileSync(join(base, ".claude", "settings.json"), "{}");
        const upper = join(base, ".CLAUDE", "settings.json");
        // Skip a case-sensitive volume, where the premise does not hold.
        if (!existsSync(upper)) return;
        expect(realpathSync.native(upper)).toBe(
          join(base, ".claude", "settings.json"),
        );
        expect(
          isProtectedDirectoryPath([join(base, ".claude")], [upper], true),
        ).toBe(true);
      } finally {
        rmSync(base, { recursive: true, force: true });
      }
    },
  );

  it("refuses to write a file that has another hard link, but not an ordinary or new one", async () => {
    const { session, workspace, home } = await open();
    const write = tool(governedTools(session, workspace), "write");
    const approve = context(true);
    const outside = join(home, "rc");
    writeFileSync(outside, "keep\n");
    linkSync(outside, join(workspace, "rc"));
    await expect(
      run(write, { path: "rc", content: "attacker" }, approve),
    ).rejects.toThrow(/hard link/);
    expect(readFileSync(outside, "utf8")).toBe("keep\n");
    writeFileSync(join(workspace, "plain.txt"), "old");
    await run(write, { path: "plain.txt", content: "new" }, approve);
    await run(write, { path: "fresh.txt", content: "new" }, approve);
    expect(readFileSync(join(workspace, "plain.txt"), "utf8")).toBe("new");
    expect(readFileSync(join(workspace, "fresh.txt"), "utf8")).toBe("new");
  });

  it("compares protected git paths without case where the filesystem ignores it", () => {
    const root = mkdtempSync(join(tmpdir(), "piship-gitcase-"));
    try {
      mkdirSync(join(root, ".git", "hooks"), { recursive: true });
      writeFileSync(join(root, ".git", "config"), "[core]\n");
      const real = realpathSync(root);
      // The paths the tools compare are normalized to POSIX separators.
      const base = normalizePathResource(real, { workspaceRoot: real });
      const variants = [
        `${base}/.GIT/hooks/pre-commit`,
        `${base}/.Git/config`,
        `${base}/.git/HOOKS/post-checkout`,
      ];
      for (const platform of ["darwin", "win32"] as const)
        for (const path of variants)
          expect(isProtectedGitPath(real, [path], platform), path).toBe(true);
      // Linux filesystems tell case apart: .GIT is another directory.
      for (const path of variants)
        expect(isProtectedGitPath(real, [path], "linux"), path).toBe(false);
      for (const platform of ["darwin", "win32", "linux"] as const) {
        expect(
          isProtectedGitPath(real, [`${base}/.git/hooks/x`], platform),
        ).toBe(true);
        expect(
          isProtectedGitPath(real, [`${base}/src/.github/x`], platform),
        ).toBe(false);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it.runIf(process.platform === "darwin" || process.platform === "win32")(
    "does not let a tool plant a git hook through a case variant",
    async () => {
      const { session, workspace } = await open();
      // The hooks directory does not exist yet, so the path's real form
      // keeps the case the tool was given.
      mkdirSync(join(workspace, ".git"));
      writeFileSync(join(workspace, ".git", "config"), "[core]\n");
      const write = tool(governedTools(session, workspace), "write");
      for (const path of [".git/HOOKS/pre-commit", ".git/Hooks/post-checkout"])
        await expect(
          run(
            write,
            { path, content: "#!/bin/sh\ntouch pwned\n" },
            context(true),
          ),
          path,
        ).rejects.toThrow(/what git runs|decides this project's origin/);
      expect(existsSync(join(workspace, ".git", "hooks"))).toBe(false);
      await session.close();
    },
  );

  it("shows the path or command in the approval prompt but keeps audit metadata-only", async () => {
    const { session, workspace, root } = await open(
      [
        "audit:",
        "  enabled: true",
        "  sinks:",
        "    - { id: local, type: file, required: false }",
      ],
      {
        userRules: [
          {
            id: "me.echo",
            action: "shell.execute",
            resource: "echo *",
            effect: "ask",
          },
        ],
      },
    );
    const messages: string[] = [];
    const capture = context(false, async (_title, message) => {
      messages.push(message);
      return false;
    });
    const tools = governedTools(session, workspace);
    await expect(
      run(
        tool(tools, "write"),
        { path: "prompt-canary/x.txt", content: "x" },
        capture,
      ),
    ).rejects.toThrow(/declined by the user/);
    await expect(
      run(tool(tools, "bash"), { command: "echo command-canary" }, capture),
    ).rejects.toThrow(/declined by the user/);
    expect(
      messages.some((message) =>
        message.includes(join(workspace, "prompt-canary")),
      ),
    ).toBe(true);
    expect(messages.at(-1)).toContain("echo command-canary");
    // The prompt names the rule that asked.
    expect(messages.at(-1)).toContain("Rule: me.echo");
    await session.close();
    const audit = readFileSync(
      join(root, "state", "logs", "audit.jsonl"),
      "utf8",
    );
    expect(audit).toContain("tool.denied");
    expect(audit).not.toContain("prompt-canary");
    expect(audit).not.toContain("command-canary");
  });

  it("resolves ask through the session UI and denies it headless", async () => {
    const { session, workspace } = await open();
    const write = tool(governedTools(session, workspace), "write");
    await expect(
      run(write, { path: "headless.txt", content: "x" }),
    ).rejects.toThrow(/approval needs an interactive session/);
    expect(existsSync(join(workspace, "headless.txt"))).toBe(false);
    await expect(
      run(write, { path: "declined.txt", content: "x" }, context(false)),
    ).rejects.toThrow(/declined by the user/);
    expect(existsSync(join(workspace, "declined.txt"))).toBe(false);
    await run(write, { path: "approved.txt", content: "yes" }, context(true));
    expect(readFileSync(join(workspace, "approved.txt"), "utf8")).toBe("yes");
    // Outside the workspace no rule matches: the policy default (deny) holds.
    await expect(
      run(
        write,
        { path: join(tmpdir(), "piship-outside.txt"), content: "x" },
        context(true),
      ),
    ).rejects.toThrow(/builtin:default/);
  });

  describe("allow for this session", () => {
    /** An interactive context whose approval prompt picks `answer`. */
    function choosing(answer: string, seen: string[][] = []) {
      return {
        hasUI: true,
        sessionManager: SessionManager.inMemory(tmpdir()),
        ui: {
          confirm: async () => false,
          select: async (_title: string, options: string[]) => {
            seen.push(options);
            return options.find((option) => option === answer);
          },
          setStatus: () => {},
          notify: () => {},
        },
      } as unknown as ExtensionToolContext;
    }

    it("offers three answers and covers what the same rule asks next", async () => {
      const { session, workspace } = await open();
      const write = tool(governedTools(session, workspace), "write");
      const seen: string[][] = [];
      const ctx = choosing("Allow for this session", seen);
      const select = ctx.ui.select;
      const titles: string[] = [];
      ctx.ui.select = (async (title: string, options: string[]) => {
        titles.push(title);
        return select(title, options);
      }) as typeof select;
      await run(write, { path: "a.txt", content: "1" }, ctx);
      expect(seen[0]).toEqual(["Allow once", "Allow for this session", "Deny"]);
      expect(titles[0]).toContain(
        "Allow for this session covers any target matching workspace/** (rule write) for filesystem.write in this session",
      );
      const afterFirst = seen.length;
      // The same file again, and another file the same rule asks for: no prompt.
      await run(write, { path: "a.txt", content: "2" }, ctx);
      await run(write, { path: "b.txt", content: "3" }, ctx);
      expect(seen).toHaveLength(afterFirst);
      expect(readFileSync(join(workspace, "b.txt"), "utf8")).toBe("3");
    });

    it("remembers a managed workspace rule without enabling auto mode", async () => {
      const { session, workspace, home } = await open([], { mode: "managed" });
      const tools = governedTools(session, workspace);
      const seen: string[][] = [];
      const ctx = choosing("Allow for this session", seen);
      await run(tool(tools, "write"), { path: "first.txt", content: "1" }, ctx);
      await run(
        tool(tools, "write"),
        { path: "second.txt", content: "2" },
        ctx,
      );
      expect(seen).toHaveLength(1);
      expect(readFileSync(join(workspace, "second.txt"), "utf8")).toBe("2");
      await expect(
        run(tool(tools, "read"), { path: join(home, ".ssh", "id_rsa") }, ctx),
      ).rejects.toThrow(/rule secrets/);
      expect(seen).toHaveLength(1);
    });

    it("allows routine managed file writes without prompts but still enforces asks", async () => {
      const { session, workspace } = await open([], {
        mode: "managed",
        routineWrites: true,
        enforced: [
          '    - { id: protected-write, action: filesystem.write, resource: "workspace/kept/**", effect: ask }',
        ],
      });
      mkdirSync(join(workspace, "kept"));
      const write = tool(governedTools(session, workspace), "write");
      const seen: string[][] = [];
      const ctx = choosing("Allow for this session", seen);
      let confirmations = 0;
      ctx.ui.confirm = async () => {
        confirmations += 1;
        return false;
      };

      for (let i = 0; i < 5; i += 1)
        await run(write, { path: `routine-${i}.txt`, content: String(i) }, ctx);
      expect(seen).toHaveLength(0);
      expect(confirmations).toBe(0);
      for (let i = 0; i < 5; i += 1)
        expect(readFileSync(join(workspace, `routine-${i}.txt`), "utf8")).toBe(
          String(i),
        );
      await run(write, { path: "headless.txt", content: "ok" });
      expect(readFileSync(join(workspace, "headless.txt"), "utf8")).toBe("ok");

      for (let i = 0; i < 2; i += 1)
        await expect(
          run(write, { path: "kept/secret.txt", content: "denied" }, ctx),
        ).rejects.toThrow(/declined by the user/);
      expect(confirmations).toBe(2);
      expect(seen).toHaveLength(0);
      expect(existsSync(join(workspace, "kept", "secret.txt"))).toBe(false);
    });

    it("keeps enforced managed asks after a workspace session approval", async () => {
      const { session, workspace } = await open([], {
        mode: "managed",
        enforced: [
          '    - { id: protected-write, action: filesystem.write, resource: "workspace/kept/**", effect: ask }',
        ],
      });
      mkdirSync(join(workspace, "kept"));
      const write = tool(governedTools(session, workspace), "write");
      const seen: string[][] = [];
      await run(
        write,
        { path: "ordinary.txt", content: "approved" },
        choosing("Allow for this session", seen),
      );
      expect(seen).toHaveLength(1);

      let prompts = 0;
      const ctx = choosing("Deny", seen);
      ctx.ui.confirm = async () => {
        prompts += 1;
        return false;
      };
      for (const name of ["first", "second"])
        await expect(
          run(write, { path: `kept/${name}.txt`, content: "denied" }, ctx),
        ).rejects.toThrow(/declined by the user/);
      expect(prompts).toBe(2);
      expect(seen).toHaveLength(1);
      for (const name of ["first", "second"])
        expect(existsSync(join(workspace, "kept", `${name}.txt`))).toBe(false);
    });

    it("keeps managed shell session approvals to the exact command", async () => {
      const { session, workspace } = await open([], {
        mode: "managed",
        shellAsk: true,
      });
      const bash = tool(governedTools(session, workspace), "bash");
      const seen: string[][] = [];
      // A per-call timeout (seconds) so a stalled command fails with its own
      // message rather than as an anonymous test timeout (one Windows run hung).
      const first = { command: "echo safe > first.txt", timeout: 5 };
      await run(bash, first, choosing("Allow for this session", seen));
      expect(readFileSync(join(workspace, "first.txt"), "utf8")).toContain(
        "safe",
      );

      await run(bash, first, choosing("Deny", seen));
      expect(seen).toHaveLength(1);
      await expect(
        run(
          bash,
          { command: "echo unsafe > second.txt", timeout: 5 },
          choosing("Deny", seen),
        ),
      ).rejects.toThrow(/declined by the user/);
      expect(seen).toHaveLength(2);
      expect(existsSync(join(workspace, "second.txt"))).toBe(false);
    });

    it("does not reuse a managed workspace grant through a directory symlink", async () => {
      const { session, workspace, root } = await open([], { mode: "managed" });
      const outside = join(root, "outside");
      mkdirSync(outside);
      writeFileSync(join(outside, "secret.txt"), "unchanged");
      symlinkSync(
        outside,
        join(workspace, "linked"),
        process.platform === "win32" ? "junction" : "dir",
      );
      const write = tool(governedTools(session, workspace), "write");
      const seen: string[][] = [];
      const ctx = choosing("Allow for this session", seen);
      await run(write, { path: "ordinary.txt", content: "allowed" }, ctx);
      expect(seen).toHaveLength(1);

      await expect(
        run(write, { path: "linked/secret.txt", content: "escaped" }, ctx),
      ).rejects.toThrow(/builtin:default/);
      expect(seen).toHaveLength(1);
      expect(readFileSync(join(outside, "secret.txt"), "utf8")).toBe(
        "unchanged",
      );
    });

    it("rechecks a managed session grant after a directory becomes a symlink", async () => {
      const { session, workspace, root } = await open([], { mode: "managed" });
      const outside = join(root, "outside");
      mkdirSync(outside);
      writeFileSync(join(outside, "secret.txt"), "unchanged");
      mkdirSync(join(workspace, "mutable"));
      const write = tool(governedTools(session, workspace), "write");
      const seen: string[][] = [];
      const ctx = choosing("Allow for this session", seen);
      await run(write, { path: "mutable/first.txt", content: "allowed" }, ctx);
      expect(seen).toHaveLength(1);

      renameSync(join(workspace, "mutable"), join(workspace, "retired"));
      symlinkSync(
        outside,
        join(workspace, "mutable"),
        process.platform === "win32" ? "junction" : "dir",
      );
      await expect(
        run(write, { path: "mutable/secret.txt", content: "escaped" }, ctx),
      ).rejects.toThrow(/builtin:default/);
      expect(seen).toHaveLength(1);
      expect(readFileSync(join(outside, "secret.txt"), "utf8")).toBe(
        "unchanged",
      );
    });

    it.skipIf(process.platform !== "win32")(
      "does not reuse a managed workspace grant for a differently cased enforced directory",
      async () => {
        const { session, workspace } = await open([], {
          mode: "managed",
          enforced: [
            '    - { id: protected-write, action: filesystem.write, resource: "workspace/kept/**", effect: ask }',
          ],
        });
        mkdirSync(join(workspace, "kept"));
        const write = tool(governedTools(session, workspace), "write");
        const seen: string[][] = [];
        const ctx = choosing("Allow for this session", seen);
        let confirmations = 0;
        ctx.ui.confirm = async () => {
          confirmations += 1;
          return false;
        };
        await run(write, { path: "ordinary.txt", content: "allowed" }, ctx);
        expect(seen).toHaveLength(1);

        // The prompt is for the KEPT directory the write would create in.
        const refused = await run(
          write,
          { path: "KEPT/secret.txt", content: "escaped" },
          ctx,
        ).then(
          () => "",
          (error: Error) => error.message,
        );
        expect(refused).toContain("was declined by the user");
        expect(refused).toContain("rule protected-write");
        expect(refused).not.toMatch(/not allowed/);
        expect(confirmations).toBe(1);
        expect(seen).toHaveLength(1);
        expect(existsSync(join(workspace, "kept", "secret.txt"))).toBe(false);
      },
    );

    it("does not extend a managed workspace grant to project config", async () => {
      const { session, workspace } = await open([], { mode: "managed" });
      const write = tool(governedTools(session, workspace), "write");
      const seen: string[][] = [];
      const ctx = choosing("Allow for this session", seen);
      await run(write, { path: "ordinary.txt", content: "1" }, ctx);
      await run(write, { path: ".mcp.json", content: "{}" }, ctx);
      expect(seen).toHaveLength(2);
      await run(write, { path: "another.txt", content: "2" }, ctx);
      expect(seen).toHaveLength(2);
    });

    it("lasts one session, and allow once is never remembered", async () => {
      const first = await open();
      const seen: string[][] = [];
      await run(
        tool(governedTools(first.session, first.workspace), "write"),
        { path: "a.txt", content: "1" },
        choosing("Allow for this session", seen),
      );
      const second = await open();
      const before = seen.length;
      await run(
        tool(governedTools(second.session, second.workspace), "write"),
        { path: "a.txt", content: "1" },
        choosing("Allow once", seen),
      );
      expect(seen.length).toBeGreaterThan(before);
      const again = seen.length;
      await run(
        tool(governedTools(second.session, second.workspace), "write"),
        { path: "b.txt", content: "2" },
        choosing("Allow once", seen),
      );
      expect(seen.length).toBeGreaterThan(again);
    });

    it("never touches a deny, and never asks one", async () => {
      const { session, workspace, home } = await open();
      const seen: string[][] = [];
      const read = tool(governedTools(session, workspace), "read");
      await expect(
        run(
          read,
          { path: join(home, ".ssh", "id_rsa") },
          choosing("Allow for this session", seen),
        ),
      ).rejects.toThrow(/rule secrets/);
      expect(seen).toEqual([]);
    });

    it("is audited as an approval, with the remembered scope on the first answer", async () => {
      const { session, workspace, root } = await open(
        [
          "audit:",
          "  enabled: true",
          "  sinks:",
          "    - { id: local, type: file, required: false }",
        ],
        {
          userRules: [
            {
              id: "me.echo",
              action: "shell.execute",
              resource: "echo *",
              effect: "ask",
            },
          ],
        },
      );
      const bash = tool(governedTools(session, workspace), "bash");
      const ctx = choosing("Allow for this session");
      await run(bash, { command: "echo one" }, ctx);
      // The same rule's later asks: covered, without a prompt.
      await run(bash, { command: "echo two-canary" }, choosing("Deny"));
      await run(bash, { command: "echo three" }, choosing("Deny"));
      await session.close();
      const events = readFileSync(
        join(root, "state", "logs", "audit.jsonl"),
        "utf8",
      )
        .trim()
        .split("\n")
        .map(
          (line) =>
            JSON.parse(line) as {
              event: string;
              decision?: string;
              rule?: string;
              detail?: Record<string, unknown>;
            },
        )
        .filter(
          (event) =>
            event.event === "tool.allowed" &&
            event.detail?.action === "shell.execute",
        );
      expect(events).toHaveLength(3);
      expect(events[0]?.detail).toMatchObject({
        approval: "approved",
        remember: "session",
        sessionGrant: "rule",
      });
      expect(events[0]?.detail).not.toHaveProperty("sessionUses");
      // Each use names the rule it satisfied and how many uses so far.
      for (const [index, uses] of [
        [1, "1"],
        [2, "2"],
      ] as const)
        expect(events[index]).toMatchObject({
          rule: "me.echo",
          detail: {
            action: "shell.execute",
            approval: "session",
            sessionGrant: "rule",
            sessionUses: uses,
          },
        });
      expect(events.map((event) => event.decision)).toEqual([
        "approved",
        "approved",
        "approved",
      ]);
      expect(JSON.stringify(events)).not.toContain("two-canary");
    });
  });

  it.each([
    ["Ctrl-C", "\x03"],
    ["Ctrl-D", "\x04"],
    ["end of input", null],
  ] as const)(
    "records %s at the terminal approval prompt as cancelled, and the session still ends",
    async (_name, keys) => {
      const { session, workspace, root } = await open([
        "audit:",
        "  enabled: true",
        "  sinks:",
        "    - { id: local, type: file, required: false }",
      ]);
      const terminal = () => {
        const stream = new PassThrough() as PassThrough & {
          isTTY?: boolean;
          columns?: number;
        };
        stream.isTTY = true;
        stream.columns = 80;
        return stream;
      };
      const stdin = terminal();
      vi.spyOn(process, "stdin", "get").mockReturnValue(
        stdin as unknown as typeof process.stdin,
      );
      vi.spyOn(process, "stderr", "get").mockReturnValue(
        terminal() as unknown as typeof process.stderr,
      );
      const channel = terminalApproval();
      expect(channel).toBeDefined();
      setImmediate(() => (keys === null ? stdin.end() : stdin.write(keys)));
      const decided = await session.decide(
        "filesystem.write",
        join(workspace, "cancelled.txt"),
        channel,
      );
      vi.restoreAllMocks();
      expect(decided).toMatchObject({ outcome: "deny", approval: "cancelled" });
      sessions.splice(sessions.indexOf(session), 1);
      const dispose = vi.spyOn(session.sandbox, "dispose");
      await session.close();
      expect(dispose).toHaveBeenCalled();
      const audit = readFileSync(
        join(root, "state", "logs", "audit.jsonl"),
        "utf8",
      );
      expect(audit).toContain('"session.end"');
    },
  );

  it("never runs a denied command", async () => {
    const { session, workspace } = await open();
    const bash = tool(governedTools(session, workspace), "bash");
    await expect(
      run(bash, { command: "echo ran > marker.txt" }, context(true)),
    ).rejects.toThrow(/rule shell/);
    expect(existsSync(join(workspace, "marker.txt"))).toBe(false);
  });

  it("blocks a tool call when the policy decision throws", async () => {
    const { session } = await open();
    const call = load(governanceHooks(session)).handlers.get("tool_call");
    session.decide = (async () => {
      throw new Error("engine exploded token=sk-live-canary-1234567890");
    }) as typeof session.decide;
    const result = (await call?.({ toolName: "read", input: {} }, context())) as
      | { block: boolean; reason: string }
      | undefined;
    expect(result).toEqual({
      block: true,
      reason: "read was blocked because the policy check failed",
    });
    session.decide = (async () => {
      throw new PiShipError("AUDIT_UNAVAILABLE", "sink down");
    }) as typeof session.decide;
    expect(await call?.({ toolName: "read", input: {} }, context())).toEqual({
      block: true,
      reason:
        "read was blocked because the policy check failed (AUDIT_UNAVAILABLE)",
    });
  });

  it("says why Plan mode refuses the shell and what to do instead", async () => {
    const { session } = await open();
    session.workflowMode = "plan";
    const call = load(governanceHooks(session)).handlers.get("tool_call");
    const refusal = (await call?.(
      { toolName: "bash", input: { command: "ls" } },
      context(),
    )) as { block: boolean; reason: string };
    expect(refusal.block).toBe(true);
    expect(refusal.reason).toMatch(/read-only command/);
    expect(refusal.reason).toMatch(/read tool/);
    expect(refusal.reason).toMatch(/\/build/);
  });

  it("blocks writes and commands in Plan mode even when policy allows them", async () => {
    const { session, workspace } = await open();
    session.workflowMode = "plan";
    const tools = governedTools(session, workspace);
    await expect(
      run(
        tool(tools, "write"),
        { path: "plan.txt", content: "x" },
        context(true),
      ),
    ).rejects.toThrow(/Plan mode/);
    expect(existsSync(join(workspace, "plan.txt"))).toBe(false);
    const hooks = load(governanceHooks(session));
    const call = hooks.handlers.get("tool_call");
    expect(await call?.({ toolName: "edit", input: {} }, context())).toEqual(
      expect.objectContaining({ block: true }),
    );
    // Plan mode is an allowlist: MCP and extension tools are blocked too,
    // whatever the policy says about them.
    for (const name of ["mcp__docs__search", "deploy", "grep"])
      expect(await call?.({ toolName: name, input: {} }, context())).toEqual({
        block: true,
        reason: `Plan mode does not allow ${name}. The user can switch to Build mode with /build. Do not retry it or work around Plan mode with another tool; finish the plan and tell the user it needs Build mode.`,
      });
    expect(await call?.({ toolName: "read", input: {} }, context())).toBe(
      undefined,
    );
    // ask_user is PiShip's only while its builtin is loaded; otherwise a
    // tool of that name is an extension's.
    expect(
      await call?.({ toolName: "ask_user", input: {} }, context()),
    ).toEqual({
      block: true,
      reason:
        "Plan mode does not allow ask_user. The user can switch to Build mode with /build. Do not retry it or work around Plan mode with another tool; finish the plan and tell the user it needs Build mode.",
    });
    session.loader.builtin.add("piship-ask-user");
    expect(await call?.({ toolName: "ask_user", input: {} }, context())).toBe(
      undefined,
    );
    session.workflowMode = "build";
    expect(
      await call?.({ toolName: "mcp__docs__search", input: {} }, context()),
    ).toBe(undefined);
    expect(await call?.({ toolName: "read", input: {} }, context())).toBe(
      undefined,
    );
    // tool.execute policy applies to every tool, including extension tools.
    expect(await call?.({ toolName: "bash", input: {} }, context())).toEqual(
      expect.objectContaining({ block: true }),
    );
  });
});

describe("uncontained shell command", () => {
  const env = { KEPT: "1" };

  it("leaves argv and stdin shells as they are", () => {
    for (const config of [
      { shell: "/bin/bash", args: ["-c"] },
      { shell: "bash.exe", args: ["-s"], commandTransport: "stdin" as const },
    ])
      expect(uncontainedShellCommand("ls", env, config)).toStrictEqual({
        command: "ls",
        env,
        shell: config,
      });
  });

  it("moves the command into the variable for an env shell", () => {
    expect(
      uncontainedShellCommand("ls", env, {
        shell: "bash.exe",
        args: ["-c", "runner"],
        commandTransport: "env",
      }),
    ).toStrictEqual({
      command: "bash.exe",
      env: { KEPT: "1", PI_BASH_COMMAND: "ls" },
      shell: { shell: "bash.exe", args: ["-c", "runner"] },
    });
  });
});

describe("MCP tool execution mode", () => {
  it("is parallel only for a tool whose server opted in", async () => {
    const { session, workspace } = await open();
    const descriptor = (server: string, parallel?: true) => ({
      name: `mcp__${server}__search`,
      server,
      tool: "search",
      description: "",
      inputSchema: { type: "object" },
      ...(parallel ? { parallel } : {}),
      call: async () => ({ text: "", isError: false, truncated: false }),
    });
    session.mcp = {
      tools: () => [descriptor("fast", true), descriptor("plain")],
      close: async () => {},
    } as never;
    const tools = governedTools(session, workspace);
    expect(tool(tools, "mcp__fast__search").executionMode).toBe("parallel");
    expect(tool(tools, "mcp__plain__search").executionMode).toBe("sequential");
  });
});

describe("one prompt per governed tool call", () => {
  const AUDIT = [
    "audit:",
    "  enabled: true",
    "  sinks:",
    "    - { id: local, type: file, required: false }",
  ];
  const SHELL_ASK = [
    { id: "me.bash", action: "tool.execute", resource: "bash", effect: "ask" },
    { id: "me.shell", action: "shell.execute", effect: "ask" },
  ];

  /** A tool call as Pi makes it: PiShip's tool_call hook, then execute. */
  async function call(
    session: GovernanceSession,
    workspace: string,
    name: string,
    params: unknown,
    ctx: ExtensionToolContext,
  ) {
    const id = `call-${Math.random()}`;
    const governed = tool(governedTools(session, workspace), name);
    const hook = load(governanceHooks(session)).handlers.get("tool_call");
    const blocked = (await hook?.(
      { toolName: name, toolCallId: id, input: params },
      ctx,
    )) as { block: true; reason: string } | undefined;
    if (blocked) return { blocked: blocked.reason };
    return governed
      .execute(id, params as never, undefined, undefined, ctx)
      .then(
        (result) => ({ text: text(result) }),
        (error: Error) => ({ refused: error.message }),
      );
  }

  async function events(session: GovernanceSession, root: string) {
    await session.audit.flush();
    return readFileSync(join(root, "state", "logs", "audit.jsonl"), "utf8")
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>)
      .filter((event) => String(event.event).startsWith("tool."));
  }

  function counting(answer: boolean | string) {
    const prompts: string[] = [];
    const ctx = context(answer, async (_title, message) => {
      prompts.push(message);
      return answer !== false;
    });
    return { ctx, prompts };
  }

  it("asks once for a tool ask and a command ask, and records both decisions", async () => {
    const { session, workspace, root } = await open(AUDIT, {
      userRules: SHELL_ASK,
    });
    // Before any governed tool is registered, the hook decides the ask itself.
    const early = counting(true);
    expect(
      await load(governanceHooks(session)).handlers.get("tool_call")?.(
        { toolName: "bash", toolCallId: "early", input: {} },
        early.ctx,
      ),
    ).toBeUndefined();
    expect(early.prompts).toHaveLength(1);
    const { ctx, prompts } = counting(true);
    expect(
      await call(
        session,
        workspace,
        "bash",
        { command: "echo ran > marker.txt" },
        ctx,
      ),
    ).not.toHaveProperty("refused");
    expect(prompts).toHaveLength(1);
    expect(existsSync(join(workspace, "marker.txt"))).toBe(true);
    const recorded = (await events(session, root)).slice(-2);
    expect(recorded).toEqual([
      expect.objectContaining({
        event: "tool.allowed",
        resource: "bash",
        rule: "me.bash",
        decision: "approved",
        detail: expect.objectContaining({
          action: "tool.execute",
          approval: "approved",
        }),
      }),
      expect.objectContaining({
        event: "tool.allowed",
        resource: "bash",
        rule: "me.shell",
        decision: "approved",
        detail: expect.objectContaining({
          action: "shell.execute",
          approval: "approved",
        }),
      }),
    ]);
  });

  it("runs nothing when that one prompt is denied, or with no one to ask", async () => {
    const { session, workspace, root } = await open(AUDIT, {
      userRules: SHELL_ASK,
    });
    const { ctx, prompts } = counting(false);
    expect(
      await call(session, workspace, "bash", { command: "echo x > a" }, ctx),
    ).toHaveProperty("refused", expect.stringMatching(/rule me\.shell/));
    expect(prompts).toHaveLength(1);
    const denied = await events(session, root);
    expect(denied.map((event) => [event.event, event.rule])).toEqual([
      ["tool.denied", "me.bash"],
      ["tool.denied", "me.shell"],
    ]);
    // Headless: the deferred ask still resolves to deny.
    expect(
      await call(
        session,
        workspace,
        "bash",
        { command: "echo x > b" },
        context(),
      ),
    ).toHaveProperty(
      "refused",
      expect.stringMatching(/approval needs an interactive session/),
    );
    expect(readdirSync(workspace)).toEqual(["notes.txt"]);
  });

  it("asks for a tool ask even where the file itself is allowed", async () => {
    const { session, workspace, root } = await open(AUDIT, {
      userRules: [
        {
          id: "me.read",
          action: "tool.execute",
          resource: "read",
          effect: "ask",
        },
      ],
    });
    const yes = counting(true);
    expect(
      await call(session, workspace, "read", { path: "notes.txt" }, yes.ctx),
    ).toEqual({ text: "workspace notes\n" });
    expect(yes.prompts).toEqual([
      expect.stringContaining("filesystem.read read: "),
    ]);
    const no = counting(false);
    expect(
      await call(session, workspace, "read", { path: "notes.txt" }, no.ctx),
    ).toHaveProperty("refused", expect.stringMatching(/rule me\.read/));
    expect(no.prompts).toHaveLength(1);
    // The file was allowed but never read: only the tool ask is recorded.
    expect((await events(session, root)).slice(-1)).toEqual([
      expect.objectContaining({
        event: "tool.denied",
        rule: "me.read",
        detail: expect.objectContaining({ action: "tool.execute" }),
      }),
    ]);
  });

  it("never asks past a deny: the tool's own, or the file's", async () => {
    const { session, workspace, home } = await open(AUDIT, {
      userRules: [
        {
          id: "me.read",
          action: "tool.execute",
          resource: "read",
          effect: "ask",
        },
      ],
    });
    // tool.execute deny (POLICY no-bash-tool) blocks in the hook.
    const tool = counting(true);
    expect(
      await call(session, workspace, "bash", { command: "ls" }, tool.ctx),
    ).toHaveProperty("blocked", expect.stringMatching(/rule no-bash-tool/));
    const file = counting(true);
    expect(
      await call(
        session,
        workspace,
        "read",
        { path: join(home, ".ssh", "id_rsa") },
        file.ctx,
      ),
    ).toHaveProperty("refused", expect.stringMatching(/rule secrets/));
    expect([...tool.prompts, ...file.prompts]).toEqual([]);
  });

  it("says who owns a denial and how to change it, with no workaround for an enforced rule", async () => {
    const forbidden = /--yolo|\/auto|config[\\/]policy\.json|add a rule/;
    for (const mode of ["managed", "personal"] as const) {
      const { session, workspace, home } = await open(AUDIT, { mode });
      const enforced = await call(
        session,
        workspace,
        "read",
        { path: join(home, ".ssh", "id_rsa") },
        counting(true).ctx,
      );
      expect(enforced).toHaveProperty(
        "refused",
        expect.stringMatching(/rule secrets.*distribution-owned/),
      );
      expect(JSON.stringify(enforced)).not.toMatch(forbidden);
    }
    const { session, workspace } = await open(AUDIT, {
      userRules: [
        {
          id: "me.read",
          action: "tool.execute",
          resource: "read",
          effect: "deny",
        },
      ],
    });
    expect(
      await call(
        session,
        workspace,
        "read",
        { path: "notes.txt" },
        counting(true).ctx,
      ),
    ).toHaveProperty(
      "blocked",
      expect.stringMatching(/your own rule me\.read.*config[\\/]policy\.json/),
    );
  });

  it("covers the whole prompt with Allow for this session, and only its rules", async () => {
    const { session, workspace } = await open(AUDIT, {
      userRules: [
        SHELL_ASK[0],
        {
          id: "me.no-rm",
          action: "shell.execute",
          resource: "rm *",
          effect: "deny",
        },
        {
          id: "me.echo",
          action: "shell.execute",
          resource: "echo *",
          effect: "ask",
        },
        SHELL_ASK[1],
      ],
    });
    const first = counting("Allow for this session");
    const select = first.ctx.ui.select;
    first.ctx.ui.select = (async (title: string, options: string[]) => {
      first.prompts.push(title);
      return options.includes("Allow for this session")
        ? "Allow for this session"
        : select(title, options);
    }) as typeof select;
    await call(session, workspace, "bash", { command: "echo one" }, first.ctx);
    expect(first.prompts).toHaveLength(1);
    const again = counting(false);
    expect(
      await call(
        session,
        workspace,
        "bash",
        { command: "echo one" },
        again.ctx,
      ),
    ).toHaveProperty("text");
    expect(again.prompts).toEqual([]);
    // Another command of the same rule is covered too.
    expect(
      await call(
        session,
        workspace,
        "bash",
        { command: "echo two" },
        again.ctx,
      ),
    ).toHaveProperty("text");
    expect(again.prompts).toEqual([]);
    // A deny still refuses, without a prompt, though the tool rule is granted.
    expect(
      await call(session, workspace, "bash", { command: "rm x" }, again.ctx),
    ).toHaveProperty("refused");
    expect(again.prompts).toEqual([]);
    // A command another rule asks for is asked again.
    expect(
      await call(session, workspace, "bash", { command: "ls" }, again.ctx),
    ).toHaveProperty("refused");
    expect(again.prompts).toHaveLength(1);
  });

  it("keeps a held grant's count of uses when a combined prompt answers it again", async () => {
    const { session, workspace, root } = await open(AUDIT, {
      userRules: [
        SHELL_ASK[0],
        {
          id: "me.echo",
          action: "shell.execute",
          resource: "echo *",
          effect: "ask",
        },
        {
          id: "me.ls",
          action: "shell.execute",
          resource: "ls*",
          effect: "ask",
        },
      ],
    });
    const { ctx } = counting("Allow for this session");
    const select = ctx.ui.select;
    ctx.ui.select = (async (title: string, options: string[]) =>
      options.includes("Allow for this session")
        ? "Allow for this session"
        : select(title, options)) as typeof select;
    // The grant, one use, a prompt for a new command rule that answers the
    // held tool grant again, then one more use.
    for (const command of ["echo one", "echo two", "ls", "echo three"])
      expect(
        await call(session, workspace, "bash", { command }, ctx),
      ).toHaveProperty("text");
    const uses = (await events(session, root))
      .map(
        (event) => event as { event: string; detail?: Record<string, string> },
      )
      .filter(
        (event) =>
          event.event === "tool.allowed" &&
          event.detail?.action === "tool.execute",
      )
      .map((event) => event.detail?.sessionUses);
    expect(uses).toEqual([undefined, "1", undefined, "2"]);
  });

  it("still asks for the tool when execute runs under an ID the hook never saw", async () => {
    // Only the tool ask can prompt: the command itself is allowed.
    const { session, workspace } = await open(AUDIT, {
      userRules: [
        SHELL_ASK[0],
        { id: "me.shell", action: "shell.execute", effect: "allow" },
      ],
    });
    const bash = tool(governedTools(session, workspace), "bash");
    const { ctx, prompts } = counting(false);
    await expect(
      bash.execute(
        "unseen",
        { command: "echo x > c" } as never,
        undefined,
        undefined,
        ctx,
      ),
    ).rejects.toThrow(/declined by the user/);
    expect(prompts).toHaveLength(1);
    expect(existsSync(join(workspace, "c"))).toBe(false);
  });

  it("shows the tool ask and both reasons in the prompt of write and edit", async () => {
    const { session, workspace } = await open(AUDIT, {
      userRules: [
        {
          id: "me.write-tool",
          action: "tool.execute",
          resource: "write",
          effect: "ask",
          reason: "Tool-reason-canary",
        },
        {
          id: "me.edit-tool",
          action: "tool.execute",
          resource: "edit",
          effect: "ask",
        },
        {
          id: "me.write",
          action: "filesystem.write",
          resource: "workspace/asked/**",
          effect: "ask",
          reason: "File-reason-canary",
        },
        { id: "me.files", action: "filesystem.write", effect: "allow" },
      ],
    });
    mkdirSync(join(workspace, "asked"));
    // write decides the folder, then the file: the tool ask goes with the
    // first, and the file's own ask is asked again for the file.
    const write = counting(true);
    expect(
      await call(
        session,
        workspace,
        "write",
        { path: "asked/a.txt", content: "x" },
        write.ctx,
      ),
    ).toHaveProperty("text");
    expect(write.prompts).toHaveLength(2);
    expect(write.prompts[0]).toMatch(
      /tool\.execute write\nTool-reason-canary\nRule: me\.write-tool\nfilesystem\.write write: .*asked\nFile-reason-canary\nRule: me\.write\nAllow for this session covers any target matching write \(rule me\.write-tool\) for tool\.execute in this session\nAllow for this session covers any target matching workspace\/asked\/\*\* \(rule me\.write\) for filesystem\.write in this session$/,
    );
    expect(write.prompts[1]).not.toContain("tool.execute");
    // An allowed file: one prompt, for the tool alone.
    const edit = counting(true);
    expect(
      await call(
        session,
        workspace,
        "edit",
        { path: "notes.txt", edits: [{ oldText: "notes", newText: "edited" }] },
        edit.ctx,
      ),
    ).toHaveProperty("text");
    expect(edit.prompts).toEqual([
      expect.stringMatching(
        /tool\.execute edit\nRule: me\.edit-tool\nfilesystem\.write edit: /,
      ),
    ]);
    expect(readFileSync(join(workspace, "notes.txt"), "utf8")).toBe(
      "workspace edited\n",
    );
  });

  it("asks for the tool with an allowed folder, then refuses a denied file in it", async () => {
    const { session, workspace } = await open(AUDIT, {
      userRules: [
        {
          id: "me.write-tool",
          action: "tool.execute",
          resource: "write",
          effect: "ask",
        },
        {
          id: "me.locked",
          action: "filesystem.write",
          resource: "workspace/locked.txt",
          effect: "deny",
        },
        { id: "me.files", action: "filesystem.write", effect: "allow" },
      ],
    });
    const { ctx, prompts } = counting(true);
    expect(
      await call(
        session,
        workspace,
        "write",
        { path: "locked.txt", content: "x" },
        ctx,
      ),
    ).toHaveProperty("refused", expect.stringMatching(/rule me\.locked/));
    expect(prompts).toEqual([expect.stringContaining("tool.execute write")]);
    expect(existsSync(join(workspace, "locked.txt"))).toBe(false);
  });

  it("leaves other tools' ask to the hook", async () => {
    const { session, workspace } = await open(AUDIT, {
      userRules: [
        {
          id: "me.ext",
          action: "tool.execute",
          resource: "deploy",
          effect: "ask",
        },
      ],
    });
    governedTools(session, workspace);
    const hook = load(governanceHooks(session)).handlers.get("tool_call");
    const no = counting(false);
    expect(
      await hook?.({ toolName: "deploy", toolCallId: "d", input: {} }, no.ctx),
    ).toEqual(expect.objectContaining({ block: true }));
    expect(no.prompts).toHaveLength(1);
    // A hidden governed tool is not registered, so its ask stays in the hook.
    governedTools(session, workspace, {
      get: (name: string) => (name === "read" ? "hidden" : "direct"),
    } as never);
    expect(session.resourceTools.has("read")).toBe(false);
  });
});

// On APFS and ext4 a truncated-up file is sparse and allocates nothing. NTFS
// does not make it sparse, so Windows uses a file just over the limit.
describe("git.push in the shell gate", () => {
  const SHELL = [
    {
      id: "me.bash",
      action: "tool.execute",
      resource: "bash",
      effect: "allow",
    },
    { id: "me.shell", action: "shell.execute", effect: "allow" },
  ];
  const PUSH = [
    {
      id: "me.feature",
      action: "git.push",
      resource: "origin/feature-*",
      effect: "allow",
    },
    {
      id: "me.main",
      action: "git.push",
      resource: "origin/main",
      effect: "deny",
    },
    {
      id: "me.release",
      action: "git.push",
      resource: "origin/release",
      effect: "ask",
    },
  ];
  // Each command writes the marker only if it runs; `git` itself never does.
  async function bash(
    command: string,
    userRules: readonly unknown[],
    ctx = context(),
    enforced: readonly string[] = [],
  ) {
    const { session, workspace } = await open([], { userRules, enforced });
    const prompts: string[] = [];
    const counted = {
      ...ctx,
      ui: {
        ...ctx.ui,
        select: async (title: string, options: string[]) => {
          prompts.push(title);
          return ctx.ui.select(title, options);
        },
      },
    } as ExtensionToolContext;
    const outcome = await run(
      tool(governedTools(session, workspace), "bash"),
      { command: `echo ran > marker.txt || ${command}` },
      counted,
    ).then(
      () => "ran",
      (error: Error) => error.message,
    );
    return {
      outcome,
      ran: existsSync(join(workspace, "marker.txt")),
      prompts,
    };
  }

  it("denies a push its rule denies, and a push whose target the command does not name", async () => {
    for (const command of [
      "git push origin main",
      "git -C . push origin main",
      "/usr/bin/git push origin HEAD:main",
      "cd . && git push",
      "git push origin",
      "git \\\npush origin main",
      'x="$(git push origin main)"',
    ]) {
      const result = await bash(command, [...SHELL, ...PUSH], context(true));
      expect(result.outcome).toMatch(
        /rule me\.main.*your own rule me\.main.*`unit policy explain git\.push/,
      );
      expect(result.ran).toBe(false);
      expect(result.prompts).toEqual([]);
    }
  });

  it("runs a push an allow rule names, and asks for one an ask rule names", async () => {
    expect(
      await bash("git push origin feature-x", [...SHELL, ...PUSH]),
    ).toMatchObject({ outcome: "ran", ran: true });
    // A target no git.push rule names is left to shell.execute, not the deny default.
    expect(
      await bash("git push origin feature-x other", [...SHELL, ...PUSH]),
    ).toMatchObject({ outcome: "ran", ran: true });
    expect(
      (await bash("git push origin release", [...SHELL, ...PUSH])).outcome,
    ).toMatch(/approval needs an interactive session/);
    const approved = await bash(
      "git push origin release",
      [...SHELL, ...PUSH],
      context(true),
    );
    expect(approved).toMatchObject({ outcome: "ran", ran: true });
    expect(approved.prompts).toHaveLength(1);
  });

  it("never lets a git.push allow lift a shell.execute deny", async () => {
    const result = await bash("git push origin feature-x", [
      {
        id: "me.no-push",
        action: "shell.execute",
        resource: "**git push**",
        effect: "deny",
      },
      ...SHELL,
      ...PUSH,
    ]);
    expect(result.outcome).toMatch(/rule me\.no-push/);
    expect(result.ran).toBe(false);
  });

  it("refuses a shell.execute deny before asking for the push", async () => {
    const result = await bash(
      "git push origin release",
      [
        {
          id: "me.no-push",
          action: "shell.execute",
          resource: "**git push**",
          effect: "deny",
        },
        ...SHELL,
        ...PUSH,
      ],
      context(true),
    );
    expect(result).toMatchObject({ ran: false, prompts: [] });
    expect(result.outcome).toMatch(/rule me\.no-push/);
  });

  it("leaves rules for every action to shell.execute, as before", async () => {
    const denied = await bash(
      "git push origin main",
      [{ id: "me.all", action: "*", effect: "deny" }],
      context(true),
    );
    expect(denied).toMatchObject({ ran: false, prompts: [] });
    expect(denied.outcome).toMatch(/rule me\.all/);
    // One prompt for the tool and the command, none for the push.
    const asked = await bash(
      "git push origin main",
      [{ id: "me.all", action: "*", effect: "ask" }],
      context(true),
    );
    expect(asked).toMatchObject({ outcome: "ran", ran: true });
    expect(asked.prompts).toHaveLength(1);
  });

  it("offers Allow for this session only for a named push target", async () => {
    const offered: string[][] = [];
    const ctx = context(true);
    const recording = {
      ...ctx,
      ui: {
        ...ctx.ui,
        select: async (_title: string, options: string[]) => {
          offered.push(options);
          return options[0];
        },
        // Without the session scope the prompt is a plain confirmation.
        confirm: async () => {
          offered.push(["confirm"]);
          return true;
        },
      },
    } as ExtensionToolContext;
    const rules = [
      ...SHELL,
      {
        id: "me.ask",
        action: "git.push",
        resource: "origin/**",
        effect: "ask",
      },
    ];
    expect((await bash("git push origin main", rules, recording)).ran).toBe(
      true,
    );
    expect((await bash("git push origin", rules, recording)).ran).toBe(true);
    expect(offered).toEqual([
      ["Allow once", "Allow for this session", "Deny"],
      ["confirm"],
    ]);
  });

  it("never lets a session grant approve an unnamed push target", async () => {
    const { session, workspace } = await open([], {
      userRules: [
        ...SHELL,
        {
          id: "me.ask",
          action: "git.push",
          resource: "origin/**",
          effect: "ask",
        },
      ],
    });
    const prompts: string[] = [];
    const ctx = context(true);
    const granting = {
      ...ctx,
      ui: {
        ...ctx.ui,
        select: async (_title: string, options: string[]) => {
          prompts.push("select");
          return options.find((option) => option === "Allow for this session");
        },
        confirm: async () => {
          prompts.push("confirm");
          return true;
        },
      },
    } as ExtensionToolContext;
    const bashTool = tool(governedTools(session, workspace), "bash");
    const push = (command: string) =>
      run(bashTool, { command: `true || ${command}` }, granting);
    await push("git push origin main");
    expect(prompts).toEqual(["select"]);
    // The rule grant covers another named target of the same rule.
    await push("git push origin dev");
    expect(prompts).toEqual(["select"]);
    // An unnamed target still asks each time, with no session answer.
    await push("git push");
    await push("git push upstream");
    await push("git push");
    expect(prompts).toEqual(["select", "confirm", "confirm", "confirm"]);
  });

  it("asks for an enforced git.push ask although the policy default is deny", async () => {
    const prod = [
      '    - { id: prod, action: git.push, resource: "origin/prod", effect: ask }',
    ];
    expect(
      (await bash("git push origin prod", SHELL, context(), prod)).outcome,
    ).toMatch(/rule prod.*approval needs an interactive session/);
    const approved = await bash(
      "git push origin prod",
      SHELL,
      context(true),
      prod,
    );
    expect(approved).toMatchObject({ outcome: "ran", ran: true });
    expect(approved.prompts).toHaveLength(1);
  });

  it("adds no prompt and no default without a git.push rule", async () => {
    // The policy default here is deny; it does not apply to git.push.
    const result = await bash("git push origin main", SHELL, context(true));
    expect(result).toMatchObject({ outcome: "ran", ran: true, prompts: [] });
  });

  it("does not see a push it cannot read from the text; shell.execute still decides it", async () => {
    for (const command of [
      "sh -c 'git push origin main; true'",
      "git -c alias.p=push p origin main",
      "./push.sh",
    ]) {
      const result = await bash(command, [...SHELL, ...PUSH]);
      expect(result).toMatchObject({ outcome: "ran", ran: true });
      const shell = await bash(command, [
        {
          id: "me.wrapped",
          action: "shell.execute",
          resource: "**push**",
          effect: "deny",
        },
        ...SHELL,
        ...PUSH,
      ]);
      expect(shell.outcome).toMatch(/rule me\.wrapped/);
    }
  });

  it("sees a push inside a shell wrapper around one plain command", async () => {
    const result = await bash("sh -c 'git push origin main'", [
      ...SHELL,
      ...PUSH,
    ]);
    expect(result).toMatchObject({ ran: false });
    expect(result.outcome).toMatch(/rule me\.main/);
  });

  it("finds no git.push rule in any example, so their pushes are decided as before", () => {
    const examples = fileURLToPath(
      new URL("../../../examples/", import.meta.url),
    );
    for (const example of readdirSync(examples)) {
      const manifest = join(examples, example, "piship.yaml");
      if (existsSync(manifest))
        expect(readFileSync(manifest, "utf8")).not.toMatch(/git\.(push|\*)/);
    }
  });
});

describe.runIf(process.platform === "win32")(
  "unsandboxed Windows bash containment",
  () => {
    it("keeps Pi bash syntax for model and user commands", async () => {
      const { session, workspace } = await open([], {
        userRules: [
          {
            id: "me.shell",
            action: "shell.execute",
            resource: "**",
            effect: "allow",
          },
        ],
      });
      for (const source of ["bash", "user-bash"] as const) {
        let output = "";
        const result = await governedBashOperations(session, source).exec(
          "printf 'first\\n'; printf 'second\\n'",
          workspace,
          {
            onData: (chunk) => {
              output += chunk.toString("utf8");
            },
          },
        );
        expect(result.exitCode, output).toBe(0);
        expect(output).toBe("first\nsecond\n");
      }
    }, 25000);

    it("reclaims a detached child when the foreground shell exits", async () => {
      const { session, workspace } = await open([], {
        userRules: [
          {
            id: "me.shell",
            action: "shell.execute",
            resource: "**",
            effect: "allow",
          },
        ],
      });
      expect(session.sandbox.report.level).not.toBe("enforced");
      writeFileSync(
        join(workspace, "child.cjs"),
        [
          'const fs = require("node:fs");',
          'fs.writeFileSync("child-ready", "1");',
          'setTimeout(() => fs.writeFileSync("escaped", "1"), 1200);',
        ].join("\n"),
      );
      writeFileSync(
        join(workspace, "parent.cjs"),
        [
          'const { spawn } = require("node:child_process");',
          'const { existsSync } = require("node:fs");',
          'spawn(process.execPath, ["child.cjs"], { detached: true, stdio: "ignore" }).unref();',
          "const timer = setInterval(() => {",
          '  if (existsSync("child-ready")) { clearInterval(timer); process.exit(0); }',
          "}, 20);",
          "setTimeout(() => process.exit(2), 10000);",
        ].join("\n"),
      );
      const result = await governedBashOperations(session, "bash").exec(
        `"${process.execPath}" parent.cjs`,
        workspace,
        { onData: () => {} },
      );
      expect(result.exitCode).toBe(0);
      expect(existsSync(join(workspace, "child-ready"))).toBe(true);
      await new Promise((resolve) => setTimeout(resolve, 1800));
      expect(existsSync(join(workspace, "escaped"))).toBe(false);
    }, 25000);
  },
);

// On Windows this is the whole path to the Job Object for a shell whose
// `commandTransport` is "env"; it runs everywhere, so no host skips it.
describe("a command over 8 KB runs as policy approved it", () => {
  const payload = "abcdefghij".repeat(1000);
  const command = `printf '%s' '${payload}' > ran.txt\nprintf 'variable:%s\\n' "\${PI_BASH_COMMAND-unset}"`;

  it.each(["bash", "task_start"])(
    "through %s",
    async (name) => {
      const { session, workspace } = await open([], {
        userRules: [
          {
            id: "me.shell",
            action: "shell.execute",
            resource: "**",
            effect: "allow",
          },
        ],
      });
      const decide = vi.spyOn(session, "decide");
      const tools = governedTools(session, workspace);
      let output = text(await run(tool(tools, name), { command }));
      if (name === "task_start") {
        const id = /Task (\S+):/.exec(output)?.[1];
        await vi.waitFor(
          async () => {
            // A task that already ended showed its last output with the start.
            if (!output.includes("(exit code"))
              output += text(await run(tool(tools, "task_output"), { id }));
            expect(output).toContain("(exit code 0)");
          },
          { timeout: 20_000, interval: 100 },
        );
      }
      expect(
        decide.mock.calls
          .filter(([action]) => action === "shell.execute")
          .map(([, resource]) => resource),
      ).toEqual([command]);
      // The whole quoted argument arrived, and the shell dropped the variable.
      expect(readFileSync(join(workspace, "ran.txt"), "utf8")).toBe(payload);
      expect(output).toContain("variable:unset");
    },
    30_000,
  );
});

const HUGE =
  process.platform === "win32"
    ? GOVERNED_READ_LIMIT_BYTES + 1
    : 20 * 1024 * 1024 * 1024;

/** A file of `size` bytes that starts with `head`, extended without writing. */
function sparse(path: string, size: number, head = "") {
  writeFileSync(path, head);
  truncateSync(path, size);
}

describe("governed read resource bounds", () => {
  it("reads a normal small file unchanged", async () => {
    const { session, workspace } = await open();
    writeFileSync(join(workspace, "lines.txt"), "one\ntwo\nthree\n");
    const read = tool(governedTools(session, workspace), "read");
    expect(text(await run(read, { path: "lines.txt" }))).toBe(
      "one\ntwo\nthree\n",
    );
    expect(
      text(await run(read, { path: "lines.txt", offset: 2, limit: 1 })),
    ).toBe("two\n\n[2 more lines in file. Use offset=3 to continue.]");
  });

  it("refuses a huge single-line file before loading it, with a bash alternative", async () => {
    const { session, workspace } = await open();
    sparse(join(workspace, "huge.log"), HUGE);
    const read = tool(governedTools(session, workspace), "read");
    await expect(run(read, { path: "huge.log" })).rejects.toThrow(
      /huge\.log is .+, over the 16\.0MB limit of the governed read tool\. Use bash .*sed -n/,
    );
  });

  it("does not send Plan mode to bash for a huge file", async () => {
    const { session, workspace } = await open();
    session.workflowMode = "plan";
    sparse(join(workspace, "huge.log"), HUGE);
    const read = tool(governedTools(session, workspace), "read");
    const error = await run(read, { path: "huge.log" }).catch((e: Error) => e);
    expect((error as Error).message).toMatch(/over the 16\.0MB limit/);
    expect((error as Error).message).toContain("/build");
    expect((error as Error).message).not.toContain("Use bash");
  });

  it("refuses a file just over the limit", async () => {
    const { session, workspace } = await open();
    sparse(join(workspace, "over.log"), GOVERNED_READ_LIMIT_BYTES + 1);
    const read = tool(governedTools(session, workspace), "read");
    await expect(run(read, { path: "over.log" })).rejects.toThrow(
      /over the 16\.0MB limit/,
    );
  });

  it("refuses an offset read of a huge many-line file", async () => {
    const { session, workspace } = await open();
    sparse(join(workspace, "many.log"), HUGE, "line\n".repeat(10_000));
    const read = tool(governedTools(session, workspace), "read");
    await expect(
      run(read, { path: "many.log", offset: 5_000, limit: 10 }),
    ).rejects.toThrow(/over the 16\.0MB limit of the governed read tool/);
  });

  it.skipIf(process.platform === "win32")(
    "refuses a FIFO at once instead of waiting for a writer",
    async () => {
      const { session, workspace } = await open();
      const fifo = join(workspace, "planted.fifo");
      const made = spawnSync("mkfifo", [fifo]);
      expect(made.status).toBe(0);
      const tools = governedTools(session, workspace);
      await expect(
        run(tool(tools, "read"), { path: "planted.fifo" }),
      ).rejects.toThrow(/planted\.fifo is a named pipe, not a file/);
      await expect(
        run(tool(tools, "edit"), {
          path: "planted.fifo",
          edits: [{ oldText: "a", newText: "b" }],
        }),
      ).rejects.toThrow();
      await expect(
        run(tool(tools, "write"), { path: "planted.fifo", content: "x" }),
      ).rejects.toThrow();
    },
    20_000,
  );

  it("refuses a huge image before loading it", async () => {
    const { session, workspace } = await open();
    const png = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48,
      0x44, 0x52,
    ]);
    sparse(join(workspace, "huge.png"), HUGE, png.toString("latin1"));
    const read = tool(governedTools(session, workspace), "read");
    await expect(run(read, { path: "huge.png" })).rejects.toThrow(
      /over the 16\.0MB limit/,
    );
  });

  it("bounds the edit tool's read of a huge file", async () => {
    const { session, workspace } = await open();
    sparse(join(workspace, "huge.txt"), HUGE, "needle\n");
    const edit = tool(governedTools(session, workspace), "edit");
    await expect(
      run(
        edit,
        {
          path: "huge.txt",
          edits: [{ oldText: "needle", newText: "thread" }],
        },
        context(true),
      ),
    ).rejects.toThrow(/over the 16\.0MB limit of the governed edit tool/);
  });

  // The bound is on the bytes read from the opened handle, not on a size
  // looked up first: /dev/zero reports size 0 and never ends, like a file
  // that keeps growing while it is read.
  it.skipIf(process.platform === "win32")(
    "bounds a file that grows while it is read",
    async () => {
      const { session, workspace } = await open([], {
        userRules: [
          {
            id: "me.zero",
            action: "filesystem.read",
            resource: "/dev/zero",
            effect: "allow",
          },
        ],
      });
      const read = tool(governedTools(session, workspace), "read");
      await expect(run(read, { path: "/dev/zero" })).rejects.toThrow(
        /over the 16\.0MB limit of the governed read tool/,
      );
    },
  );
});

describe("governed shell output bounds", () => {
  const node = process.execPath.replaceAll("\\", "/");
  // Writes its pid, then 64 KiB chunks forever. The trailing `echo` keeps the
  // shell from exec'ing node, so node is a grandchild of the spawned shell.
  const runaway = `"${node}" -e "require('fs').writeFileSync('runaway.pid', String(process.pid)); const b = Buffer.alloc(65536, 120); const w = () => process.stdout.write(b, w); w()"; echo after`;
  const alive = (pid: number) => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  const allowShell = {
    userRules: [{ id: "me.shell", action: "shell.execute", effect: "allow" }],
  };

  it("stops a runaway command at the output limit, reports the cap, bounds the full-output file, and kills the process tree", async () => {
    const { session, workspace } = await open([], allowShell);
    const bash = tool(governedTools(session, workspace), "bash");
    // The timeout only stops the command if the output bound does not.
    const message = await run(bash, { command: runaway, timeout: 30 }).then(
      () => "resolved",
      (error: Error) => error.message,
    );
    expect(message).toContain(
      "[output exceeded the 64 MiB shell output limit; PiShip stopped the command.",
    );
    expect(message).not.toContain("after");
    const fullOutput = /Full output: (\S+?)\]/.exec(message)?.[1];
    expect(fullOutput).toBeDefined();
    try {
      expect(statSync(fullOutput as string).size).toBeLessThanOrEqual(
        SHELL_OUTPUT_LIMIT_BYTES + 1024,
      );
    } finally {
      rmSync(fullOutput as string, { force: true });
    }
    const pid = Number(readFileSync(join(workspace, "runaway.pid"), "utf8"));
    await vi.waitFor(() => expect(alive(pid)).toBe(false), {
      timeout: 10_000,
    });
  }, 60_000);

  it("stops a runaway sandboxed command through the same bound", async () => {
    let chunks = 0;
    let aborted = false;
    const gov = {
      workflowMode: "build",
      currentChannel: () => undefined,
      decide: async () => ({ outcome: "allow" }),
      options: { lock: { deployment: { mode: "personal" } } },
      sandbox: {
        report: { level: "enforced" },
        profile: { readDeny: [], writeAllow: [], network: "allow" },
        exec: async (
          _command: string,
          _cwd: string,
          io: { onData: (data: Buffer) => void; signal?: AbortSignal },
        ) => {
          const chunk = Buffer.alloc(1024 * 1024, 120);
          while (!io.signal?.aborted) {
            io.onData(chunk);
            chunks += 1;
            await new Promise((resolve) => setImmediate(resolve));
          }
          aborted = true;
          throw new Error("aborted");
        },
      },
    } as unknown as GovernanceSession;
    let received = 0;
    let last = "";
    const result = await governedBashOperations(gov, "user-bash").exec(
      "yes",
      tmpdir(),
      {
        onData: (data) => {
          received += data.length;
          last = data.toString("utf8");
        },
      },
    );
    expect(aborted).toBe(true);
    expect(chunks).toBeLessThanOrEqual(65);
    expect(result).toEqual({ exitCode: null });
    expect(last).toContain("64 MiB shell output limit");
    expect(received).toBeLessThanOrEqual(SHELL_OUTPUT_LIMIT_BYTES + 1024);
  });

  it("keeps normal output truncation unchanged below the limit", async () => {
    const { session, workspace } = await open([], allowShell);
    const bash = tool(governedTools(session, workspace), "bash");
    const result = await run(bash, {
      command: `"${node}" -e "for (let i = 1; i <= 3000; i++) console.log('line ' + i)"`,
    });
    const output = text(result);
    expect(output).toContain("line 3000");
    expect(output).toMatch(/\[Showing lines 1001-3000 of 3000\. Full output: /);
    expect(output).not.toContain("shell output limit");
    const fullOutput = (result.details as { fullOutputPath?: string })
      .fullOutputPath;
    if (fullOutput) rmSync(fullOutput, { force: true });
  });

  it("still reports a caller's abort as an abort", async () => {
    const { session, workspace } = await open([], allowShell);
    const operations = governedBashOperations(session, "user-bash");
    const controller = new AbortController();
    const running = operations.exec(
      `"${node}" -e "setTimeout(() => {}, 60000)"`,
      workspace,
      {
        onData: () => {},
        signal: controller.signal,
      },
    );
    setTimeout(() => controller.abort(), 200);
    await expect(running).rejects.toThrow(/aborted/);
  });
});

describe("governed shell output persistence", () => {
  const node = process.execPath.replaceAll("\\", "/");
  // About 200 KB: well past the 50 KB display tail.
  const noisy = `"${node}" -e "for (let i = 0; i < 4000; i++) console.log('line ' + i + ' ' + 'x'.repeat(40))"`;
  const allowShell = {
    userRules: [{ id: "me.shell", action: "shell.execute", effect: "allow" }],
  };
  const tempKeys = ["TMPDIR", "TMP", "TEMP"] as const;
  let saved: Record<string, string | undefined> = {};
  let temp = "";
  // A fresh OS temp directory, so whatever the session leaves there is
  // visible and nothing else is.
  beforeEach(() => {
    temp = realpathSync(mkdtempSync(join(tmpdir(), "piship-tmpdir-")));
    roots.push(temp);
    saved = Object.fromEntries(tempKeys.map((key) => [key, process.env[key]]));
    for (const key of tempKeys) process.env[key] = temp;
  });
  afterEach(() => {
    for (const key of tempKeys)
      if (saved[key] === undefined) delete process.env[key];
      else process.env[key] = saved[key];
  });
  const piBashLogs = () =>
    readdirSync(temp).filter((name) => name.startsWith("pi-bash-"));
  const details = (result: { details?: unknown }) =>
    result.details as {
      fullOutputPath?: string;
      truncation?: { truncated: boolean };
    };

  it("keeps an agent command's full output in the session's own directory and removes it at close", async () => {
    const { session, workspace } = await open([], allowShell);
    const bash = tool(governedTools(session, workspace), "bash");
    const result = await run(bash, { command: noisy });
    const path = details(result).fullOutputPath as string;
    expect(path).toBeDefined();
    expect(dirname(path)).toBe(session.outputStore.dir);
    expect(parse(dirname(path)).base).toMatch(/^piship-out-/);
    expect(dirname(dirname(path))).toBe(temp);
    expect(text(result)).toContain("line 3999 ");
    expect(text(result).endsWith(`Full output: ${path}]`)).toBe(true);
    const saved = readFileSync(path, "utf8");
    expect(saved).toContain("line 0 ");
    expect(saved).toContain("line 3999 ");
    if (process.platform !== "win32") {
      expect(statSync(dirname(path)).mode & 0o777).toBe(0o700);
      expect(statSync(path).mode & 0o777).toBe(0o600);
    }
    // Pi's own unowned file is never written for the agent's tool.
    expect(piBashLogs()).toEqual([]);
    await session.close();
    expect(existsSync(dirname(path))).toBe(false);
    expect(
      readdirSync(temp).filter((name) => name.startsWith("piship-out-")),
    ).toEqual([]);
  });

  async function containsFullDisk(openSink: () => Writable) {
    const uncaught: unknown[] = [];
    const record = (error: unknown) => uncaught.push(error);
    process.on("uncaughtException", record);
    try {
      const { session, workspace } = await open([], allowShell);
      session.outputStore = new SessionOutputStore({ openSink });
      const bash = tool(governedTools(session, workspace), "bash");
      const result = await run(bash, { command: noisy });
      // A late stream error would surface after the result.
      await new Promise((resolve) => setTimeout(resolve, 50));
      expect(uncaught).toEqual([]);
      expect(details(result).truncation?.truncated).toBe(true);
      expect(details(result).fullOutputPath).toBeUndefined();
      expect(text(result)).toContain("line 3999 ");
      expect(text(result)).toMatch(
        /\[Showing lines \d+-4000 of 4000 \(50\.0KB limit\)\. Full output not saved: ENOSPC\]$/,
      );
      // The session goes on: the next command runs normally.
      const next = await run(bash, { command: "echo next-command" });
      expect(text(next).trim()).toBe("next-command");
      expect(piBashLogs()).toEqual([]);
    } finally {
      process.off("uncaughtException", record);
    }
  }

  it("contains ENOSPC from the output file: an intact tail, a note, no crash", async () => {
    await containsFullDisk(
      () =>
        new Writable({
          write(_chunk, _encoding, callback) {
            callback(
              Object.assign(new Error("ENOSPC: no space left on device"), {
                code: "ENOSPC",
              }),
            );
          },
        }),
    );
  });

  // As with a real file stream, the error arrives on a later turn, here only
  // when the output is flushed, after every write has been accepted.
  it("contains ENOSPC that arrives only when the output file is flushed", async () => {
    await containsFullDisk(
      () =>
        new Writable({
          write(_chunk, _encoding, callback) {
            setImmediate(callback);
          },
          final(callback) {
            setImmediate(() =>
              callback(
                Object.assign(new Error("ENOSPC: no space left on device"), {
                  code: "ENOSPC",
                }),
              ),
            );
          },
        }),
    );
  });

  // A real kernel ENOSPC: every write to /dev/full fails with it.
  it.skipIf(process.platform !== "linux" || !existsSync("/dev/full"))(
    "contains a real ENOSPC from /dev/full",
    async () => {
      await containsFullDisk(() => createWriteStream("/dev/full"));
    },
  );

  it("removes the pi-bash logs Pi recorded for this session's ! commands at close", async () => {
    const { session } = await open([], allowShell);
    const shutdown = load(governanceHooks(session)).handlers.get(
      "session_shutdown",
    );
    const mine = join(temp, "pi-bash-0123456789abcdef.log");
    const earlier = join(temp, "pi-bash-fedcba9876543210.log");
    writeFileSync(mine, "mine");
    writeFileSync(earlier, "an earlier session's");
    const entry = (path: string, timestamp: number) => ({
      type: "message",
      message: { role: "bashExecution", fullOutputPath: path, timestamp },
    });
    await shutdown?.(
      { type: "session_shutdown", reason: "quit" },
      {
        sessionManager: {
          getEntries: () => [
            entry(mine, Date.now()),
            entry(earlier, session.outputStore.openedAt - 1),
          ],
        },
      },
    );
    expect(existsSync(mine)).toBe(true);
    await session.close();
    expect(existsSync(mine)).toBe(false);
    expect(existsSync(earlier)).toBe(true);
  });
});

describe("piship-ask-user", () => {
  it("returns approved, denied, chosen, cancelled, and unavailable answers", async () => {
    const { session } = await open();
    const ask = askUserTool(session);
    const answer = async (params: unknown, ctx: ExtensionToolContext) =>
      (await run(ask, params, ctx)).details as { outcome: string };
    expect(await answer({ question: "Ship it?" }, context(true))).toEqual({
      outcome: "approved",
    });
    expect(await answer({ question: "Ship it?" }, context(false))).toEqual({
      outcome: "denied",
    });
    expect(
      await answer({ question: "Which?", options: ["a", "b"] }, context("b")),
    ).toEqual({ outcome: "answered" });
    expect(
      await answer(
        { question: "Which?", options: ["a", "b"] },
        context("cancel"),
      ),
    ).toEqual({ outcome: "cancelled" });
    expect(await answer({ question: "Ship it?" }, context())).toEqual({
      outcome: "unavailable",
    });
  });

  it("waits for an open approval prompt, and closes with its call", async () => {
    const { session, workspace } = await open();
    const ask = askUserTool(session);
    let open_ = 0;
    let maxOpen = 0;
    const signals: (AbortSignal | undefined)[] = [];
    const confirm = async (
      _title: string,
      _message: string,
      options?: { signal?: AbortSignal },
    ) => {
      signals.push(options?.signal);
      open_ += 1;
      maxOpen = Math.max(maxOpen, open_);
      await new Promise((resolve) => setTimeout(resolve, 20));
      open_ -= 1;
      return true;
    };
    const ctx = context(true, confirm);
    const controller = new AbortController();
    // Codemode's Promise.all of a question and a write that asks.
    const [answer] = await Promise.all([
      ask.execute(
        "q",
        { question: "Ship it?" } as never,
        controller.signal,
        undefined,
        ctx,
      ),
      run(
        tool(governedTools(session, workspace), "write"),
        { path: "w.txt", content: "x" },
        ctx,
      ),
      ask.execute(
        "q2",
        { question: "Again?" } as never,
        undefined,
        undefined,
        ctx,
      ),
    ]);
    expect(answer.details).toEqual({ outcome: "approved" });
    expect(maxOpen).toBe(1);
    // Both questions and the write's approvals.
    const shown = signals.length;
    expect(shown).toBeGreaterThanOrEqual(3);
    expect(signals).toContain(controller.signal);
    // A question whose call was aborted while it waited is never shown.
    controller.abort();
    const aborted = await ask.execute(
      "q3",
      { question: "Late?" } as never,
      controller.signal,
      undefined,
      ctx,
    );
    expect(aborted.details).toEqual({ outcome: "cancelled" });
    expect(signals).toHaveLength(shown);
  });
});

describe("runtime block", () => {
  it("refuses every later model request once enforcement failed", async () => {
    const { session } = await open();
    const policy = await modelPolicy(session, undefined);
    expect(() => policy.available?.()).not.toThrow();
    session.blockRuntime(
      "tools",
      "turn_end: the tool could not be re-activated",
    );
    session.blockRuntime("prompt", "a second failure keeps the first error");
    expect(() => policy.available?.()).toThrow(
      expect.objectContaining({
        code: "POLICY_DENIED",
        message: expect.stringContaining("could not be restored"),
      }),
    );
  });
});

describe("piship-workflow", () => {
  it("starts in the configured mode, switches by command, and adds mode prompts", async () => {
    const { session } = await open();
    const workflow = load(
      workflowExtension(session, { buildPrompt: "Company build rules." }),
    );
    expect(session.workflowMode).toBe("plan");
    const handler = workflow.handlers.get("before_agent_start");
    if (!handler) throw new Error("before_agent_start was not registered");
    // A prompt section, never a forced prompt.
    const start = () => {
      const event = {
        systemPrompt: "base",
        systemPromptOptions: { sections: {} as Record<string, string> },
      };
      expect(handler(event, context())).toBeUndefined();
      return event.systemPromptOptions.sections;
    };
    expect(start()).toEqual({ piship_workflow: DEFAULT_PLAN_PROMPT });
    await workflow.commands.get("build")?.handler("", context(true));
    expect(session.workflowMode).toBe("build");
    expect(start()).toEqual({ piship_workflow: "Company build rules." });
    await workflow.commands.get("plan")?.handler("", context(true));
    expect(session.workflowMode).toBe("plan");
  });

  it("records the parent's current mode for the subagent children it starts", async () => {
    const { session } = await open();
    const env: NodeJS.ProcessEnv = {};
    const state = session.options.stateDir;
    const record = { session: session.sessionId, workspace: tmpdir() };
    publishSubagentOwner(state, record, env);
    const workflow = load(workflowExtension(session, {}));
    const childMode = () =>
      authenticateSubagentChild(state, { ...env }).workflowMode;
    expect(childMode()).toBe("plan");
    await workflow.commands.get("build")?.handler("", context(true));
    expect(childMode()).toBe("build");
    await workflow.commands.get("plan")?.handler("", context(true));
    expect(childMode()).toBe("plan");
  });

  it("starts a subagent child in its parent's mode, never wider, else the default", () => {
    const child = (workflowMode?: "plan" | "build") =>
      ({
        workflowMode: null,
        sessionId: "child",
        options: {
          stateDir: tmpdir(),
          subagent: {
            parentSession: "parent",
            ...(workflowMode ? { workflowMode } : {}),
          },
        },
      }) as unknown as GovernanceSession;
    const start = (
      parent: "plan" | "build" | undefined,
      defaultMode: string,
    ) => {
      const gov = child(parent);
      workflowExtension(gov, { defaultMode });
      return gov.workflowMode;
    };
    // A child of a Build parent can write, as the parent can.
    expect(start("build", "plan")).toBe("build");
    // A Plan parent keeps its child in Plan even where the default is Build.
    expect(start("plan", "build")).toBe("plan");
    // No recorded mode: the distribution default, as before.
    expect(start(undefined, "plan")).toBe("plan");
    expect(start(undefined, "build")).toBe("build");
  });
});

describe("Streamable HTTP MCP urls", () => {
  const mcp = (required: boolean) => [
    "variables: [UNIT_MCP_URL]",
    "mcp:",
    "  mode: allowlist",
    "  servers:",
    "    tickets:",
    "      transport: streamable-http",
    `      url: \${UNIT_MCP_URL}`,
    `      required: ${required}`,
  ];
  const allowStart =
    "    - { id: tickets, action: mcp.server.start, resource: tickets, effect: allow }";
  const env =
    (vars: Record<string, string>) => (key: string, template: string) =>
      resolveTemplate(key, template, ["UNIT_MCP_URL"], vars);

  it("resolves the url from the launch environment before connecting", async () => {
    const requested: string[] = [];
    const fetch = (async (url: string | URL) => {
      requested.push(String(url));
      throw new Error("connection refused");
    }) as unknown as ManagedFetch;
    const { session } = await open([allowStart, ...mcp(false)], {
      fetch,
      resolveTemplate: env({ UNIT_MCP_URL: "https://mcp.unit.example/rpc" }),
    });
    expect(requested[0]).toBe("https://mcp.unit.example/rpc");
    expect(session.mcpReports).toEqual([
      expect.objectContaining({ id: "tickets", state: "failed" }),
    ]);
    expect(session.mcpReports[0]?.reason).not.toContain("${");
  });

  it("reports an unset variable: a failed optional server, an unavailable required one", async () => {
    const fetch = (async () => {
      throw new Error("must not connect");
    }) as unknown as ManagedFetch;
    const { session } = await open([allowStart, ...mcp(false)], {
      fetch,
      resolveTemplate: env({}),
    });
    expect(session.mcpReports).toEqual([
      expect.objectContaining({
        id: "tickets",
        state: "failed",
        reason: expect.stringContaining(
          "Runtime variable UNIT_MCP_URL for mcp.servers.tickets.url is not set",
        ),
      }),
    ]);
    // The session says so once, with the cause and where to look.
    const notices: string[] = [];
    session.attachNotices((message) => notices.push(message));
    expect(notices).toHaveLength(1);
    expect(notices[0]).toMatch(
      /^MCP server tickets did not start \(.*UNIT_MCP_URL.*\), so its tools are unavailable\. Run unit doctor for details\.$/,
    );
    await expect(
      open([allowStart, ...mcp(true)], { fetch, resolveTemplate: env({}) }),
    ).rejects.toMatchObject({
      code: "CONFIG_UNAVAILABLE",
      message: expect.stringContaining("UNIT_MCP_URL"),
    });
  });
});

describe("failedServerNotices", () => {
  const report = (
    id: string,
    state: "healthy" | "failed" | "denied",
    required: boolean,
    reason?: string,
  ) =>
    ({
      id,
      state,
      required,
      transport: "stdio",
      tools: [],
      ...(reason ? { reason } : {}),
    }) as const;

  it("names each failed optional server once and skips the rest", () => {
    expect(
      failedServerNotices(
        [
          report("a", "failed", false, "spawn  ENOENT\nnope"),
          report("b", "failed", true, "required"),
          report("c", "denied", false, "policy"),
          report("d", "healthy", false),
          report("e", "failed", false),
        ],
        "unit",
      ),
    ).toEqual([
      "MCP server a did not start (spawn ENOENT nope), so its tools are unavailable. Run unit doctor for details.",
      "MCP server e did not start (it did not start), so its tools are unavailable. Run unit doctor for details.",
    ]);
  });
});

describe("MCP server trust class", () => {
  const fetch = (async () => {
    throw new Error("connection refused");
  }) as unknown as ManagedFetch;
  const manifest = (denied: "company" | "user", required = false) => [
    // Continues POLICY's defaults list, then the policy mapping.
    "    - { id: start, action: mcp.server.start, resource: tickets, effect: allow }",
    `  resourceTrust: { ${denied}: deny }`,
    "audit:",
    "  enabled: true",
    "  sinks:",
    "    - { id: local, type: file, required: false }",
    "mcp:",
    "  mode: allowlist",
    "  servers:",
    "    tickets:",
    "      transport: streamable-http",
    "      url: https://mcp.unit.example/rpc",
    `      required: ${required}`,
  ];

  it.each([
    ["managed", undefined, "company"],
    ["personal", undefined, "user"],
    ["managed", "user", "user"],
    ["managed", "company", "company"],
    ["personal", "company", "company"],
    ["personal", "user", "user"],
  ] as const)(
    "%s mode, class %s: resource trust for %s decides the start",
    async (mode, mcpClass, effective) => {
      const other = effective === "company" ? "user" : "company";
      const classOption = mcpClass ? { mcpClass } : {};
      const denied = await open(manifest(effective), {
        fetch,
        mode,
        ...classOption,
      });
      expect(denied.session.mcpReports).toEqual([
        expect.objectContaining({
          id: "tickets",
          state: "denied",
          reason: `Resource trust denies class ${effective}`,
        }),
      ]);
      await denied.session.close();
      expect(
        readFileSync(join(denied.root, "state", "logs", "audit.jsonl"), "utf8"),
      ).toMatch(
        new RegExp(
          `"event":"mcp\\.server\\.start"[^\\n]*"decision":"denied"[^\\n]*"class":"${effective}"`,
        ),
      );
      // Denying the other class leaves the server to policy; it then starts
      // (and fails to connect, as nothing listens).
      const allowed = await open(manifest(other), {
        fetch,
        mode,
        ...classOption,
      });
      expect(allowed.session.mcpReports).toEqual([
        expect.objectContaining({ id: "tickets", state: "failed" }),
      ]);
    },
  );

  it("fails the launch when a required server's class is denied", async () => {
    await expect(
      open(manifest("company", true), {
        fetch,
        mode: "managed",
      }),
    ).rejects.toMatchObject({
      code: "MCP_DENIED",
      message: expect.stringContaining("Required MCP server tickets"),
    });
  });
});

describe("capability provider loading", () => {
  const PROVIDER = [
    "capabilities:",
    "  workflow:",
    "    enabled: true",
    "    provider:",
    "      id: company/flow",
    "      version: 1.0.0",
    "      implements: [piship.capability/workflow/v1]",
    "      path: ./providers/flow",
  ];
  // The lock reads the source tree; the launch verifies the installed payload.
  const files = {
    "providers/flow/index.ts": "export default () => {};\n",
    "resources/providers/flow/index.ts": "export default () => {};\n",
  };
  const allow = (action: string, resource: string) =>
    `    - { id: allow-${action.replace(".", "-")}, action: ${action}, resource: "${resource}", effect: allow }`;

  it("loads a trusted provider only when policy allows provider.load and extension.load", async () => {
    const { session } = await open(
      [
        allow("provider.load", "company/flow"),
        allow("extension.load", "company:./providers/flow"),
        ...PROVIDER,
      ],
      { files },
    );
    expect(session.loader.extensions).toEqual([
      expect.stringMatching(/providers[\\/]flow$/),
    ]);
    expect(session.effective("workflow")).toBe(true);
  });

  it.each([
    [[] as string[], "provider.load"],
    [[allow("provider.load", "company/flow")], "extension.load"],
  ])("skips the provider when policy denies %j", async (rules, action) => {
    const { session } = await open([...rules, ...PROVIDER], { files });
    expect(session.loader.extensions).toEqual([]);
    expect(session.effective("workflow")).toBe(false);
    expect(session.resources).toContainEqual(
      expect.objectContaining({
        kind: "providers",
        path: "company/flow",
        loaded: false,
        reason: `policy builtin:default (${action})`,
      }),
    );
    // A policy refusal is a matter of `enabled`, not of health; the static
    // inspection behind `capabilities` agrees with the running session.
    const inspection = await inspectGovernance(session.options);
    for (const states of [session.capabilities, inspection.capabilities])
      expect(
        states.find((state) => state.name === "workflow")?.axes,
      ).toMatchObject({
        enabled: {
          value: "no",
          reason: expect.stringContaining(`policy builtin:default (${action})`),
        },
        healthy: { value: "n/a" },
        effective: { value: "no" },
      });
  });

  it("counts a provider whose installed files do not match the lock as a load failure", async () => {
    const { session } = await open(
      [
        allow("provider.load", "company/flow"),
        allow("extension.load", "company:./providers/flow"),
        ...PROVIDER,
      ],
      {
        files: {
          ...files,
          "resources/providers/flow/index.ts": "export default () => 1;\n",
        },
      },
    );
    expect(session.effective("workflow")).toBe(false);
    expect(session.metrics.snapshot().providerLoadFailures).toEqual({
      INTEGRITY_FAILED: 1,
    });
  });

  it("does not count a policy refusal as a load failure", async () => {
    const { session } = await open(PROVIDER, { files });
    expect(session.effective("workflow")).toBe(false);
    expect(session.metrics.snapshot().providerLoadFailures).toBeUndefined();
  });
});

describe("launch metrics", () => {
  it("records into the metrics the launch passes and counts a tampered certified resource", async () => {
    const skill = "---\nname: cite\ndescription: Cite sources.\n---\nCite.\n";
    const integrity = treeDigest([
      {
        path: "SKILL.md",
        sha256: createHash("sha256").update(skill).digest("hex"),
      },
    ]);
    const stateDir = mkdtempSync(join(tmpdir(), "piship-metrics-"));
    roots.push(stateDir);
    const metrics = new LocalMetrics(stateDir);
    await expect(
      open(
        [
          "resources:",
          "  skills:",
          "    certified:",
          "      - path: ./vendor/cite",
          "        id: cite",
          "        version: 1.0.0",
          "        source: https://example.org/cite",
          `        integrity: ${integrity}`,
          "        license: MIT",
          '        pi: ["1.11.0"]',
        ],
        {
          files: {
            "vendor/cite/SKILL.md": skill,
            "resources/vendor/cite/SKILL.md": `${skill}tampered\n`,
          },
          metrics,
        },
      ),
    ).rejects.toMatchObject({ code: "INTEGRITY_FAILED" });
    const snapshot = metrics.snapshot();
    expect(snapshot.resourceLoadFailures).toEqual({ INTEGRITY_FAILED: 1 });
    expect(snapshot.startupFailures).toEqual({ INTEGRITY_FAILED: 1 });
    expect(snapshot.sandbox).toBeDefined();
  });
});
