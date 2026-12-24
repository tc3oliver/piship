// The policy engine: layered rule precedence, enforcement planes, and rule
// list parsing for user, project, and adapter rule files.

import { realpathSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import {
  type EnforcementPlane,
  normalizePolicyAction,
  PiShipError,
  POLICY_ACTIONS,
  type PolicyAction,
  type PolicyDecision,
  type PolicyEffect,
  type PolicyLayer,
  type PolicyRequest,
  redact,
} from "@piship/contracts";
import {
  type PolicyConfig,
  type PolicyRule,
  ruleWarnings,
} from "@piship/schema";
import {
  expandPathTokens,
  matchAction,
  matchGlob,
  normalizePathResource,
  normalizeTokenContext,
  type PathTokenContext,
  resolvedPathPattern,
} from "./glob.js";
import { seamPlane } from "./seams.js";
import {
  chainSegments,
  grantCommandWords,
  wrappedCommand,
} from "./shell-words.js";

/** Which planes an active OS sandbox adapter enforces. */
export interface PolicyContainment {
  readonly filesystem: boolean;
  readonly network: boolean;
  readonly shell: boolean;
  /**
   * Pi runs offline (`PI_OFFLINE=1`, which every managed launch sets), so
   * Pi's own uploads such as `/bug` are closed. Absent means online.
   */
  readonly piOffline?: boolean;
}

export interface PolicyContext extends PathTokenContext {
  readonly containment: PolicyContainment;
}

export const NO_CONTAINMENT: PolicyContainment = {
  filesystem: false,
  network: false,
  shell: false,
};

/**
 * The plane that enforces `action` under the active containment, from the
 * runtime seam table (`RUNTIME_SEAMS`). An action with no seam and no
 * containment carries `audit-only` here; `decisionStatus` reports it as
 * `unsupported`.
 */
export function enforcementPlane(
  action: PolicyAction,
  containment: PolicyContainment,
  resource?: string,
): EnforcementPlane {
  return seamPlane(action, containment, resource) ?? "audit-only";
}

const STRICTNESS: Readonly<Record<PolicyEffect, number>> = {
  allow: 0,
  ask: 1,
  deny: 2,
};

export function strictest(
  ...effects: readonly (PolicyEffect | undefined)[]
): PolicyEffect {
  let result: PolicyEffect = "allow";
  for (const effect of effects)
    if (effect && STRICTNESS[effect] > STRICTNESS[result]) result = effect;
  return result;
}

const PLATFORM = process.platform === "win32" ? "win32" : "posix";
/**
 * macOS and Windows filesystems fold case by default: `~/.ZSHENV` is the file
 * zsh reads as `~/.zshenv`. A path that exists is normalized to its stored
 * case, but a missing one keeps the case it was written in.
 */
const FOLDS_CASE =
  process.platform === "darwin" || process.platform === "win32";

/** Characters that chain, substitute, redirect, or group POSIX commands. */
const POSIX_SHELL_METACHARACTERS = /[;&|$`<>()\r\n]/g;
/** cmd.exe also expands `%` and uses `^` to escape the next character. */
const WINDOWS_SHELL_METACHARACTERS = /[;&|$`<>()\r\n^%]/g;

/**
 * True when `command` uses a shell metacharacter that `pattern` does not
 * spell out. An allow or ask rule such as `git *` is a prefix hint, not
 * containment, so it must not cover `git status; rm -rf ~`. The bare `**`
 * pattern means every command and is exempt.
 */
export function chainsBeyondPattern(
  pattern: string,
  command: string,
  platform: "posix" | "win32" = process.platform === "win32"
    ? "win32"
    : "posix",
  loose = false,
): boolean {
  if (pattern === "**") return false;
  // Quoted metacharacters and `2>&1` are data: one plain command is no chain.
  if (chainSegments(command, platform, loose)?.length === 1) return false;
  const metacharacters =
    platform === "win32"
      ? WINDOWS_SHELL_METACHARACTERS
      : POSIX_SHELL_METACHARACTERS;
  for (const [char] of command.matchAll(metacharacters))
    if (!pattern.includes(char)) return true;
  return false;
}

/** Variables that only tune output or locale: the only ones a rule may see past. */
const HARMLESS_ASSIGNMENT =
  /^(?:CI|NODE_ENV|FORCE_COLOR|NO_COLOR|TERM|TZ|LANG|LC_\w+|DEBUG|RUST_BACKTRACE|RUST_LOG|PYTHONUNBUFFERED|PYTHONDONTWRITEBYTECODE)$/;
// Bash and zsh end a word at a space or tab only: a Unicode space is part of it.
const ASSIGNMENT =
  /^([A-Za-z_]\w*)=(?:"[^"]*"|'[^']*'|[^ \t\n"'\\]*)[ \t]+(?=[^ \t\n])/;
// Deny and ask rules also split at a Unicode space: that only refuses more.
const LOOSE_ASSIGNMENT =
  /^([A-Za-z_]\w*)=(?:"[^"]*"|'[^']*'|[^\s"'\\]*)\s+(?=\S)/;

/** Whether `target` (relative to `root`) really lands inside `root`, links followed. */
function insideWorkspace(root: string, target: string): boolean {
  if (process.env.CDPATH) return false;
  let path = resolve(root, target);
  for (;;) {
    try {
      const real = realpathSync(path);
      const base = realpathSync(root);
      const rel = relative(base, real);
      return (
        rel === "" ||
        (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel))
      );
    } catch {
      const parent = dirname(path);
      if (parent === path) return false;
      path = parent;
    }
  }
}

/**
 * The commands a rule judges one by one: a chain's segments with leading
 * `NAME=value` prefixes removed (only harmless ones), a shell wrapper around
 * one plain command unwrapped, and a `cd` into the workspace dropped. Undefined when the command is not made
 * of plain commands, so only the whole text is judged. `loose` splits the
 * way deny and ask rules see a command.
 */
function ruleSegments(
  command: string,
  workspaceRoot: string,
  platform: "posix" | "win32",
  loose = false,
): string[] | undefined {
  const segments = chainSegments(command, platform, loose);
  if (!segments) return undefined;
  const kept: string[] = [];
  for (let segment of segments) {
    for (;;) {
      if (platform !== "posix") break;
      const match = (loose ? LOOSE_ASSIGNMENT : ASSIGNMENT).exec(segment);
      if (match && HARMLESS_ASSIGNMENT.test(match[1] as string)) {
        segment = segment.slice(match[0].length);
        continue;
      }
      // `bash -c 'npm test'` is judged as `npm test`.
      const words = grantCommandWords(segment, platform);
      const inner = words && wrappedCommand(words, loose);
      if (inner === undefined) break;
      segment = inner;
    }
    const cd = (
      loose
        ? /^cd\s+(?:"([^"$`\\]+)"|'([^']+)'|([^\s"'$`\\~*?[{-][^\s"'$`\\*?[{]*))$/
        : /^cd[ \t]+(?:"([^"$`\\]+)"|'([^']+)'|([^\s"'$`\\~*?[{-][^\s"'$`\\*?[{]*))$/
    ).exec(segment);
    const target = cd?.[1] ?? cd?.[2] ?? cd?.[3];
    if (target !== undefined && insideWorkspace(workspaceRoot, target))
      continue;
    kept.push(segment);
  }
  return kept.length ? kept : undefined;
}

/**
 * Commands that run the rest of their words as a command, with the letters
 * of their short options that take a value. Deny and ask rules also judge the
 * command they run; allow rules never do.
 */
const TRANSPARENT_PREFIXES: Readonly<Record<string, string>> = {
  sudo: "ugCDhprtTU",
  doas: "uCa",
  env: "uCP",
  nice: "n",
  nohup: "",
  time: "of",
  command: "",
  exec: "a",
};
/** Shell keywords and grouping that precede a command (`{ rm -rf /; }`). */
const COMMAND_KEYWORDS = new Set([
  "{",
  "!",
  "if",
  "then",
  "else",
  "elif",
  "do",
  "while",
  "until",
  "coproc",
]);
const LONG_OPTIONS_WITH_VALUE = new Set([
  "--user",
  "--group",
  "--other-user",
  "--chdir",
  "--host",
  "--prompt",
  "--role",
  "--type",
  "--close-from",
  "--command-timeout",
  "--unset",
  "--adjustment",
  "--output",
  "--format",
]);
const FIRST_WORD = /^(\S+)\s+(?=\S)/;

/**
 * `command` (POSIX) with its leading `NAME=value` assignments and transparent
 * prefixes removed: `sudo -u root env A=1 nice rm -rf /` is `rm -rf /`.
 * Undefined when nothing was removed or the prefix runs no command
 * (`command -v rm`).
 */
function unprefixedCommand(command: string): string | undefined {
  let rest = command.trimStart();
  let changed = false;
  for (;;) {
    const assignment = LOOSE_ASSIGNMENT.exec(rest);
    if (assignment) {
      rest = rest.slice(assignment[0].length);
      changed = true;
      continue;
    }
    const head = FIRST_WORD.exec(rest);
    const name = head?.[1]?.split("/").pop() ?? "";
    const valued = Object.hasOwn(TRANSPARENT_PREFIXES, name)
      ? TRANSPARENT_PREFIXES[name]
      : COMMAND_KEYWORDS.has(name)
        ? ""
        : undefined;
    if (!head || valued === undefined) break;
    rest = rest.slice(head[0].length);
    for (;;) {
      const option = FIRST_WORD.exec(rest);
      const flag = option?.[1];
      if (!option || !flag?.startsWith("-")) break;
      rest = rest.slice(option[0].length);
      if (flag === "--") break;
      if (name === "command" && /[vV]/.test(flag)) return undefined;
      // `env -S` splits one quoted word into a command: judge it as written.
      if (name === "env" && /^--split-string(=|$)/.test(flag)) return undefined;
      let takesValue = flag.startsWith("--")
        ? LONG_OPTIONS_WITH_VALUE.has(flag)
        : false;
      // In a group (`-Eu root`, `-uroot`) a value letter takes the rest of
      // the word, or the next word when it ends the group.
      if (!flag.startsWith("--") && !/^-\d+$/.test(flag))
        for (let index = 1; index < flag.length; index++) {
          if (name === "env" && flag[index] === "S") return undefined;
          if (valued.includes(flag[index] as string)) {
            takesValue = index === flag.length - 1;
            break;
          }
        }
      if (takesValue) {
        const value = FIRST_WORD.exec(rest);
        if (!value) return undefined;
        rest = rest.slice(value[0].length);
      }
    }
    changed = true;
  }
  return changed ? rest : undefined;
}

/**
 * A rule with a former action name (`model.use`) under its current name.
 * Rules from a lock written before the rename still match the action the
 * runtime evaluates.
 */
function normalizeRuleAction(rule: PolicyRule): PolicyRule {
  const action = normalizePolicyAction(rule.action);
  return action === rule.action
    ? rule
    : { ...rule, action: action as PolicyRule["action"] };
}

export function isPathAction(action: string): boolean {
  return action === "filesystem.read" || action === "filesystem.write";
}

// ------------------------------------------------------------ rule parsing

export interface PolicyDiagnostic {
  readonly level: "warning" | "error";
  readonly source: string;
  readonly ruleId?: string;
  readonly message: string;
}

export interface ParsedRuleList {
  readonly rules: readonly PolicyRule[];
  /** Rules that were dropped (for example an `allow` in a narrowing-only list). */
  readonly ignored: readonly IgnoredRule[];
  readonly diagnostics: readonly PolicyDiagnostic[];
}

export interface IgnoredRule {
  readonly source: string;
  readonly layer: PolicyLayer;
  readonly rule: PolicyRule;
  readonly why: string;
}

// Mirrors the manifest rule grammar of @piship/schema.
const RULE_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const RULE_KEYS = new Set(["id", "action", "resource", "effect", "reason"]);
const EFFECTS: readonly string[] = ["allow", "ask", "deny"];
const ACTION_PREFIXES: ReadonlySet<string> = new Set(
  POLICY_ACTIONS.flatMap((action) => {
    const parts = action.split(".");
    return parts
      .slice(1)
      .map((_part, index) => parts.slice(0, index + 1).join("."));
  }),
);
// biome-ignore lint/suspicious/noControlCharactersInRegex: rejecting them is the point
const CONTROL = /[\u0000-\u001f\u007f]/;
const RUNTIME_REFERENCE = /\$\{/;

function isActionPattern(value: string): boolean {
  if (value === "*") return true;
  if ((POLICY_ACTIONS as readonly string[]).includes(value)) return true;
  return value.endsWith(".*") && ACTION_PREFIXES.has(value.slice(0, -2));
}

function invalid(source: string, path: string, message: string): PiShipError {
  return new PiShipError(
    "CONFIG_INVALID",
    `Invalid policy rules in ${source} at ${path}: ${message}`,
    { component: "policy" },
  );
}

function plainText(
  value: unknown,
  source: string,
  path: string,
  max: number,
): string {
  if (typeof value !== "string" || value.trim() === "")
    throw invalid(source, path, "expected a non-empty string");
  if (RUNTIME_REFERENCE.test(value))
    throw invalid(source, path, "runtime references are not allowed");
  if (CONTROL.test(value))
    throw invalid(source, path, "control characters are not allowed");
  if (value.length > max)
    throw invalid(source, path, `use at most ${max} characters`);
  return value;
}

function parseRule(value: unknown, source: string, path: string): PolicyRule {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw invalid(source, path, "a rule must be an object");
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record))
    if (!RULE_KEYS.has(key))
      throw invalid(source, `${path}.${key}`, "unknown field");
  const id = plainText(record.id, source, `${path}.id`, 128);
  if (!RULE_ID.test(id))
    throw invalid(
      source,
      `${path}.id`,
      "rule ids use lowercase letters, digits, and . _ - (at most 128)",
    );
  const { effect } = record;
  // A former action name (`model.use`) is read as its current name, so a
  // rule file written for an older release keeps applying; it is never
  // rewritten on disk.
  const action =
    typeof record.action === "string"
      ? normalizePolicyAction(record.action)
      : record.action;
  if (typeof action !== "string" || !isActionPattern(action))
    throw invalid(
      source,
      `${path}.action`,
      `action must be one of ${POLICY_ACTIONS.join(", ")}, a known <prefix>.*, or *`,
    );
  const resource =
    record.resource === undefined
      ? "**"
      : plainText(record.resource, source, `${path}.resource`, 1024);
  if (typeof effect !== "string" || !EFFECTS.includes(effect))
    throw invalid(
      source,
      `${path}.effect`,
      "effect must be allow, ask, or deny",
    );
  return {
    id,
    action: action as PolicyRule["action"],
    resource,
    effect: effect as PolicyEffect,
    ...(record.reason === undefined
      ? {}
      : { reason: plainText(record.reason, source, `${path}.reason`, 240) }),
  };
}

/**
 * Validate a JSON rule list: either an array of rules or `{ "rules": [...] }`.
 * Malformed input throws CONFIG_INVALID. With `narrowingOnly`, `allow` rules
 * are dropped and reported, because a narrowing layer never grants anything.
 */
export function parseRuleList(
  value: unknown,
  source: string,
  options: { readonly narrowingOnly: boolean; readonly layer?: PolicyLayer },
): ParsedRuleList {
  let list: unknown = value;
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record))
      if (key !== "rules") throw invalid(source, key, "unknown field");
    list = record.rules ?? [];
  }
  if (!Array.isArray(list))
    throw invalid(source, "rules", "rules must be an array");
  const layer =
    options.layer ??
    (options.narrowingOnly ? "team-project" : "user-preference");
  const rules: PolicyRule[] = [];
  const ignored: IgnoredRule[] = [];
  const diagnostics: PolicyDiagnostic[] = [];
  const seen = new Set<string>();
  list.forEach((item, index) => {
    const rule = parseRule(item, source, `rules[${index}]`);
    if (seen.has(rule.id))
      throw invalid(
        source,
        `rules[${index}].id`,
        `duplicate rule id ${rule.id}`,
      );
    seen.add(rule.id);
    if (options.narrowingOnly && rule.effect === "allow") {
      const why = `${source} is narrowing only; allow rules are ignored`;
      ignored.push({ source, layer, rule, why });
      diagnostics.push({
        level: "warning",
        source,
        ruleId: rule.id,
        message: `Ignored allow rule ${rule.id} (${why})`,
      });
      return;
    }
    rules.push(rule);
    // No ruleId: a rule that never matches widens nothing, so it is not a
    // policy violation.
    for (const message of ruleWarnings(normalizeRuleAction(rule)))
      diagnostics.push({ level: "warning", source, message });
  });
  return { rules, ignored, diagnostics };
}

// ------------------------------------------------------------------ engine

export interface PolicyEngineInput {
  readonly policy: PolicyConfig;
  /** Rules from the policy adapter (team layer, narrowing only). */
  readonly teamRules?: readonly PolicyRule[];
  /** Rules from the project restriction file (team layer, narrowing only). */
  readonly projectRules?: readonly PolicyRule[];
  /** Rules from the user's `config/policy.json` (lowest precedence). */
  readonly userRules?: readonly PolicyRule[];
  /**
   * How user rules combine with the distribution. `replace-default` (the
   * default; personal mode, where the local owner owns the policy) lets a
   * matching user rule take the place of the matching distribution default.
   * `narrowing` (managed mode) treats user rules like team and project rules:
   * `allow` rules are ignored and reported, and the rest can only tighten.
   */
  readonly userRuleMode?: "replace-default" | "narrowing";
  /**
   * Problems reading the rule inputs (such as a project restriction file
   * that could not be read), reported first among the engine's diagnostics.
   */
  readonly diagnostics?: readonly PolicyDiagnostic[];
  readonly context: PolicyContext;
}

interface LayerRule {
  readonly rule: PolicyRule;
  readonly layer: PolicyLayer;
  readonly source: string;
  /** Resource pattern with path tokens expanded, for filesystem actions. */
  readonly pathPattern: string;
  /**
   * A deny or ask pattern's literal prefix symlink-resolved, matched besides
   * `pathPattern`. Never for an allow: a link the workspace plants
   * (`vendor -> ~`) would widen it.
   */
  readonly resolvedPathPattern?: string;
}

export interface RuleMatch {
  readonly layer: PolicyLayer;
  readonly source: string;
  readonly ruleId: string;
  readonly effect: PolicyEffect;
  readonly resource: string;
  readonly reason?: string;
  /** True for the first match of its layer, the one that counts. */
  readonly first: boolean;
  /** A distribution default a matching user rule replaces, so it decides nothing. */
  readonly replaced?: true;
}

export interface PolicyExplanation {
  readonly decision: PolicyDecision;
  /** The resource as matched (filesystem paths are normalized). */
  readonly resource: string;
  readonly matches: readonly RuleMatch[];
  /** Rules that match but are off because the sandbox does not contain them. */
  readonly inactive: readonly RuleMatch[];
  readonly ignored: readonly (IgnoredRule & { readonly matches: boolean })[];
  readonly diagnostics: readonly PolicyDiagnostic[];
}

export const BUILTIN_DEFAULT_RULE = "builtin:default";
export const BUILTIN_UNKNOWN_ACTION_RULE = "builtin:unknown-action";
/** Asks for a command too large to check piece by piece. */
export const BUILTIN_SHELL_LIMIT_RULE = "builtin:shell-limit";
const MAX_FRAGMENTS = 4096;
/** Where a command that cannot be split may start another command. */
const FRAGMENT_CUT = /[;&|()`<>\r\n]/;

const isUserFirst = (match: RuleMatch) =>
  match.layer === "user-preference" && match.first;

export class PolicyEngine {
  readonly id: string;
  readonly context: PolicyContext;
  readonly diagnostics: readonly PolicyDiagnostic[];
  readonly #policy: PolicyConfig;
  readonly #layers: Readonly<Record<PolicyLayer, readonly LayerRule[]>>;
  readonly #ignored: readonly IgnoredRule[];
  readonly #userNarrowing: boolean;

  constructor(input: PolicyEngineInput) {
    this.#policy = input.policy;
    this.id = `${input.policy.id}@${input.policy.version}`;
    this.context = {
      ...normalizeTokenContext(input.context),
      containment: { ...input.context.containment },
    };
    const diagnostics: PolicyDiagnostic[] = [...(input.diagnostics ?? [])];
    const ignored: IgnoredRule[] = [];
    const wrap = (
      rules: readonly PolicyRule[],
      layer: PolicyLayer,
      source: string,
    ): LayerRule[] =>
      rules.map((rule) => {
        const pathPattern = expandPathTokens(rule.resource, this.context);
        const resolved =
          rule.effect === "allow"
            ? undefined
            : resolvedPathPattern(pathPattern, this.context);
        return {
          rule: normalizeRuleAction(rule),
          layer,
          source,
          pathPattern,
          ...(resolved === undefined ? {} : { resolvedPathPattern: resolved }),
        };
      });
    const narrowing = (
      rules: readonly PolicyRule[],
      source: string,
      layer: PolicyLayer = "team-project",
    ): LayerRule[] => {
      const kept: PolicyRule[] = [];
      for (const rule of rules) {
        if (rule.effect !== "allow") {
          kept.push(rule);
          continue;
        }
        const why =
          layer === "user-preference"
            ? `${source} rules are narrowing only in managed mode; allow is ignored`
            : `${source} rules are narrowing only; allow is ignored`;
        ignored.push({ source, layer, rule, why });
        diagnostics.push({
          level: "warning",
          source,
          ruleId: rule.id,
          message: `Ignored allow rule ${rule.id} (${why})`,
        });
      }
      return wrap(kept, layer, source);
    };
    this.#userNarrowing = input.userRuleMode === "narrowing";
    this.#layers = {
      "distribution-enforced": wrap(
        input.policy.enforced,
        "distribution-enforced",
        "enforced",
      ),
      "team-project": [
        ...narrowing(input.teamRules ?? [], "team"),
        ...narrowing(input.projectRules ?? [], "project"),
      ],
      "distribution-default": wrap(
        input.policy.defaults,
        "distribution-default",
        "defaults",
      ),
      "user-preference": this.#userNarrowing
        ? narrowing(input.userRules ?? [], "user", "user-preference")
        : wrap(input.userRules ?? [], "user-preference", "user"),
    };
    this.#ignored = ignored;
    this.diagnostics = diagnostics;
  }

  /** The resource as rules see it: filesystem paths are normalized. */
  normalizeResource(request: PolicyRequest): string {
    return isPathAction(request.action)
      ? normalizePathResource(request.resource, this.context)
      : request.resource;
  }

  /**
   * Whether `entry` covers `resource`. `widened` (the default) also lets a
   * deny or ask match in another case where the filesystem folds case, and at
   * the real location of its literal prefix; `#firstMatch` uses those forms
   * only to tighten.
   */
  #matches(
    entry: LayerRule,
    action: string,
    resource: string,
    widened = true,
  ): boolean {
    // A pack's contained rule stands in for a prompt only where the sandbox
    // contains the command or the path; without it the next rule decides.
    if (
      entry.rule.contained &&
      !(isPathAction(action)
        ? this.context.containment.filesystem
        : this.context.containment.shell)
    )
      return false;
    if (!matchAction(entry.rule.action, action)) return false;
    const pattern = isPathAction(action)
      ? entry.pathPattern
      : entry.rule.resource;
    // Deny rules still match chained commands: the strictest rule wins.
    if (
      action === "shell.execute" &&
      entry.rule.effect !== "deny" &&
      chainsBeyondPattern(
        pattern,
        resource,
        undefined,
        entry.rule.effect === "ask",
      )
    )
      return false;
    if (action === "git.push") {
      // Only rules written for pushes apply: a rule for every action (`*`)
      // already decides the command through shell.execute.
      if (entry.rule.action === "*") return false;
      // A target the command does not name (`*`) could be any branch, so
      // every deny and ask covers it; an allow covers only what it spells.
      if (entry.rule.effect !== "allow" && resource.includes("*")) return true;
    }
    // A deny or ask also covers its path in any case where the filesystem
    // folds case; an allow never widens that way.
    const fold =
      widened &&
      FOLDS_CASE &&
      isPathAction(action) &&
      entry.rule.effect !== "allow";
    // A deny or ask also matches the real location its literal prefix names
    // (`/etc/**` is `/private/etc/**` on macOS), as a requested path does.
    return (
      matchGlob(pattern, resource, fold) ||
      (widened &&
        isPathAction(action) &&
        entry.resolvedPathPattern !== undefined &&
        matchGlob(entry.resolvedPathPattern, resource, fold))
    );
  }

  /**
   * The rule of `layer` that counts: the first that matches; with `source`,
   * the first of that source's rules only. Team and project rules share a
   * layer but are matched separately, so a team `ask` never hides a project
   * `deny`. A rule matched only through a widened form (another case, a
   * resolved link) never shadows a stricter rule that matches as written:
   * the first of each kind is found and the stricter counts, so widening can
   * only tighten (`ask ~/library/**` ahead of `deny ~/Library/Keychains/**`,
   * or an `ask` reached through a link the workspace planted).
   */
  #firstMatch(
    layer: PolicyLayer,
    action: string,
    resource: string,
    source?: string,
  ): LayerRule | undefined {
    const entries = this.#layers[layer].filter(
      (entry) => source === undefined || entry.source === source,
    );
    const exact = entries.find((entry) =>
      this.#matches(entry, action, resource, false),
    );
    const widened = entries.find((entry) =>
      this.#matches(entry, action, resource),
    );
    if (!exact || !widened) return exact ?? widened;
    return STRICTNESS[widened.rule.effect] > STRICTNESS[exact.rule.effect]
      ? widened
      : exact;
  }

  /**
   * The first `ask` rule of a narrowing layer that covers `resource` only
   * because the command chains past its pattern (`git push**` against
   * `git push origin main; true`). First-match skips such a rule, as it skips
   * an allow, so the chained command could fall through to a weaker rule or
   * to a distribution default that auto mode approves. An explicit ask from
   * `policy.enforced`, the team, the project, or the managed user's own rules
   * still applies to it, as a deny does: the extra match can only add an ask
   * to the strictest-wins combination, never hide a stricter effect.
   */
  #chainedAsk(
    layer: PolicyLayer,
    action: string,
    resource: string,
    source?: string,
  ): LayerRule | undefined {
    if (action !== "shell.execute") return undefined;
    return this.#layers[layer].find(
      (entry) =>
        (source === undefined || entry.source === source) &&
        entry.rule.effect === "ask" &&
        matchAction(entry.rule.action, action) &&
        chainsBeyondPattern(entry.rule.resource, resource) &&
        matchGlob(entry.rule.resource, resource),
    );
  }

  /** The explicit asks that keep applying to a chained command. */
  #chainedAsks(action: string, resource: string): (LayerRule | undefined)[] {
    return [
      this.#chainedAsk("distribution-enforced", action, resource),
      this.#chainedAsk("team-project", action, resource, "team"),
      this.#chainedAsk("team-project", action, resource, "project"),
      this.#userNarrowing
        ? this.#chainedAsk("user-preference", action, resource)
        : undefined,
    ];
  }

  evaluate(request: PolicyRequest): PolicyDecision {
    const resource = this.normalizeResource(request);
    return this.#decide(request.action, resource);
  }

  /** The plain commands of a shell chain when each can be judged alone. */
  #segments(action: string, resource: string): string[] | undefined {
    if (action !== "shell.execute") return undefined;
    const segments = ruleSegments(
      resource,
      this.context.workspaceRoot,
      PLATFORM,
    );
    return segments?.length === 1 && segments[0] === resource
      ? undefined
      : segments;
  }

  /**
   * A chain no single allow rule covers is decided per command and takes
   * the strictest result, so `npm test 2>&1 | tail` needs a rule for `tail`
   * too and `echo x; rm -rf /` still reaches the `rm` rules.
   */
  #decide(action: PolicyAction, resource: string): PolicyDecision {
    const written = this.#decideWritten(action, resource);
    if (written.effect === "deny") return written;
    // A deny or ask rule also judges each command run through `sudo`,
    // `env`, `nice` and the like, and each fragment of a command that cannot
    // be split; its allow rules never widen this way.
    const { fragments, overLimit } = this.#fragments(action, resource);
    const stricter = [
      ...this.#unprefixed(action, resource),
      ...(overLimit ? [] : fragments),
    ]
      .map((inner) => this.#decide(action, inner))
      .filter(
        (decision) =>
          decision.ruleId !== BUILTIN_DEFAULT_RULE &&
          (decision.effect === "deny" || decision.effect === "ask"),
      );
    if (overLimit) {
      // Too many pieces to judge fully: deny rules still see each one,
      // in linear time, and everything else asks.
      for (const fragment of fragments) {
        const inner = unprefixedCommand(fragment);
        const denied = [fragment, ...(inner === undefined ? [] : [inner])]
          .map((text) => this.#decideOne(action, text))
          .find(
            (decision) =>
              decision.effect === "deny" &&
              decision.ruleId !== BUILTIN_DEFAULT_RULE,
          );
        if (denied) {
          stricter.push(denied);
          break;
        }
      }
      stricter.push({
        ...written,
        effect: "ask",
        ruleId: BUILTIN_SHELL_LIMIT_RULE,
        reason: `The command has more than ${MAX_FRAGMENTS} pieces to check`,
        layer: "builtin",
      });
    }
    const effect = strictest(
      written.effect,
      ...stricter.map((entry) => entry.effect),
    );
    if (effect === written.effect) return written;
    const deciding = stricter.find((entry) => entry.effect === effect);
    return { ...(deciding as PolicyDecision), resource };
  }

  /**
   * A command too long or too complex to split (a substitution, a grouping,
   * a backtick) cut at every character that could start a command, quotes
   * ignored, so deny and ask rules still see `rm -rf /` in `x $(y); rm -rf /`.
   * It over-splits; that only ever refuses more, as allow rules never match
   * a fragment. Past `MAX_FRAGMENTS` it sets `overLimit`, which asks.
   */
  #fragments(
    action: string,
    resource: string,
  ): { fragments: string[]; overLimit: boolean } {
    // A fragment holds no cut character, so recursion stops one level down.
    if (
      action !== "shell.execute" ||
      !FRAGMENT_CUT.test(resource) ||
      chainSegments(resource, PLATFORM)
    )
      return { fragments: [], overLimit: false };
    const fragments = new Set<string>();
    for (const part of resource.split(FRAGMENT_CUT)) {
      // Drop trailing blanks and the `$` of `$(`, with a loop for CodeQL.
      let end = part.length;
      while (end > 0 && /[\s$]/.test(part[end - 1] as string)) end--;
      const fragment = part.slice(0, end).trim();
      if (!fragment || fragment === resource) continue;
      fragments.add(fragment);
    }
    return {
      fragments: [...fragments],
      overLimit: fragments.size > MAX_FRAGMENTS,
    };
  }

  /** POSIX shell commands of `resource` with their transparent prefixes removed. */
  #unprefixed(action: string, resource: string): string[] {
    if (action !== "shell.execute" || PLATFORM !== "posix") return [];
    const root = this.context.workspaceRoot;
    const strict = ruleSegments(resource, root, PLATFORM) ?? [resource];
    const loose = ruleSegments(resource, root, PLATFORM, true) ?? [resource];
    // A segment split only at a Unicode space reaches deny and ask rules too.
    const extra = loose.filter(
      (segment) => segment !== resource && !strict.includes(segment),
    );
    return [
      ...extra,
      ...loose
        .map(unprefixedCommand)
        .filter((inner): inner is string => inner !== undefined),
    ];
  }

  #decideWritten(action: PolicyAction, resource: string): PolicyDecision {
    const whole = this.#decideOne(action, resource);
    if (whole.effect === "deny") return whole;
    if (whole.effect === "allow" && whole.ruleId !== BUILTIN_DEFAULT_RULE)
      return whole;
    const segments = this.#segments(action, resource);
    if (!segments) return whole;
    const decisions = segments.map((segment) =>
      this.#decideOne(action, segment),
    );
    // An explicit ask of a narrowing layer judges the text as written. So
    // does any other ask that no segment matches: it spells a prefix or
    // chain that was stripped or split (`NODE_ENV=production **`).
    if (whole.effect === "ask" && whole.layer !== "builtin") {
      const pattern = this.#layers[whole.layer].find(
        (entry) => entry.rule.id === whole.ruleId,
      )?.rule.resource;
      if (
        whole.layer === "distribution-enforced" ||
        whole.layer === "team-project" ||
        (whole.layer === "user-preference" && this.#userNarrowing) ||
        (pattern !== undefined &&
          !segments.some((segment) => matchGlob(pattern, segment)))
      )
        decisions.push(whole);
    }
    const effect = strictest(...decisions.map((entry) => entry.effect));
    const deciding = decisions.find((entry) => entry.effect === effect);
    return { ...(deciding as PolicyDecision), resource };
  }

  #decideOne(action: PolicyAction, resource: string): PolicyDecision {
    const common = {
      policyId: this.id,
      action,
      resource,
    };
    if (!(POLICY_ACTIONS as readonly string[]).includes(action))
      return {
        ...common,
        effect: "deny",
        ruleId: BUILTIN_UNKNOWN_ACTION_RULE,
        reason: "Unknown policy action",
        enforcement: "control-plane",
        layer: "builtin",
      };
    const enforced = this.#firstMatch(
      "distribution-enforced",
      action,
      resource,
    );
    const team = this.#firstMatch("team-project", action, resource, "team");
    const project = this.#firstMatch(
      "team-project",
      action,
      resource,
      "project",
    );
    const userRule = this.#firstMatch("user-preference", action, resource);
    // In managed mode a user rule only narrows; otherwise it replaces the
    // matching distribution default.
    const narrowingUser = this.#userNarrowing ? userRule : undefined;
    const base =
      (this.#userNarrowing ? undefined : userRule) ??
      this.#firstMatch("distribution-default", action, resource);
    // `git.push` only narrows `shell.execute`: with no rule, it allows.
    const baseEffect =
      base?.rule.effect ??
      (action === "git.push" ? "allow" : this.#policy.default);
    const chainedAsks = this.#chainedAsks(action, resource);
    const effect = strictest(
      enforced?.rule.effect,
      team?.rule.effect,
      project?.rule.effect,
      narrowingUser?.rule.effect,
      ...chainedAsks.map((entry) => entry?.rule.effect),
      baseEffect,
    );
    const deciding = [
      enforced,
      team,
      project,
      base,
      narrowingUser,
      ...chainedAsks,
    ].find((entry) => entry?.rule.effect === effect);
    const enforcement = enforcementPlane(
      action,
      this.context.containment,
      resource,
    );
    if (!deciding)
      return {
        ...common,
        effect,
        ruleId: BUILTIN_DEFAULT_RULE,
        reason:
          action === "git.push"
            ? "No git.push rule matched; shell.execute alone decides the command"
            : `No rule matched; the policy default is ${effect}`,
        enforcement,
        layer: "builtin",
      };
    return {
      ...common,
      effect,
      ruleId: deciding.rule.id,
      ...(deciding.rule.reason === undefined
        ? {}
        : { reason: redact(deciding.rule.reason) }),
      enforcement,
      layer: deciding.layer,
    };
  }

  /**
   * Whether an explicit `ask` keeps the prompt for `request` even while the
   * user's auto mode (`policy.userAuto`) is on: a matching `ask` rule in
   * `policy.enforced`, the team adapter, the project restrictions, or the
   * managed user's own rules. Auto mode approves only an `ask` that comes
   * from the distribution defaults (`policy.defaults` or `policy.default`).
   */
  keepsPrompt(request: PolicyRequest): boolean {
    const resource = this.normalizeResource(request);
    const { action } = request;
    const segments = this.#segments(action, resource);
    const { fragments, overLimit } = this.#fragments(action, resource);
    if (overLimit) return true;
    if (
      [
        ...(segments ?? []),
        ...this.#unprefixed(action, resource),
        ...fragments,
      ].some((segment) => this.keepsPrompt({ ...request, resource: segment }))
    )
      return true;
    return [
      this.#firstMatch("distribution-enforced", action, resource),
      this.#firstMatch("team-project", action, resource, "team"),
      this.#firstMatch("team-project", action, resource, "project"),
      this.#userNarrowing
        ? this.#firstMatch("user-preference", action, resource)
        : undefined,
      ...this.#chainedAsks(action, resource),
    ].some((entry) => entry?.rule.effect === "ask");
  }

  explain(request: PolicyRequest): PolicyExplanation {
    const resource = this.normalizeResource(request);
    const decision = this.#decide(request.action, resource);
    const matches: RuleMatch[] = [];
    const inactive: RuleMatch[] = [];
    for (const layer of Object.keys(this.#layers) as PolicyLayer[]) {
      // First per source: team and project rules are matched separately.
      const matched = new Set<string>();
      for (const entry of this.#layers[layer]) {
        if (!this.#matches(entry, request.action, resource)) {
          if (
            entry.rule.contained &&
            this.#matches(
              { ...entry, rule: { ...entry.rule, contained: false } },
              request.action,
              resource,
            )
          )
            inactive.push({
              layer,
              source: entry.source,
              ruleId: entry.rule.id,
              effect: entry.rule.effect,
              resource: entry.rule.resource,
              first: false,
            });
          continue;
        }
        // The rule that counts for its source, as `#firstMatch` picks it.
        const first =
          !matched.has(entry.source) &&
          entry ===
            this.#firstMatch(
              layer,
              request.action,
              resource,
              layer === "team-project" ? entry.source : undefined,
            );
        if (first) matched.add(entry.source);
        matches.push({
          layer,
          source: entry.source,
          ruleId: entry.rule.id,
          effect: entry.rule.effect,
          resource: entry.rule.resource,
          ...(entry.rule.reason === undefined
            ? {}
            : { reason: redact(entry.rule.reason) }),
          first,
        });
      }
    }
    if (!this.#userNarrowing && matches.some(isUserFirst))
      for (const [index, match] of matches.entries())
        if (match.layer === "distribution-default" && match.first)
          matches[index] = { ...match, replaced: true };
    const ignored = this.#ignored.map((item) => ({
      ...item,
      matches: this.#matches(
        {
          rule: item.rule,
          layer: item.layer,
          source: item.source,
          pathPattern: expandPathTokens(item.rule.resource, this.context),
        },
        request.action,
        resource,
      ),
    }));
    return {
      decision,
      resource,
      matches,
      inactive,
      ignored,
      diagnostics: this.diagnostics,
    };
  }

  /** A `PolicyEvaluator` bound to this engine. */
  get evaluator(): (request: PolicyRequest) => PolicyDecision {
    return (request) => this.evaluate(request);
  }
}
