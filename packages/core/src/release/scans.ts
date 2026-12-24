// Release dependency scans: the npm audit vulnerability policy and the
// registry signature check.
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
} from "node:fs";
import { join } from "node:path";
import { PiShipError, redact, windowsSystemProgram } from "@piship/contracts";
import type { ReleaseManifest } from "@piship/schema";
import {
  VULNERABILITY_REPORT_SCHEMA,
  type CommandResult,
  type SignatureAuditResult,
  type SignatureReport,
  type VulnerabilityFinding,
  type VulnerabilityReport,
} from "./metadata.js";
import { announceWait } from "../progress.js";
import { workspacePackages } from "../runtime-dependencies.js";
import { windowsNpmInvocation } from "../windows-npm.js";
import { gate, runCommand } from "./shared.js";

const SEVERITY_ORDER = ["info", "low", "moderate", "high", "critical"];

/**
 * npm's words without credentials: URL user info and query strings, proxy
 * credentials written without a scheme, `.npmrc` auth values, and the token
 * shapes PiShip redacts everywhere. The input is as long as npm makes it, so
 * each pattern must stay linear: none may rescan a run from inside it.
 */
export const withoutCredentials = (text: string) =>
  redact(
    text
      .replace(/:\/\/[^\s/?#"']*@/g, "://[REDACTED]@")
      // The whole URL is matched, then cut, so a long run is read once.
      .replace(/:\/\/[^\s"']*/g, (url) => {
        const query = url.indexOf("?");
        return query === -1 ? url : `${url.slice(0, query)}?[REDACTED]`;
      })
      // `user:password@host:port`; the port tells it from `name@version`.
      .replace(
        /(?<![^\s"'])((?:[\w-]+=)?)[^\s"':/@=]+:[^\s"'/]+@(?=[\w.-]+:\d)/g,
        "$1[REDACTED]@",
      )
      // `.npmrc` lines, environment variables and JSON, quoted or bare.
      // Text joined to a quoted value goes with it; JSON's next field stays.
      .replace(
        /(_(?:auth|authToken|password)(?:\\?["'])?\s*[=:]\s*)(?:(?:\\?"[^"\r\n]*"?|\\?'[^'\r\n]*'?)[^\s,}\]]*|[^\s"']\S*)/gi,
        "$1[REDACTED]",
      )
      // The same after a dotted key, or before a bracketed IPv6 address or all
      // four parts of an IPv4 one. Last, so that an auth value is gone first:
      // its key would otherwise be taken for the user name.
      .replace(
        /(?<![^\s"'])((?:[\w.-]+=)?)[^\s"':/@=]+:[^\s"'/]+@(?=\[[0-9a-fA-F:.%]+\]|(?:\d{1,3}\.){3}\d{1,3}(?![\w-]|\.\w)|[\w.-]+:\d)/g,
        "$1[REDACTED]@",
      ),
  );

/**
 * A single-line excerpt of npm's output for a gate message, cut in the
 * middle so npm's closing "A complete log of this run can be found in:
 * <path>" keeps its whole path.
 */
export const excerpt = (text: string) => {
  const line = withoutCredentials(text)
    .replace(/\p{Cc}+/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  return (
    (line.length > 400
      ? `${line.slice(0, 150)} ... ${line.slice(-250)}`
      : line) || "no output"
  );
};

const SCAN_ACTION =
  "Check network access to the npm registry (`npm config get registry`), or point npm at a reachable registry or proxy, such as an intranet mirror (`npm config set registry`, `proxy`, `https-proxy`); packages locked from a mirror need its origin in release.sources. Releases are not produced without a scan";

/** The audit gave no v2 report: fail closed, with npm's own words. */
const noAuditReport = (detail: string) =>
  gate(
    "UPDATE_FAILED",
    "vulnerability",
    `the dependency scan returned no npm audit v2 report: ${excerpt(detail)}`,
    SCAN_ACTION,
  );

function isAuditReport(value: unknown): boolean {
  const report = value as {
    auditReportVersion?: unknown;
    vulnerabilities?: unknown;
  };
  return (
    !!report &&
    typeof report === "object" &&
    report.auditReportVersion === 2 &&
    !!report.vulnerabilities &&
    typeof report.vulnerabilities === "object" &&
    !Array.isArray(report.vulnerabilities)
  );
}

/** npm's `{"error": {"summary": ...}}` text, when it gave one. */
function npmErrorSummary(value: unknown): string | undefined {
  const summary = (value as { error?: { summary?: unknown } } | null)?.error
    ?.summary;
  return typeof summary === "string" && summary.trim() ? summary : undefined;
}

/**
 * `npm audit` over the npm lock in `lockDirectory` (registry access
 * required): the payload's, or a Pi package's against its `registry`.
 */
export async function npmAuditScanner(
  lockDirectory: string,
  registry?: string,
): Promise<unknown> {
  const args = [
    "audit",
    "--omit=dev",
    // Beats `optional=false` and `omit=optional` in the user's npm config.
    "--include=optional",
    "--json",
    ...(registry ? [`--registry=${registry}`] : []),
  ];
  const invocation =
    process.platform === "win32"
      ? windowsNpmInvocation(args, process.env, lockDirectory)
      : { file: "npm", args };
  const result = await runCommand(invocation.file, invocation.args, {
    cwd: lockDirectory,
    maxBuffer: 64 * 1024 * 1024,
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(result.stdout);
  } catch {
    throw gate(
      "UPDATE_FAILED",
      "vulnerability",
      `the dependency scan did not run: ${excerpt(result.stderr)}`,
      SCAN_ACTION,
    );
  }
  if (!isAuditReport(parsed))
    throw noAuditReport(
      npmErrorSummary(parsed) ?? (result.stderr || result.stdout),
    );
  return parsed;
}

/**
 * npm's whole answer for registries that offer no signing keys and no
 * signatures. It has no error code, and npm prints it only after reading
 * every package without an error, and it is accepted only when no
 * package comes from the official registry.
 */
const NO_SIGNING_REGISTRY =
  "found no dependencies to audit that were installed from a supported registry";

const SIGNATURE_TOOL = "npm audit signatures --omit=dev";

/** The scans wait on the registry for minutes and print nothing meanwhile. */
export function announceScans(progress?: (step: string) => void): void {
  announceWait(
    "Scanning dependencies with npm audit (needs npm registry access)",
    progress,
  );
  progress?.(
    "Checking registry signatures with npm audit signatures (up to 5 minutes)",
  );
}

/**
 * Run `run` with the manifests of PiShip's workspace packages in
 * `<payload>/packages/<name>/package.json`, and take them away again. The
 * payload keeps the root `package.json` and its `workspaces` but not the
 * workspace packages, and npm reaches the runtime dependencies only through
 * the workspace packages that declare them: without the manifests every
 * installed package is unreachable, `--omit=dev` drops it, and
 * `npm audit signatures` reports "found no dependencies to audit" having
 * verified nothing. A `packages` directory the payload already has is left
 * alone.
 */
export async function withWorkspaceManifests<T>(
  payloadDirectory: string,
  run: () => Promise<T>,
): Promise<T> {
  const source = join(
    payloadDirectory,
    "node_modules",
    "@piship",
    "core",
    "dist",
    "build-input",
    "packages",
  );
  const target = join(payloadDirectory, "packages");
  const added = existsSync(source) && !existsSync(target);
  try {
    if (added)
      for (const name of workspacePackages) {
        mkdirSync(join(target, name), { recursive: true });
        copyFileSync(
          join(source, name, "package.json"),
          join(target, name, "package.json"),
        );
      }
    return await run();
  } finally {
    if (added) rmSync(target, { recursive: true, force: true });
  }
}

/**
 * npm flags under which `httpFetches` reads its log, whatever `.npmrc` says
 * about the level, colors, or the line prefix.
 */
export const HTTP_LOG_FLAGS = "--loglevel=http --color=false --heading=npm";

/**
 * `npm audit signatures` over the installed payload. It reads the payload's
 * `node_modules` and needs the registry and the Sigstore trust root. When npm
 * answers `NO_SIGNING_REGISTRY`, the registries it uses are read too. After a
 * report, its http log says which packages it verified; none of that log is
 * returned.
 */
export function npmSignatureAuditor(
  payloadDirectory: string,
): Promise<SignatureAuditResult> {
  return withWorkspaceManifests(payloadDirectory, async () => {
    const run = await runNpm(
      // `--include=optional` beats `optional=false` in the user's npm config.
      `audit signatures --omit=dev --include=optional --json ${HTTP_LOG_FLAGS}`,
      payloadDirectory,
    );
    const result = {
      ...run,
      stderr: run.stderr.replace(/npm http .*\n?/g, ""),
    };
    if (result.stdout.includes(NO_SIGNING_REGISTRY)) {
      const registries = await npmRegistrySettings(payloadDirectory);
      return registries ? { ...result, registries } : result;
    }
    if (!result.stdout.includes('"invalid"')) return result;
    const unverified = await unverifiedPackages(payloadDirectory, run.stderr);
    return unverified ? { ...result, unverified } : result;
  });
}

/** A URL to compare: no user info, query, fragment, or trailing slash. */
function plainUrl(text: string): string | undefined {
  if (!URL.canParse(text)) return undefined;
  const url = new URL(text);
  url.username = url.password = url.search = url.hash = "";
  url.pathname = url.pathname.replace(/\/{2,}/g, "/");
  return url.href.replace(/\/+$/, "");
}

/** The statuses npm's http log records for each URL it fetched. */
export function httpFetches(log: string): Map<string, Set<number>> {
  const fetches = new Map<string, Set<number>>();
  // A fresh cached answer is logged without a status. npm's cache holds only
  // 200 and followed redirects, so it is a 200.
  for (const [, status = "200", fetched, cached] of log.matchAll(
    /npm http (?:fetch GET (\d{3}) (\S+)|cache (\S+) [^\n]*\(cache hit\))/g,
  )) {
    const url = plainUrl((fetched ?? cached) as string);
    if (url)
      fetches.set(url, (fetches.get(url) ?? new Set()).add(Number(status)));
  }
  return fetches;
}

/**
 * The packages npm was not shown to have verified. npm reports nothing about a
 * package from a registry without signing keys, so one counts as verified only
 * when its registry answered the request for them, or is the official one,
 * whose keys npm takes from the Sigstore trust root instead.
 */
async function unverifiedPackages(
  payloadDirectory: string,
  log: string,
): Promise<SignatureAuditResult["unverified"]> {
  // Nothing here may stop a release, so a failure to read is only reported.
  const settings = await readRegistrySettings(payloadDirectory).catch(
    () => undefined,
  );
  if (!settings) return { unknown: "the registry configuration" };
  let locked: LockedPackage[];
  try {
    locked = lockedPackages(payloadDirectory);
  } catch {
    return { unknown: "the payload's package lock" };
  }
  const fetches = httpFetches(log);
  const verified = (registry: string) => {
    const plain = plainUrl(registry);
    if (!plain) return false;
    const answers = fetches.get(`${plain}/-/npm/v1/keys`);
    return answers
      ? [...answers].every((status) => status === 200)
      : isOfficial(plain);
  };
  const packages = locked
    // npm skips a package the lock names that is not installed here.
    .filter(({ path }) =>
      existsSync(join(payloadDirectory, path, "package.json")),
    )
    .filter(({ name }) => !verified(registryFor(settings, name)))
    .map(({ name, version }) => `${name}@${version}`);
  return packages.length
    ? { packages: [...new Set(packages)].sort() }
    : undefined;
}

interface LockedPackage {
  readonly path: string;
  /** The package's own name, also where it is installed under an alias. */
  readonly name: string;
  readonly version: string;
  readonly resolved: string | undefined;
}

/** The installed production packages the payload's lock names. */
function lockedPackages(payloadDirectory: string): LockedPackage[] {
  const packages: Record<
    string,
    {
      name?: string;
      version?: string;
      resolved?: string;
      dev?: boolean;
      link?: boolean;
    }
  > = Object.assign(
    {},
    JSON.parse(
      readFileSync(join(payloadDirectory, "package-lock.json"), "utf8"),
    ).packages,
  );
  return Object.entries(packages).flatMap(([path, entry]) => {
    const at = path.lastIndexOf("node_modules/");
    if (at === -1 || entry.dev || entry.link) return [];
    return [
      {
        path,
        name: entry.name ?? path.slice(at + "node_modules/".length),
        version: entry.version ?? "",
        resolved: entry.resolved,
      },
    ];
  });
}

/** npm's choice: the package's scope, else `scope`'s, else the default. */
function registryFor(
  settings: Readonly<Record<string, string>>,
  name: string,
): string {
  const registryOf = (scope: string | undefined) =>
    scope ? settings[`${scope.replace(/^@?/, "@")}:registry`] : undefined;
  return String(
    registryOf(name.startsWith("@") ? name.split("/")[0] : undefined) ||
      registryOf(settings.scope) ||
      settings.registry,
  );
}

function runNpm(command: string, cwd: string): Promise<CommandResult> {
  const options = { cwd, maxBuffer: 64 * 1024 * 1024, timeout: 300_000 };
  if (process.platform !== "win32")
    return runCommand("npm", command.split(" "), options);
  const cmd = windowsSystemProgram("cmd");
  return cmd
    ? runCommand(cmd, ["/d", "/s", "/c", `npm ${command}`], {
        ...options,
        // cmd.exe looks `npm` up, else first in the payload directory.
        env: { ...process.env, NoDefaultCurrentDirectoryInExePath: "1" },
      })
    : Promise.resolve({
        status: null,
        stdout: "",
        stderr: "SystemRoot does not name the Windows directory",
      });
}

/**
 * The settings that decide which registry npm asks for a package, as npm
 * resolves them in `directory`. Registry URLs are cut to their origin, so no
 * credential leaves this function. `undefined` when they cannot be read;
 * throws when npm does not finish, which running again may fix.
 */
export async function npmRegistrySettings(
  directory: string,
): Promise<Readonly<Record<string, string>> | undefined> {
  const settings = await readRegistrySettings(directory);
  return (
    settings &&
    Object.fromEntries(
      Object.entries(settings).map(([key, value]) => [
        key,
        key.endsWith("registry") && URL.canParse(value)
          ? new URL(value).origin
          : value,
      ]),
    )
  );
}

/** `npmRegistrySettings` with each registry's path, for comparing only. */
async function readRegistrySettings(
  directory: string,
): Promise<Readonly<Record<string, string>> | undefined> {
  // The flags override `.npmrc`: `json` changes the format read below, and
  // `workspaces` makes `npm config` refuse to run.
  const listing = await runNpm(
    "config list --long --json=false --workspaces=false",
    directory,
  );
  if (listing.status === null)
    throw unreadable(
      `(npm config list gave no exit code): ${excerpt(listing.stderr)}`,
      true,
      "Check that `npm config list` finishes where the release runs, then run the release again",
    );
  if (listing.status !== 0) return undefined;
  const settings: Record<string, string> = {};
  for (const line of listing.stdout.split(/\r?\n/)) {
    // What follows is for `npm publish` only.
    if (line.startsWith('; "publishConfig"')) break;
    if (/^(?:@\S*\*\*\*|scope = .*\*\*\*)/.test(line)) return undefined;
    const [, key, quoted] =
      /^(@[^\s=]+:registry|registry|scope|replace-registry-host) = (".*")$/.exec(
        line,
      ) ?? [];
    if (!key || !quoted) continue;
    const value = JSON.parse(quoted) as string;
    settings[key] =
      key.endsWith("registry") && value
        ? (plainUrl(value) ?? "unreadable")
        : value;
  }
  return settings.registry ? settings : undefined;
}

const OFFICIAL_REGISTRY = "registry.npmjs.org";

const isOfficial = (url: string) =>
  new URL(url).hostname.replace(/\.$/, "") === OFFICIAL_REGISTRY;

/**
 * Why the no-keys answer cannot be accepted, or `undefined` when it can.
 * Each package is asked of the registry for its scope, else the one for npm's
 * `scope` setting, else the default. A locked official URL counts too when
 * `replace-registry-host` keeps npm from rewriting it.
 */
function noKeysObjection(
  settings: Readonly<Record<string, string>> | undefined,
  payloadDirectory: string,
): { readonly reason: string; readonly official: boolean } | undefined {
  const unknown = (what: string) => ({
    reason: `${what} could not be read`,
    official: false,
  });
  if (!settings) return unknown("the registry configuration");
  let packages: LockedPackage[];
  try {
    packages = lockedPackages(payloadDirectory);
  } catch {
    return unknown("the payload's package lock");
  }
  const replace = settings["replace-registry-host"] || "npmjs";
  const rewritten = ["npmjs", "always", OFFICIAL_REGISTRY].includes(replace);
  try {
    for (const { name, resolved } of packages)
      if (
        isOfficial(registryFor(settings, name)) ||
        (!rewritten && resolved?.startsWith("http") && isOfficial(resolved))
      )
        return {
          reason: `${name} comes from ${OFFICIAL_REGISTRY}, which provides signatures`,
          official: true,
        };
    return undefined;
  } catch {
    return unknown("the registry configuration");
  }
}

interface SignatureEntry {
  readonly name: string;
  readonly version: string;
  readonly code: string;
}

function signatureEntries(value: unknown): SignatureEntry[] | null {
  if (!Array.isArray(value)) return null;
  const entries: SignatureEntry[] = [];
  for (const item of value) {
    if (!item || typeof item !== "object") return null;
    const entry = item as { name?: unknown; version?: unknown; code?: unknown };
    if (typeof entry.name !== "string") return null;
    entries.push({
      name: entry.name,
      version: typeof entry.version === "string" ? entry.version : "",
      code: typeof entry.code === "string" ? entry.code : "",
    });
  }
  return entries;
}

/**
 * npm errors that mean a signature or the signed content was checked and is
 * not to be trusted. npm throws them instead of listing the package under
 * `invalid`. Any other error says the check could not be made.
 */
const UNTRUSTED_CODES: ReadonlySet<unknown> = new Set([
  // A registry signature or attestation names a key the registry does not offer.
  "EMISSINGSIGNATUREKEY",
  // The signing key had expired when the package or attestation was published.
  "EEXPIREDSIGNATUREKEY",
  // The signed attestation is about another package, version, or tarball.
  "EATTESTATIONSUBJECT",
  // The registry manifest names another package or version than requested.
  "EMANIFESTMISMATCH",
]);

const UNTRUSTED_ACTION =
  "Do not release this payload; investigate the package and the registry it came from. A registry mirror that serves npm's signatures must also serve their keys at `/-/npm/v1/keys`";

const NOT_FINISHED =
  "The release was not built: the signature check did not finish, so the signatures are not verified.";

const unreadable = (
  detail: string,
  retryable = true,
  next = "Check that the build can reach the registry it uses (`npm config get registry`) and the Sigstore trust root at tuf-repo-cdn.sigstore.dev, through any proxy, and that npm's credentials for the registry are valid. Then run the release again",
) =>
  new PiShipError(
    "UPDATE_FAILED",
    `Release gate signature: signature data could not be read ${detail}`,
    {
      component: "release",
      sanitizedDetail: { gate: "signature" },
      userAction: `${NOT_FINISHED} ${next}`,
      retryable,
    },
  );

/**
 * Apply the release signature policy to `npm audit signatures --json`
 * output. An invalid registry signature or attestation, or an error in
 * `UNTRUSTED_CODES`, fails with `INTEGRITY_FAILED`. A missing signature is
 * recorded. Any other error, or output that is no report, means the check did
 * not finish and fails with `UPDATE_FAILED`. The one exception is npm's own
 * `NO_SIGNING_REGISTRY` answer, which is recorded as `unavailable`.
 */
export function evaluateSignatures(
  result: SignatureAuditResult,
  payloadDirectory: string,
): SignatureReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(result.stdout);
  } catch {
    parsed = undefined;
  }
  const value = (parsed && typeof parsed === "object" ? parsed : {}) as {
    invalid?: unknown;
    missing?: unknown;
    error?: { code?: unknown };
  };
  const exit =
    result.status === null
      ? "npm gave no exit code"
      : `npm exit ${result.status}`;
  const invalid = signatureEntries(value.invalid);
  const missing = signatureEntries(value.missing);
  if (invalid && missing) {
    if (invalid.length)
      throw gate(
        "INTEGRITY_FAILED",
        "signature",
        `invalid registry signatures or attestations: ${invalid
          .map(
            (item) =>
              `${item.name}@${item.version}${item.code ? ` (${item.code})` : ""}`,
          )
          .join(", ")}`,
        "Do not release this payload; reinstall the dependency from the trusted registry and investigate its source",
      );
    const unverified = result.unverified;
    return {
      tool: SIGNATURE_TOOL,
      verdict: "passed",
      missing: missing.map((item) => `${item.name}@${item.version}`).sort(),
      ...(unverified
        ? {
            reason:
              "packages" in unverified
                ? `${NOT_CONFIRMED} ${unverified.packages.length} ${unverified.packages.length === 1 ? "package" : "packages"}: ${unverified.packages.join(", ")}`
                : `${NOT_CONFIRMED} some packages: ${unverified.unknown} could not be read`,
          }
        : {}),
    };
  }
  const summary = npmErrorSummary(parsed);
  const code = value.error?.code;
  if (UNTRUSTED_CODES.has(code))
    throw gate(
      "INTEGRITY_FAILED",
      "signature",
      `untrusted registry signature or content (${String(code)}): ${excerpt(summary ?? result.stderr)}`,
      UNTRUSTED_ACTION,
    );
  if (
    result.status === 1 &&
    Object.keys(parsed ?? {}).join() === "error" &&
    code === undefined &&
    summary === NO_SIGNING_REGISTRY
  ) {
    const objection = noKeysObjection(result.registries, payloadDirectory);
    if (objection)
      throw unreadable(
        `(${exit}): npm found no signing keys, but ${objection.reason}`,
        false,
        objection.official
          ? "Running it again will not help: check which registry npm uses for each scope (`npm config list`), and any proxy or mirror in front of it"
          : "Check `npm config list` and the payload's package lock where the release runs, fix what stops them being read, then run the release again",
      );
    return {
      tool: SIGNATURE_TOOL,
      verdict: "unavailable",
      missing: [],
      reason: `${NO_SIGNING_REGISTRY} (${exit})`,
    };
  }
  const named = typeof code === "string" ? `${code}, ` : "";
  throw unreadable(
    `(${excerpt(named + exit)}): ${excerpt(summary ?? (result.stderr || result.stdout))}`,
  );
}

const NOT_CONFIRMED = "signature verification was not confirmed for";

/** Names the warning lists before it only counts the rest. */
const WARNED_NAMES = 10;

/** What a release owner must be told about a signature report, if anything. */
export function signatureWarning(
  report: SignatureReport | undefined,
): string | undefined {
  if (report?.verdict === "unavailable")
    return "The registry provides no signatures, so package signatures were NOT verified";
  if (!report?.reason?.startsWith(NOT_CONFIRMED)) return undefined;
  const names = report.reason.split(", ");
  const rest = names.length - WARNED_NAMES;
  const listed =
    rest > 0
      ? `${names.slice(0, WARNED_NAMES).join(", ")} and ${rest} more (all are in release.json, signatures.reason)`
      : report.reason;
  return `${listed.charAt(0).toUpperCase()}${listed.slice(1)}`;
}

/** Apply the release vulnerability policy to npm-audit-v2-shaped JSON. */
export function evaluateVulnerabilities(
  audit: unknown,
  policy: ReleaseManifest["vulnerabilities"],
  now: Date,
): VulnerabilityReport {
  if (!isAuditReport(audit))
    throw noAuditReport(npmErrorSummary(audit) ?? "the scanner gave no report");
  const value = audit as {
    vulnerabilities: Record<
      string,
      { severity?: string; via?: readonly unknown[] }
    >;
  };
  const threshold = SEVERITY_ORDER.indexOf(policy.failOn);
  const today = now.toISOString().slice(0, 10);
  const allowed = new Map(
    policy.allow
      .filter((entry) => entry.expires >= today)
      .map((entry) => [entry.id, entry]),
  );
  const findings = new Map<string, VulnerabilityFinding>();
  for (const [name, entry] of Object.entries(value.vulnerabilities))
    for (const via of entry.via ?? []) {
      if (!via || typeof via !== "object") continue;
      const advisory = via as {
        source?: unknown;
        url?: unknown;
        title?: unknown;
        severity?: unknown;
      };
      const url = typeof advisory.url === "string" ? advisory.url : null;
      const id =
        url?.match(/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}/i)?.[0] ??
        `npm-${String(advisory.source ?? "unknown")}`;
      const severity =
        typeof advisory.severity === "string"
          ? advisory.severity
          : (entry.severity ?? "info");
      // An unrecognised severity cannot be ranked, so it never passes as low.
      const rank = SEVERITY_ORDER.indexOf(severity);
      const status =
        rank !== -1 && rank < threshold
          ? "below-threshold"
          : allowed.has(id)
            ? "allowed"
            : "blocking";
      findings.set(`${id} ${name}`, {
        id,
        package: name,
        severity,
        title: typeof advisory.title === "string" ? advisory.title : "",
        url,
        status,
      });
    }
  const sorted = [...findings.values()].sort((a, b) =>
    `${a.id} ${a.package}`.localeCompare(`${b.id} ${b.package}`),
  );
  const counts: Record<string, number> = {};
  for (const severity of SEVERITY_ORDER) counts[severity] = 0;
  for (const finding of sorted)
    counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
  return {
    schema: VULNERABILITY_REPORT_SCHEMA,
    scanner: "npm audit --omit=dev",
    failOn: policy.failOn,
    verdict: sorted.some((finding) => finding.status === "blocking")
      ? "failed"
      : "passed",
    counts,
    findings: sorted,
  };
}
