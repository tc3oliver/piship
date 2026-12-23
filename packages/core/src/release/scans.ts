// Release dependency scans: the npm audit vulnerability policy and the
// registry signature check.
import { copyFileSync, existsSync, mkdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { redact } from "@piship/contracts";
import type { ReleaseManifest } from "@piship/schema";
import {
  VULNERABILITY_REPORT_SCHEMA,
  type CommandResult,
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
const withoutCredentials = (text: string) =>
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
      .replace(
        /(_(?:auth|authToken|password)(?:\\?["'])?\s*[=:]\s*)(?:\\?"[^"\r\n]*"?|\\?'[^'\r\n]*'?|[^\s"']\S*)/gi,
        "$1[REDACTED]",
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
 * `npm audit signatures` over the installed payload. It reads the payload's
 * `node_modules` and needs the registry and the Sigstore trust root.
 */
export function npmSignatureAuditor(
  payloadDirectory: string,
): Promise<CommandResult> {
  const args = ["audit", "signatures", "--omit=dev", "--json"];
  const options = {
    cwd: payloadDirectory,
    maxBuffer: 64 * 1024 * 1024,
    timeout: 300_000,
  };
  return withWorkspaceManifests(payloadDirectory, () =>
    process.platform === "win32"
      ? runCommand(
          "cmd.exe",
          ["/d", "/s", "/c", `npm ${args.join(" ")}`],
          options,
        )
      : runCommand("npm", args, options),
  );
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

/**
 * Apply the release signature policy to `npm audit signatures --json`
 * output. An invalid registry signature or attestation, or an error in
 * `UNTRUSTED_CODES`, fails the build. A missing signature is recorded. When
 * npm reports that the check itself could not run, the release records `unavailable` with npm's error code,
 * reason and exit status. Output that is neither a report nor an npm error
 * fails closed.
 */
export function evaluateSignatures(result: CommandResult): SignatureReport {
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
    return {
      tool: SIGNATURE_TOOL,
      verdict: "passed",
      missing: missing.map((item) => `${item.name}@${item.version}`).sort(),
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
  if (summary) {
    const words = withoutCredentials(summary)
      .trim()
      .replace(/\s+/g, " ")
      .slice(0, 300);
    return {
      tool: SIGNATURE_TOOL,
      verdict: "unavailable",
      missing: [],
      reason: `${typeof code === "string" ? `${excerpt(code)}: ` : ""}${words} (${exit})`,
    };
  }
  throw gate(
    "UPDATE_FAILED",
    "signature",
    `the registry signature check returned no report (${exit}): ${excerpt(result.stderr || result.stdout)}`,
    "Restore npm and registry access for the build; releases are not produced from an unreadable signature check",
  );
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
