# Release artifact contract

What a release archive contains, how it is verified, and what CI proves about how it was built. This page is part of the [release guide](../release.md); building and signing are in the [owner workflow](owner-workflow.md).

## Artifact layout

Each target produces one deterministic `<id>-<version>-<target>.tar.gz` with a single root directory of the same name, and a `<archive>.sha256` sidecar in `sha256sum` format:

```text
acmecode-1.1.0-linux-x64/
  payload/                          the v0.1 payload, byte for byte as piship build produces it
  release.json                      piship-release/v1 metadata
  sbom.spdx.json                    SPDX 2.3 JSON
  licenses/THIRD_PARTY_NOTICES.txt  license and notice files of every installed package
  licenses/index.json               piship-notices/v1 machine-readable index
  vulnerabilities.json              piship-vulnerabilities/v1 scan result and verdict, with a packages entry per vendored Pi package
  checksums.txt                     sha256sum lines for every file above except payload/, plus payload/metadata/inventory.json
  install.sh, install.ps1           install this release for the current user
```

The payload's own `metadata/inventory.json` covers every payload file, so `checksums.txt` plus the inventory cover the whole release. `release.json` records the distribution ID, name, version, command, and deployment mode; the PiShip version; the Pi package, version, and its compatibility status, the weakest of the distribution's deployment surface, the `governance` surface when the distribution declares governance (every `piship/v1alpha3` or later manifest does), and the `lifecycle` surface, with each surface's status; the manifest and lock schemas and the lock SHA-256; the target; the channel it was built for; the creation time; its qualification (`qualified`, recorded by releases built since the field was added); the payload inventory digest and file count; the local state schemas this PiShip version reads; the passed tests; the SBOM digest and package count; the vulnerability verdict and counts; the registry signature verdict and any packages without signatures; and a Pi attribution line. Distribution, PiShip, and Pi versions are recorded separately.

The archive is plain ustar in gzip at zlib level 6: entries are sorted by byte order, with a fixed modification time (`SOURCE_DATE_EPOCH` or 0), owner 0, and mode `0755` for directories, `install.sh`, and payload launchers or `0644` otherwise; the gzip header's time and OS bytes are normalized. Symbolic links and special files are refused when archiving. Extraction accepts only regular files and directories under the expected root, refuses absolute, `..`, drive-letter, control-character, and (on Windows) reserved or ill-formed names, and stops at 2 GiB or 200,000 entries.

## Verifying a release

`piship verify-release <archive|release-dir>` is the full consumer check, and also runs inside `sign-channel`. `install.sh`, `install.ps1`, `piship install`, and every update do not run it: they hash the archive and each file in the same pass that extracts it and compare them with the signed or expected bindings and the payload inventory, without the separate full verification (the checksums file, SBOM, notices, and scan results), which stays an explicit step for CI, `doctor`, and diagnosis. It fails with `INTEGRITY_FAILED` unless:

- For an archive: its SHA-256 matches `--sha256` when given and the `.sha256` sidecar when present, and it extracts cleanly under the rules above.
- `checksums.txt` lists every required release file, each file matches, and no listed path escapes the release root.
- Every payload file matches the payload inventory, with no missing or extra files, and the packaged manifest, lock, and npm lock agree with each other. The target need not be this machine unless the release is being installed.
- `release.json` agrees with the payload: distribution ID, version, command, Pi and PiShip versions, lock schema and digest, inventory digest, and target. When it records a qualification, that is `qualified`; a release built before the field existed omits it. A directory that holds a payload but no `release.json`, such as the output of `piship build`, is an unqualified local build and is refused as such.
- The SBOM lists exactly the packages installed in the payload, by name, version, and payload path, each with a `DEPENDS_ON` relationship; the notices index covers every SBOM package.
- The recorded vulnerability verdict is `passed` and the required tests are recorded as passed.

These checks prove the release is complete and internally consistent. They do not prove who built it: anyone can produce a consistent release. Publisher identity comes from the channel signature for updates, and from build provenance for CI-built artifacts. `--json` prints `release.json`.

## Runtime release

`piship runtime-release [--out <dir>]` builds the distribution-independent PiShip runtime for this machine's target as `piship-runtime-<PiShip version>-<target>.tar.gz` (with a `.sha256` sidecar), by the same archive rules as a release. It is the bundled, stripped runtime (Pi, the locked npm closure, the `piship.mjs` CLI, and `fd` and `rg` at PiShip's catalog versions under `payload/tools/`) with no manifest, lock, resources, or branded command, so it doubles as the admin tooling download. Its layout:

```text
piship-runtime-0.13.0-linux-x64/
  payload/                          the runtime tree, metadata/{target,inventory,search-tools}.json, piship.mjs
  runtime.json                      piship-runtime/v1 metadata
  sbom.spdx.json, licenses/THIRD_PARTY_NOTICES.txt, licenses/index.json, vulnerabilities.json
  checksums.txt                     sha256sum lines for every file above except payload/, plus payload/metadata/inventory.json
```

`runtime.json` records the PiShip version, the Pi package and version with its compatibility status, the digest of the payload's `package-lock.json` (`npmLockSha256`), the target, the minimum Node, the bundled search tool versions, the inventory digest and file count, the state schemas, the qualification, the passed tests, and the SBOM, notices, vulnerability, and signature results. A pack binds to the PiShip version, Pi version, and `npmLockSha256`.

`piship verify-release` accepts a runtime archive or directory, chosen by whether `runtime.json` or `release.json` is at its root. It applies the release checks to the runtime: the archive digest, `checksums.txt`, every payload file against the inventory, no entries beyond the expected ones, `runtime.json` against the payload (the target, the npm lock digest, the inventory digest, the PiShip version against the payload's `@piship/core`, the Pi version against its npm lock, the search tool versions), the SBOM, the notices, the vulnerability verdict, and the recorded tests. A payload with a `piship.lock`, `piship.yaml`, `resources`, or `bin` is refused. The target need not be this machine to verify; a caller that installs or composes with the runtime requires it. `piship reproducibility` compares two runtime archives the same way as two releases.

`release-candidate` builds the runtime on every evidenced target beside the three distributions, and it gets the same two independent builds, reproducibility comparison, build provenance attestation, fresh-runner verification with the separately built CLI, tamper rejection, and evidence check. It has no install job: there is no shipped install script, and `piship.mjs` runs from the extracted archive. Verify one the same way:

```bash
gh attestation verify piship-runtime-0.13.0-linux-x64.tar.gz --repo tc3oliver/piship \
  --signer-workflow tc3oliver/piship/.github/workflows/release-candidate.yml \
  --source-ref refs/heads/main
node packages/cli/dist/bin.js verify-release piship-runtime-0.13.0-linux-x64.tar.gz
```

## Company Pack

`piship pack <manifest> --runtime <runtime-archive>...` builds `<id>-<version>-pack.tar.gz` (with a `.sha256` sidecar), by the same deterministic archive rules, and the same inputs give the same bytes. It has no per-target bytes:

```text
acmecode-1.2.0-pack/
  pack/                  piship.yaml, piship.lock, the locked resources, piship.lock.d/packages/<id>/,
                         and pi-packages/<id>/ (the vendored pure-JavaScript Pi packages, with any pretranspile output)
  pack.json              piship-pack/v1
  install.sh, install.ps1
  checksums.txt          sha256sum lines for pack.json, the two scripts, and every file under pack/
```

`pack.json` records the distribution, the lock digest, the pack inventory digest, the Pi version and compatibility, the state schemas, the exact runtime binding (`pishipVersion`, `pi`, `npmLockSha256`, and per target the runtime archive's name, sha256, size, and inventory digest), `runtimeSettings` (what `release.bundle` and `release.strip` set to false were overridden), the `targets` the pack serves, and `excluded` (a target with the reason, for example the `sandbox` gate's text for `win32-x64` under `sandbox.required`). It has no timestamp and no signature: publish it through a signed channel (`sign-channel`, [update lifecycle](update-lifecycle.md#company-packs-in-a-channel)).

An install checks `checksums.txt` against every file (a file it does not list is refused), `pack/piship.lock` against `pack.json`, the runtime archive's digest and every runtime file against what the pack pins, and the composed payload against its lock, then runs the local acceptance check ([owner workflow](owner-workflow.md#installing-a-company-pack)). The receipt's `release.pack` and `release.runtime` record the digests, and a composed release has no `release.archiveSha256`. `verify-release <pack>` runs the same pack checks without installing (`checksums.txt`, `pack/piship.lock` against `pack.json`); the runtime archives it pins are checked by `sign-channel` and the install, and `inspect` and `diff` read a pack's lock only after those checks.

## Reproducibility

`piship reproducibility <release-a> <release-b> [--out report.json]` verifies both releases, refuses to compare different distributions, versions, or targets, and writes a `piship-reproducibility/v1` report. Payload equality is the claim: every declared payload path and SHA-256 must match, and the command exits 1 otherwise, listing the differing paths. Wrapper files (`release.json`, SBOM, notices, scan result, install scripts) and whole-archive equality are reported separately. Whether the build reused the runtime cache is not recorded in any of them: a cache hit, a miss, and a cold build give a byte-identical archive, `release.json`, and `checksums.txt`, and the cache result goes to stderr, the timing output, and an unsigned `<name>.build-info.json` beside the archive. A new vulnerability advisory published between two builds changes `vulnerabilities.json` without changing the payload. Equality is claimed only per target: `metadata/target.json` and native package files differ between targets by design.

In CI, the `release-candidate` workflow builds each target twice on separate runners, each from a fresh checkout and `npm ci`, with the same `SOURCE_DATE_EPOCH`, and fails unless `piship reproducibility` passes on the two archives ([Build provenance](#build-provenance)).

## SBOM, notices, and vulnerabilities

The SBOM is SPDX 2.3 JSON built by walking every `package.json` under the payload's `node_modules` and under each vendored Pi package's `pi-packages/<id>/node_modules`, including nested and scoped packages. A git or local Pi package's own files (`pi-packages/<id>/package`) are covered by the payload inventory, not listed as an SBOM package. Each package records its name, version, payload path (`sourceInfo: payload:<path>`), declared license when it is a simple SPDX expression (otherwise `NOASSERTION`), a `pkg:npm` purl, and, when the lock has them, its npm source URL and SHA-512 checksum: a runtime package's from `piship.lock`, and a vendored Pi package's dependency's from that package's own `package-lock.json`. The SBOM and the notices describe the logical dependency graph, not the files: a runtime bundled into a few files (recorded in `metadata/bundle.json`), a dependency several Pi packages share, and files placed from a shared store list the same packages, sources, checksums, and license text as the unbundled, unshared payload. The distribution itself is the described root package.

`licenses/THIRD_PARTY_NOTICES.txt` reproduces each package's `LICENSE`, `LICENCE`, `COPYING`, and `NOTICE` files from its package root. A package that ships none gets an explicit "No license file is shipped" entry with its declared license.

The dependency scan runs `npm audit --omit=dev --json` over the payload's npm lock, beside the root and workspace package manifests it was built from (so every runtime package, nested ones included, is reachable and none is treated as a development dependency), and applies `release.vulnerabilities`:

- A finding at or above `failOn` (`low`, `moderate`, `high`, or `critical`; default `high`) is blocking unless its advisory ID is listed in `allow` with an `expires` date that is today or later. Advisory IDs are the GHSA ID from the advisory URL, or `npm-<source>` otherwise.
- An expired exception no longer applies, so the build fails again until the dependency is fixed or the exception is reviewed and renewed.
- Findings below `failOn` are recorded as `below-threshold`.
- A scan that cannot run, for example without registry access, fails the build: there is no release without a scan.
- Each vendored Pi package lockfile is scanned the same way, against `release.vulnerabilities.registry` or the package's own registry. A managed release fails when no audit endpoint answers for a package; a personal release records a warning.

`vulnerabilities.json` keeps every finding with its status, and a `packages` list with each Pi package's scan time and findings or warning, so the result travels with the artifact. The scan reflects the advisory database at build time only.

## Build provenance

Release candidates are built by the `release-candidate` GitHub Actions workflow on each evidenced target (`linux-x64`, `darwin-arm64`, `win32-x64`) for three distributions: the managed demo (`acmecode`, from `examples/demo-company`), the personal example (`mypi`, from `examples/personal`), and the developer example (`devcode`, from `examples/developer`). Its jobs:

- `build` builds every target twice, as `first` and `second`, on separate runners. Each does a fresh checkout, `npm ci`, `npm run build`, and `piship release --channel candidate` for each distribution with `SOURCE_DATE_EPOCH` set to the commit time, and uploads the archives and their `.sha256` files as the workflow artifact `release-<target>-<build>`.
- `reproducibility` downloads both builds of a target and runs `piship reproducibility` on each distribution's two archives. The job fails unless the payloads are equal, and it uploads the report as `reproducibility-<distribution>-<target>`.
- `attest` creates a GitHub artifact attestation with `actions/attest-build-provenance` for the `first` archive of each target. This is a Sigstore keyless signature bound to the workflow identity and to the ref the run was for. The workflow runs only when a maintainer starts it (`workflow_dispatch`), alone or as the last stage of `Release qualification`, on the exact candidate commit; it does not run for pull requests or `main` pushes. Called from `Release qualification`, the attestation's signer workflow is still `release-candidate.yml`, so the verification below is unchanged.
- `verify` runs on a fresh runner per distribution and target that did not build the archive. It verifies the `first` archive with `piship verify-release --sha256`, and checks its attestation with `gh attestation verify --repo --signer-workflow --source-ref "$GITHUB_REF"` when one was made. It then requires rejection of tampered inputs: an archive with a flipped byte (by `verify-release` and by `gh attestation verify`), a wrong expected digest, and, each in a fresh extraction, a modified payload file, a modified `release.json`, and a modified `checksums.txt` line (`INTEGRITY_FAILED`). Last it runs `scripts/check-release-evidence.mjs` on the pristine extraction: the release is `qualified`, its tests and vulnerability verdict passed, every SBOM package has a notices entry, every vendored Pi package has an audit record in `vulnerabilities.json`, and a registry signature verdict is recorded; an `unavailable` verdict is printed as a warning in the job summary, and one that audited no package fails the job.
- `install` runs on a fresh runner per distribution and target. It installs the `first` archive with the shipped `install.sh` or `install.ps1` and runs the branded `version` (`acmecode version`, `mypi version`, or `devcode version`). For `mypi` and `devcode` it then runs the installed release's offline `--smoke` and `doctor`; the managed demo's `--smoke` and `doctor` need a sign-in and are covered by Portable E2E. Every `install` job also reports the installed file count of its release in the job summary (reported, not gated).

Only the `first` build is attested, verified, and installed. The `second` build exists only for the comparison. Artifacts are kept only as workflow artifacts.

The personal and developer examples need no sandbox, so every target builds each from a copy of `examples/personal` or `examples/developer` with its committed, reviewed `piship.lock` (and, for `devcode`, the `piship.lock.d` directory that holds the lock files of its six Pi packages; its `managed.piship.yaml` is left out of the copy). The developer example's `release` also runs the vulnerability audit of every package's locked closure, so it needs registry access. On `linux-x64` and `darwin-arm64` the workflow builds the demo from a copy of `examples/demo-company` with its committed, reviewed `piship.lock` and does not run `piship lock`, so the release `lock` gate proves that the committed lock is current. The demo requires the OS sandbox, which the `sandbox` gate refuses on `win32-x64`. The Windows candidate is therefore a variant built from a patched copy with `sandbox.required: false`, as the lifecycle E2E does, and its lock is generated in CI rather than reviewed and committed.

To check a downloaded candidate yourself:

```bash
gh attestation verify acmecode-1.1.0-linux-x64.tar.gz --repo tc3oliver/piship \
  --signer-workflow tc3oliver/piship/.github/workflows/release-candidate.yml \
  --source-ref refs/heads/main
node packages/cli/dist/bin.js verify-release acmecode-1.1.0-linux-x64.tar.gz
```

A run dispatched on another branch carries a valid attestation from the same workflow that records its own ref (`refs/heads/<branch>`), and runs from before v0.5, when the workflow also ran for pull requests, recorded `refs/pull/<n>/merge`. Accept an archive as a `main` build only when verification with `--source-ref refs/heads/main` passes. Without `--source-ref`, branch and pull request builds are accepted too. Without `--signer-workflow`, an attestation from any workflow in the repository is accepted.

The attestation proves which workflow run built the archive and for which ref. It is not a code review of the archive's content, and it depends on the integrity of GitHub Actions and the repository's workflow files.

## Known limitations

- There is no macOS notarization or code signing, and no Windows Authenticode signing. Release archives and their scripts may be flagged or quarantined by the operating system.
- The local PiShip workspace packages are linked, not downloaded, so they are left out of the lock's package list; the payload inventory and the archive digest cover them. Any other package without an integrity value fails the `source` gate. Pi 1.0.0's own shrinkwrap omitted integrity for its seven `@earendil-works` packages other than `pi-coding-agent`, so the root npm lock carried the registry's published sha512 for them; Pi 1.0.3 ships no shrinkwrap, and every Pi package is an ordinary npm lock entry with its integrity. A Pi upgrade must re-check this.
- Packages that ship no license or notice file are listed with their declared license only.
- `npm audit signatures` runs once, over the payload's own `node_modules`; the trees vendored under `pi-packages/<id>` are checked for integrity and advisories, not for registry signatures. The payload keeps the workspaces of its root `package.json` but not the workspace packages, so the check puts their manifests in place while npm runs; without them npm reaches no runtime package and reports "found no dependencies to audit" (the v0.9.1 release candidates recorded `unavailable` for that reason). A check that cannot reach the registry or the Sigstore trust root records `unavailable` with its reason and does not fail the build. An attestations response that is not JSON is different: it is retried twice with an empty npm cache and then fails the build.
- The vulnerability verdict reflects `npm audit` and its advisory database at build time; it is not rechecked at install or update.
