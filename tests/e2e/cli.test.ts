import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { PISHIP_VERSION, shellArg, verifySignature } from "@piship/core";
import { LATEST_SCHEMA } from "@piship/schema";
import { afterEach, describe, expect, it } from "vitest";
import { windowsArgv } from "../helpers/distribution.js";
import { withFakeNpm } from "../helpers/fake-npm.js";

const root = fileURLToPath(new URL("../../", import.meta.url));
const bin = join(root, "packages/cli/dist/bin.js");
const temporary: string[] = [];
function cli(...args: string[]) {
  return spawnSync(process.execPath, [bin, ...args], {
    cwd: root,
    encoding: "utf8",
  });
}
function createAmbientResources(root: string): void {
  const homes = [
    join(root, "state", "mypi", "agent"),
    join(root, "home", ".pi", "agent"),
    join(root, ".pi"),
  ];
  for (const home of homes) {
    // The personal template loads a project theme (passive context), so the
    // placeholder one would be read and rejected. Only the user-level
    // themes are ambient here; the personal template also loads a project's
    // skills, prompts, and instructions, so those are left out of the project
    // home. Project extensions stay unloaded because a headless launch
    // resolves `ask` to deny.
    const projectHome = home === join(root, ".pi");
    if (!projectHome) {
      const skill = join(home, "skills", "ambient");
      mkdirSync(skill, { recursive: true });
      writeFileSync(
        join(skill, "SKILL.md"),
        "---\nname: ambient\ndescription: Must not load\n---\n",
      );
    }
    for (const [directory, filename, content] of [
      ["extensions", "ambient.ts", "export default function ambient() {}\n"],
      ["prompts", "ambient.md", "Ambient prompt\n"],
      ["themes", "ambient.json", "{}\n"],
    ] as const) {
      if (projectHome && (directory === "themes" || directory === "prompts"))
        continue;
      mkdirSync(join(home, directory), { recursive: true });
      writeFileSync(join(home, directory, filename), content);
    }
    if (!projectHome)
      writeFileSync(join(home, "AGENTS.md"), "Ambient instructions\n");
  }
  for (const skill of [join(root, "home", ".agents", "skills", "ambient")]) {
    mkdirSync(skill, { recursive: true });
    writeFileSync(
      join(skill, "SKILL.md"),
      "---\nname: ambient\ndescription: Must not load\n---\n",
    );
  }
}
afterEach(() => {
  for (const path of temporary.splice(0))
    rmSync(path, { recursive: true, force: true });
}, 180000);
describe("CLI", () => {
  it("prints help/version and requires init target", () => {
    expect(cli("--help").stdout).toContain("Usage: piship <command>");
    expect(cli("--version").stdout.trim()).toBe(PISHIP_VERSION);
    expect(cli("init").status).toBe(2);
  });
  it.each([
    ["personal", []],
    ["managed", ["--managed"]],
  ])(
    "initializes a valid %s distribution on the latest schema",
    (mode, flags) => {
      const temp = mkdtempSync(join(tmpdir(), "piship-init-"));
      temporary.push(temp);
      const manifest = join(temp, "new-agent", "piship.yaml");
      expect(cli("init", join(temp, "new-agent"), ...flags).status).toBe(0);
      expect(readFileSync(manifest, "utf8")).toMatch(
        new RegExp(
          `^# yaml-language-server: \\$schema=\\S+\nschema: ${LATEST_SCHEMA}\n`,
        ),
      );
      // The test environment makes `init` leave out the bundled fd and rg, so
      // the `lock` below needs no download from GitHub.
      expect(readFileSync(manifest, "utf8")).not.toContain("searchTools");
      const validated = cli("validate", manifest);
      expect(validated.status, validated.stderr).toBe(0);
      expect(validated.stdout).toContain(
        `Schema ${LATEST_SCHEMA}, mode ${mode}.`,
      );
      const locked = cli("lock", manifest);
      expect(locked.status, locked.stderr).toBe(0);
      const lock = JSON.parse(
        readFileSync(join(temp, "new-agent", "piship.lock"), "utf8"),
      ) as {
        schema: string;
        manifest: { schema: string };
        governance?: unknown;
        updates?: { trust: Record<string, unknown>; source?: string };
      };
      expect(lock.schema).toBe("piship-lock/v1");
      expect(lock.manifest.schema).toBe(LATEST_SCHEMA);
      expect(lock.governance).toBeDefined();
      expect(lock.updates?.trust).toEqual({});
      expect(lock.updates?.source).toBeUndefined();
      expect(cli("migrate", manifest).stdout).toContain(
        `Already ${LATEST_SCHEMA}`,
      );
      expect(cli("inspect", manifest, "--json").stdout).toContain(
        '"id": "new-agent"',
      );
    },
    180000,
  );
  it("diffs the locks of two builds of a distribution", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-diff-"));
    temporary.push(temp);
    const before = join(temp, "before");
    const after = join(temp, "after");
    for (const target of [before, after])
      cpSync(join(root, "examples/demo-company"), target, { recursive: true });
    const manifest = join(after, "piship.yaml");
    const source = readFileSync(manifest, "utf8");
    const bumped = source.replace(
      /^ {2}version: 1\.0\.0$/m,
      "  version: 1.1.0",
    );
    expect(bumped).not.toBe(source);
    writeFileSync(manifest, bumped);
    writeFileSync(
      join(after, "resources", "AGENTS.md"),
      `${readFileSync(join(after, "resources", "AGENTS.md"), "utf8")}\nChanged.\n`,
    );
    for (const target of [before, after])
      expect(cli("lock", join(target, "piship.yaml")).status).toBe(0);
    const beforeLock = join(before, "piship.lock");
    const afterLock = join(after, "piship.lock");
    const text = cli("diff", beforeLock, afterLock);
    expect(text.status, text.stderr).toBe(0);
    expect(text.stdout).toContain("acmecode 1.0.0 -> 1.1.0");
    expect(text.stdout).toContain("resources/AGENTS.md");
    const json = cli("diff", beforeLock, afterLock, "--json");
    expect(json.status, json.stderr).toBe(0);
    const report = JSON.parse(json.stdout) as {
      schema: string;
      before: { id: string; version: string };
      after: { id: string; version: string };
      risk: string;
      changes: { area: string; kind: string; item: string }[];
    };
    expect(report.schema).toBe("piship-diff/v1");
    expect(report.before).toMatchObject({ id: "acmecode", version: "1.0.0" });
    expect(report.after).toMatchObject({ id: "acmecode", version: "1.1.0" });
    expect(report.risk).not.toBe("none");
    expect(report.changes).toContainEqual(
      expect.objectContaining({
        kind: "changed",
        item: expect.stringContaining("resources/AGENTS.md"),
      }),
    );
    const same = cli("diff", beforeLock, beforeLock, "--json");
    expect(same.status).toBe(0);
    expect(JSON.parse(same.stdout)).toMatchObject({
      risk: "none",
      changes: [],
    });
    // Manifests resolve through their current lock.
    expect(cli("diff", join(before, "piship.yaml"), manifest).stdout).toContain(
      "1.0.0 -> 1.1.0",
    );
    // A lock kept under another name is still read as a lock.
    const kept = join(temp, "previous-release.json");
    cpSync(beforeLock, kept);
    const renamed = cli("diff", kept, afterLock);
    expect(renamed.status, renamed.stderr).toBe(0);
    expect(renamed.stdout).toContain("acmecode 1.0.0 -> 1.1.0");
    expect(cli("diff", beforeLock).status).toBe(2);
    expect(cli("diff", beforeLock, afterLock, "--yaml").status).toBe(2);
    // The managed demo needs sign-in. The test state has none yet, so the
    // failure names the built command to sign in with, not an installed one.
    const testEnv: NodeJS.ProcessEnv = {
      ...process.env,
      PISHIP_STATE_HOME: join(temp, "state"),
      HOME: join(temp, "home"),
      USERPROFILE: join(temp, "home"),
      ACMECODE_OIDC_ISSUER: "https://id.acme.example",
      ACMECODE_OIDC_CLIENT_ID: "acmecode",
      ACMECODE_CREDENTIAL_BROKER_URL: "https://broker.acme.example/issue",
      ACMECODE_CREDENTIAL_REVOKE_URL: "https://broker.acme.example/revoke",
      ACMECODE_LLM_GATEWAY_URL: "https://llm.acme.example/v1",
    };
    delete testEnv.PISHIP_BUILD_INPUT;
    // Unset variables: whoever runs the test build sets them, so the
    // failure does not stop at the branded "Ask your administrator".
    const unsetEnv = { ...testEnv };
    for (const name of Object.keys(unsetEnv))
      if (name.startsWith("ACMECODE_")) delete unsetEnv[name];
    const unset = spawnSync(process.execPath, [bin, "test", manifest], {
      cwd: temp,
      encoding: "utf8",
      env: unsetEnv,
    });
    expect(unset.status).toBe(1);
    expect(unset.stderr).toContain("CONFIG_UNAVAILABLE");
    expect(unset.stderr).toContain(
      "For this test build, set them in this shell",
    );
    const tested = spawnSync(process.execPath, [bin, "test", manifest], {
      cwd: temp,
      encoding: "utf8",
      env: testEnv,
    });
    expect(tested.status).toBe(1);
    expect(tested.stderr).toContain("IDENTITY_REQUIRED");
    expect(tested.stderr).toContain("This build is not installed");
    // The branded "Run acmecode login" names a command not installed yet.
    expect(tested.stderr).not.toContain("Action: Run acmecode login");
    expect(tested.stderr).toMatch(
      /node '?"?[^\n]*dist[\\/]acmecode[\\/]bin[\\/]acmecode'?"? login, then run .* test /,
    );
  }, 180000);
  it("dev validates, builds from source, and launches the isolated command headlessly", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-dev-"));
    temporary.push(temp);
    const manifest = join(temp, "dev-agent", "piship.yaml");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      PISHIP_STATE_HOME: join(temp, "state"),
      HOME: join(temp, "home"),
      USERPROFILE: join(temp, "home"),
    };
    delete env.PISHIP_BUILD_INPUT;
    const dev = (...args: string[]) =>
      spawnSync(process.execPath, [bin, ...args], {
        cwd: temp,
        env,
        encoding: "utf8",
      });
    expect(dev("init", join(temp, "dev-agent")).status).toBe(0);
    expect(dev("dev", manifest, "--unknown").status).toBe(2);
    // `build` keeps requiring a lock: without one nothing is built.
    const unlocked = dev("build", manifest);
    expect(unlocked.status).toBe(1);
    expect(unlocked.stderr).toContain("Lockfile missing");
    expect(existsSync(join(temp, "dist", "dev-agent"))).toBe(false);
    // `dev` creates the lock that was never written, and says so.
    createAmbientResources(temp);
    // Ambient Pi and workspace resources must not reach the isolated launch.
    createAmbientResources(temp);
    const result = dev("dev", manifest, "--smoke");
    expect(result.status, result.stderr).toBe(0);
    expect(result.stderr).toContain(
      `Created ${join(temp, "dev-agent", "piship.lock")}: none existed`,
    );
    expect(existsSync(join(temp, "dev-agent", "piship.lock"))).toBe(true);
    expect(JSON.parse(result.stdout)).toMatchObject({
      skills: [],
      extensions: 0,
    });
    expect(
      existsSync(join(temp, "dist", "dev-agent", "metadata", "inventory.json")),
    ).toBe(true);
    expect(existsSync(join(temp, "state", "dev-agent"))).toBe(true);
    // A current lock is used as it is.
    expect(dev("dev", manifest, "--smoke").stderr).not.toContain("piship.lock");
    // A resource change after locking is relocked by `dev` (nothing needs the
    // network) and refused by `build`, which requires a lock that is current.
    writeFileSync(join(temp, "dev-agent", "resources", "AGENTS.md"), "edit\n");
    const stale = dev("build", manifest);
    expect(stale.status).toBe(1);
    expect(stale.stderr).toContain("Lockfile is stale");
    const relocked = dev("dev", manifest, "--smoke");
    expect(relocked.status, relocked.stderr).toBe(0);
    expect(relocked.stderr).toContain(
      `Relocked ${join(temp, "dev-agent", "piship.lock")}: the manifest`,
    );
    expect(dev("build", manifest).status).toBe(0);
  }, 360000);
  it("installs after piship test or doctor without --use-existing-state, and only once", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-first-run-"));
    temporary.push(temp);
    const directory = join(temp, "first-run");
    const manifest = join(directory, "piship.yaml");
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      PISHIP_STATE_HOME: join(temp, "state"),
      PISHIP_INSTALL_HOME: join(temp, "install"),
      PISHIP_BIN_HOME: join(temp, "bin"),
      HOME: join(temp, "home"),
      USERPROFILE: join(temp, "home"),
    };
    delete env.PISHIP_BUILD_INPUT;
    const run = (...args: string[]) =>
      spawnSync(process.execPath, args, { cwd: temp, env, encoding: "utf8" });
    // The documented first run: init, lock, build, test, install.
    expect(run(bin, "init", directory, "--personal").status).toBe(0);
    expect(run(bin, "lock", manifest).status).toBe(0);
    const built = run(bin, "build", manifest);
    expect(built.status, built.stderr).toBe(0);
    // The next step names the real command, not a `piship` that is not on PATH.
    expect(built.stdout).toMatch(/^Next: node .*piship\.mjs"? install /m);
    expect(built.stdout).toContain(
      `; node ${shellArg(bin)} test ${shellArg(manifest)} runs the acceptance smoke first`,
    );
    // A local build says it is not the qualified artifact, beside its output.
    expect(built.stderr).toContain("unqualified local build");
    expect(built.stderr).toContain(
      `Run node ${shellArg(bin)} release ${shellArg(manifest)} `,
    );
    expect(
      JSON.parse(
        readFileSync(
          join(temp, "dist", "first-run.piship-qualification.json"),
          "utf8",
        ),
      ),
    ).toMatchObject({ qualification: "unqualified-local" });
    const verified = run(
      bin,
      "verify-release",
      join(temp, "dist", "first-run"),
    );
    expect(verified.status).toBe(1);
    expect(verified.stderr).toContain("unqualified local build, not a release");
    const tested = run(bin, "test", manifest);
    expect(tested.status, tested.stderr).toBe(0);
    expect(existsSync(join(temp, "state", "first-run"))).toBe(true);
    const payload = join(temp, "dist", "first-run");
    const manager = join(payload, "piship.mjs");
    const installed = run(manager, "install", payload);
    expect(installed.status, installed.stderr).toBe(0);
    // The build on this machine already said what it is; the install does not
    // repeat it. A personal distribution signs in inside Pi.
    expect(installed.stderr).not.toContain("unqualified local build");
    expect(installed.stdout).toContain("sign in inside Pi with /login");
    // Once installed, the state is the install's: its marker names the
    // distribution, so installing again after an uninstall adopts it as this
    // distribution's own, with no flag and no longer as test state.
    expect(run(manager, "uninstall", "first-run").status).toBe(0);
    const again = run(manager, "install", payload);
    expect(again.status, again.stderr).toBe(0);
    // `piship doctor` on the build folder marks the state it creates as test
    // state too, so a first install after it adopts that state.
    const fresh: NodeJS.ProcessEnv = {
      ...env,
      PISHIP_STATE_HOME: join(temp, "doctor-state"),
      PISHIP_INSTALL_HOME: join(temp, "doctor-install"),
      PISHIP_BIN_HOME: join(temp, "doctor-bin"),
    };
    const afterDoctor = (...args: string[]) =>
      spawnSync(process.execPath, args, {
        cwd: temp,
        env: fresh,
        encoding: "utf8",
      });
    const doctor = afterDoctor(bin, "doctor", payload);
    expect(doctor.status, doctor.stderr).toBe(0);
    expect(existsSync(join(temp, "doctor-state", "first-run"))).toBe(true);
    const adopted = afterDoctor(manager, "install", payload);
    expect(adopted.status, adopted.stderr).toBe(0);
  }, 360000);
  it("installs a relocated payload, resumes Pi, diagnoses tampering, and removes only owned files", () => {
    const qualification = process.env.PISHIP_E2E_QUALIFICATION === "1";
    const temp = mkdtempSync(join(tmpdir(), "piship-install-"));
    temporary.push(temp);
    const example = join(temp, "example");
    cpSync(join(root, "examples/personal"), example, { recursive: true });
    const manifest = join(example, "piship.yaml");
    expect(cli("validate", manifest).stdout).toContain("Manifest is valid.");
    expect(cli("lock", manifest).status).toBe(0);
    const originalLock = readFileSync(join(example, "piship.lock"), "utf8");
    expect(originalLock).toContain("resources/extensions/demo/helper.ts");
    expect(cli("lock", manifest).status).toBe(0);
    expect(readFileSync(join(example, "piship.lock"), "utf8")).toBe(
      originalLock,
    );
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      PISHIP_INSTALL_HOME: join(temp, "install's"),
      PISHIP_BIN_HOME: join(temp, "bin"),
      PISHIP_STATE_HOME: join(temp, "state"),
      HOME: join(temp, "home"),
      USERPROFILE: join(temp, "home"),
      PISHIP_DEBUG_TIMING: "1",
    };
    delete env.PISHIP_BUILD_INPUT;
    const localCli = (...args: string[]) =>
      spawnSync(process.execPath, [bin, ...args], {
        cwd: temp,
        env,
        encoding: "utf8",
      });
    const acceptance = spawnSync(process.execPath, [bin, "test", manifest], {
      cwd: temp,
      env: { ...env, PISHIP_STATE_HOME: join(temp, "acceptance-state") },
      encoding: "utf8",
    });
    expect(acceptance.status, acceptance.stderr).toBe(0);
    expect(acceptance.stdout).toContain("Personal acceptance passed");
    // The payload test built is the one to install; no build in between.
    expect(acceptance.stdout).toMatch(/^Next: node .*piship\.mjs"? install /m);
    expect(acceptance.stdout).not.toMatch(/^Next: .* build /m);
    process.stderr.write(acceptance.stderr);
    const built = join(temp, "dist", "mypi");
    expect(
      readFileSync(join(built, "resources", "resources", "AGENTS.md"), "utf8"),
    ).toContain("MyPi");
    expect(readFileSync(join(built, "bin", "mypi"), "utf8")).toContain(
      "launchPiDistribution",
    );
    expect(readFileSync(join(built, "bin", "mypi.cmd"), "utf8")).toContain(
      "node",
    );
    if (process.platform !== "win32")
      expect(statSync(join(built, "bin", "mypi")).mode & 0o111).not.toBe(0);
    const firstInventory = readFileSync(
      join(built, "metadata", "inventory.json"),
    );
    const spare = join(temp, "spare-build");
    if (qualification) {
      renameSync(built, spare);
      const secondBuild = localCli("build", manifest);
      expect(secondBuild.status, secondBuild.stderr).toBe(0);
      process.stderr.write(secondBuild.stderr);
      expect(readFileSync(join(built, "metadata", "inventory.json"))).toEqual(
        firstInventory,
      );
    }
    const helper = join(
      example,
      "resources",
      "extensions",
      "demo",
      "helper.ts",
    );
    const originalHelper = readFileSync(helper);
    writeFileSync(helper, 'export const helper = "changed";\n');
    expect(localCli("build", manifest).stderr).toContain("stale");
    expect(localCli("lock", manifest).status).toBe(0);
    expect(readFileSync(join(example, "piship.lock"), "utf8")).not.toBe(
      originalLock,
    );
    writeFileSync(helper, originalHelper);
    expect(localCli("lock", manifest).status).toBe(0);
    const relocated = join(temp, "relocated");
    renameSync(built, relocated);
    let manager = join(relocated, "piship.mjs");
    const command = (...args: string[]) =>
      spawnSync(process.execPath, [manager, ...args], {
        cwd: temp,
        env,
        encoding: "utf8",
      });
    const installed = command("install", relocated);
    expect(installed.status, installed.stderr).toBe(0);
    process.stderr.write(installed.stderr);
    expect(command("install", relocated).stderr).toContain("collision");
    rmSync(relocated, { recursive: true, force: true });
    rmSync(example, { recursive: true, force: true });
    manager = join(temp, "install's", "apps", "mypi", "1.0.0", "piship.mjs");
    expect(command("inspect", "mypi").status).toBe(0);
    createAmbientResources(temp);
    const installedCommand = join(
      temp,
      "bin",
      process.platform === "win32" ? "mypi.cmd" : "mypi",
    );
    const launch = () =>
      process.platform === "win32"
        ? spawnSync("cmd.exe", windowsArgv(installedCommand, ["--smoke"]), {
            cwd: temp,
            env,
            encoding: "utf8",
            windowsVerbatimArguments: true,
          })
        : spawnSync(installedCommand, ["--smoke"], {
            cwd: temp,
            env,
            encoding: "utf8",
          });
    const first = launch();
    expect(first.status, first.stderr).toBe(0);
    expect(first.stderr).not.toContain("verifyPayload:");
    console.info(first.stderr.trim());
    const brandedVersion =
      process.platform === "win32"
        ? spawnSync("cmd.exe", windowsArgv(installedCommand, ["--version"]), {
            cwd: temp,
            env,
            encoding: "utf8",
            windowsVerbatimArguments: true,
          })
        : spawnSync(installedCommand, ["--version"], {
            cwd: temp,
            env,
            encoding: "utf8",
          });
    expect(brandedVersion.status, brandedVersion.stderr).toBe(0);
    expect(brandedVersion.stdout).toContain("MyPi 1.0.0");
    expect(brandedVersion.stdout).toContain(`PiShip ${PISHIP_VERSION}`);
    expect(brandedVersion.stdout).toContain("Pi 1.11.0 by Earendil Works");
    const brandedHelp =
      process.platform === "win32"
        ? spawnSync("cmd.exe", windowsArgv(installedCommand, ["--help"]), {
            cwd: temp,
            env,
            encoding: "utf8",
            windowsVerbatimArguments: true,
          })
        : spawnSync(installedCommand, ["--help"], {
            cwd: temp,
            env,
            encoding: "utf8",
          });
    expect(brandedHelp.status, brandedHelp.stderr).toBe(0);
    expect(brandedHelp.stdout).toContain("MyPi personal distribution");
    // Pi-native sign-in happens inside the session: branded login and
    // logout would always refuse, so help never advertises them.
    expect(brandedHelp.stdout).not.toMatch(/(^|\s)log(in|out)(\s|$)/m);
    expect(brandedHelp.stdout).toContain(
      "start mypi, then use /login and /logout, and /model",
    );
    expect(brandedHelp.stdout).toContain(
      "doctor [--json] | models [--json] | version",
    );
    expect(brandedHelp.stdout).toContain("config explain [--json]");
    expect(brandedHelp.stdout).toContain("update [--channel <name>]");
    const firstResult = JSON.parse(first.stdout) as {
      sessionId: string;
      resumed: boolean;
      safeTool: string;
      extensionPaths: string[];
      instructions: string[];
      agentDir: string;
    };
    expect(firstResult).toMatchObject({
      resumed: false,
      safeTool: "read",
      skills: ["demo-skill"],
      extensions: 1,
      prompts: ["demo"],
      themes: ["mypi"],
    });
    expect(firstResult.agentDir).toContain(join(temp, "state", "mypi"));
    const physicalTemp = realpathSync(temp);
    expect(firstResult.instructions).toEqual([
      join(
        physicalTemp,
        "install's",
        "apps",
        "mypi",
        "1.0.0",
        "resources",
        "resources",
        "AGENTS.md",
      ),
    ]);
    expect(firstResult.extensionPaths).toEqual([
      join(
        physicalTemp,
        "install's",
        "apps",
        "mypi",
        "1.0.0",
        "resources",
        "resources",
        "extensions",
        "demo",
      ),
    ]);
    expect(existsSync(join(temp, "home", ".pi", "agent", "auth.json"))).toBe(
      false,
    );
    const second = launch();
    expect(second.status, second.stderr).toBe(0);
    expect(JSON.parse(second.stdout)).toMatchObject({
      sessionId: firstResult.sessionId,
      resumed: true,
      skills: ["demo-skill"],
      extensions: 1,
      prompts: ["demo"],
      themes: ["mypi"],
    });
    expect(command("doctor", "mypi").status).toBe(0);
    const relocatedBuilder = (...args: string[]) =>
      spawnSync(process.execPath, [join(spare, "piship.mjs"), ...args], {
        cwd: temp,
        env,
        encoding: "utf8",
      });
    if (qualification) {
      const otherRoot = join(temp, "other-agent");
      const otherManifest = join(otherRoot, "piship.yaml");
      expect(relocatedBuilder("init", otherRoot).status).toBe(0);
      expect(relocatedBuilder("lock", otherManifest).status).toBe(0);
      const otherBuild = relocatedBuilder("build", otherManifest);
      expect(otherBuild.status, otherBuild.stderr).toBe(0);
      process.stderr.write(otherBuild.stderr);
      expect(command("install", join(temp, "dist", "other-agent")).status).toBe(
        0,
      );
      // The rest of the admin toolchain also runs from the relocated payload.
      const validated = relocatedBuilder("validate", otherManifest);
      expect(validated.status, validated.stderr).toBe(0);
      expect(validated.stdout).toContain("Manifest is valid.");
      const adminEnv = withFakeNpm({
        ...env,
        PISHIP_E2E_ADMIN_PASSPHRASE: "e2e-admin-pw",
      });
      const admin = (...args: string[]) =>
        spawnSync(process.execPath, [join(spare, "piship.mjs"), ...args], {
          cwd: temp,
          env: adminEnv,
          encoding: "utf8",
        });
      const keyFile = join(temp, "admin-keys", "channel.pem");
      const keygen = admin(
        "keygen",
        keyFile,
        "--id",
        "channel-a",
        "--encrypt",
        "--passphrase-env",
        "PISHIP_E2E_ADMIN_PASSPHRASE",
      );
      expect(keygen.status, keygen.stderr).toBe(0);
      expect(readFileSync(keyFile, "utf8")).toContain("ENCRYPTED");
      const publicKey = /Public key: (\S+)/.exec(keygen.stdout)?.[1] as string;
      const rootKeygen = admin(
        "keygen",
        join(temp, "admin-keys", "root.pem"),
        "--id",
        "root-a",
      );
      expect(rootKeygen.status, rootKeygen.stderr).toBe(0);
      const rootKey = /Public key: (\S+)/.exec(
        rootKeygen.stdout,
      )?.[1] as string;
      const trustRoot = admin(
        "trust-root",
        "init",
        "--key",
        `root-a=${rootKey}`,
        "--key",
        `channel-a=${publicKey}`,
        "--root-keys",
        "root-a",
        "--channel-keys",
        "channel-a",
        "--expires-days",
        "365",
      );
      expect(trustRoot.status, trustRoot.stderr).toBe(0);
      expect(trustRoot.stdout).toContain("bootstrap:");
      const releaseOut = join(temp, "admin-release");
      const release = admin("release", otherManifest, "--out", releaseOut);
      expect(release.status, release.stderr).toBe(0);
      const releases = join(releaseOut, "releases");
      const archiveName = readdirSync(releases).find((name) =>
        name.endsWith(".tar.gz"),
      );
      expect(archiveName).toMatch(/^other-agent-.*\.tar\.gz$/);
      const archive = join(releases, archiveName as string);
      expect(existsSync(archive)).toBe(true);
      const verifiedRelease = admin("verify-release", archive);
      expect(verifiedRelease.status, verifiedRelease.stderr).toBe(0);
      expect(verifiedRelease.stdout).toContain("other-agent");
      const channelDir = join(temp, "admin-channel");
      const signed = admin(
        "sign-channel",
        channelDir,
        archive,
        "--channel",
        "stable",
        "--key",
        keyFile,
        "--key-id",
        "channel-a",
        "--passphrase-env",
        "PISHIP_E2E_ADMIN_PASSPHRASE",
      );
      expect(signed.status, signed.stderr).toBe(0);
      // The metadata verifies against the public key keygen printed.
      expect(
        verifySignature(
          readFileSync(join(channelDir, "stable.json")),
          JSON.parse(readFileSync(join(channelDir, "stable.json.sig"), "utf8")),
          [{ id: "channel-a", publicKey }],
        ),
      ).toBe("channel-a");
      for (const result of [keygen, trustRoot, release, signed])
        expect(`${result.stdout}${result.stderr}`).not.toContain(
          "e2e-admin-pw",
        );
    }
    const otherLauncher = join(
      temp,
      "bin",
      process.platform === "win32" ? "other-agent.cmd" : "other-agent",
    );
    const launchOther = () =>
      process.platform === "win32"
        ? spawnSync("cmd.exe", windowsArgv(otherLauncher, ["--smoke"]), {
            cwd: temp,
            env,
            encoding: "utf8",
            windowsVerbatimArguments: true,
          })
        : spawnSync(otherLauncher, ["--smoke"], {
            cwd: temp,
            env,
            encoding: "utf8",
          });
    if (qualification) {
      const otherLaunch = launchOther();
      expect(otherLaunch.status, otherLaunch.stderr).toBe(0);
      expect(JSON.parse(otherLaunch.stdout)).toMatchObject({
        skills: [],
        extensions: 0,
      });
      expect(existsSync(join(temp, "state", "other-agent"))).toBe(true);
      expect(launch().status).toBe(0);
    }
    expect(existsSync(join(temp, "state", "mypi"))).toBe(true);
    expect(command("doctor", "mypi").status).toBe(0);
    const payload = join(temp, "install's", "apps", "mypi", "1.0.0");
    expect(readFileSync(join(payload, "piship.lock"), "utf8")).toBe(
      originalLock,
    );
    expect(
      JSON.parse(
        readFileSync(join(payload, "metadata", "inventory.json"), "utf8"),
      )["piship.lock"],
    ).toMatch(/^[a-f0-9]{64}$/);
    expect(existsSync(join(payload, "metadata", "distribution.json"))).toBe(
      false,
    );
    // Codemode loads its QuickJS sandbox and worker from the payload. Resolve
    // each dependency the way Node does, from the requiring package's
    // directory upward, so the check holds whether npm nested or hoisted it.
    const resolveFrom = (from: string, name: string): string => {
      for (let dir = from; dir.startsWith(payload); dir = dirname(dir)) {
        const candidate = join(dir, "node_modules", name);
        if (existsSync(candidate)) return candidate;
      }
      throw new Error(`${name} is not resolvable from ${from}`);
    };
    const codingAgent = resolveFrom(payload, "@earendil-works/pi-coding-agent");
    const codemode = resolveFrom(codingAgent, "@earendil-works/pi-codemode");
    for (const path of [
      join(resolveFrom(codemode, "quickjs-wasi"), "quickjs.wasm"),
      join(codemode, "dist", "runtime", "worker.js"),
    ])
      expect(existsSync(path), path).toBe(true);
    const resource = join(payload, "resources", "resources", "AGENTS.md");
    const original = readFileSync(resource);
    // An installed file may be a hard link to a read-only shared-store object
    // (the Windows default): replace the file, never write through it.
    const replace = (path: string, data: Buffer | string) => {
      rmSync(path, { force: true });
      writeFileSync(path, data);
    };
    replace(resource, "tampered\n");
    expect(command("doctor", "mypi").stderr).toContain("integrity mismatch");
    replace(resource, original);
    for (const path of [
      join(payload, "piship.lock"),
      join(payload, "piship.yaml"),
      join(
        payload,
        "node_modules",
        "@earendil-works",
        "pi-coding-agent",
        "dist",
        "index.js",
      ),
    ]) {
      const content = readFileSync(path);
      replace(path, Buffer.concat([content, Buffer.from("\n// altered\n")]));
      expect(command("doctor", "mypi").stderr).toContain("integrity mismatch");
      if (path === join(payload, "piship.lock"))
        expect(launch().status).toBe(1);
      replace(path, content);
    }
    const targetPath = join(payload, "metadata", "target.json");
    const inventoryPath = join(payload, "metadata", "inventory.json");
    const originalTarget = readFileSync(targetPath);
    const originalInventory = readFileSync(inventoryPath);
    writeFileSync(
      targetPath,
      JSON.stringify({ platform: "unsupported", arch: "unknown" }),
    );
    const changedInventory = JSON.parse(originalInventory.toString()) as Record<
      string,
      string
    >;
    changedInventory["metadata/target.json"] = createHash("sha256")
      .update(readFileSync(targetPath))
      .digest("hex");
    writeFileSync(
      inventoryPath,
      `${JSON.stringify(changedInventory, null, 2)}\n`,
    );
    expect(command("doctor", "mypi").stderr).toContain(
      "does not match this machine",
    );
    writeFileSync(targetPath, originalTarget);
    writeFileSync(inventoryPath, originalInventory);
    const uninstalled = command("uninstall", "mypi");
    expect(uninstalled.status).toBe(0);
    expect(uninstalled.stdout).toMatch(/To delete it, .*purge mypi --yes/);
    expect(existsSync(payload)).toBe(false);
    expect(existsSync(installedCommand)).toBe(false);
    expect(existsSync(join(temp, "state", "mypi"))).toBe(true);
    if (qualification) {
      expect(existsSync(otherLauncher)).toBe(true);
      expect(launchOther().status).toBe(0);
      // The installed manager removes its own install and state.
      const otherManager = spawnSync(
        process.execPath,
        [
          join(temp, "install's", "apps", "other-agent", "1.0.0", "piship.mjs"),
          "uninstall",
          "other-agent",
          "--purge",
          "--yes",
        ],
        { cwd: temp, env, encoding: "utf8" },
      );
      expect(otherManager.status, otherManager.stderr).toBe(0);
      expect(existsSync(otherLauncher)).toBe(false);
      expect(existsSync(join(temp, "state", "other-agent"))).toBe(false);
      expect(existsSync(join(temp, "state", "mypi"))).toBe(true);
      const movedEnv = {
        ...env,
        PISHIP_INSTALL_HOME: join(temp, "moved-install"),
        PISHIP_BIN_HOME: join(temp, "moved-bin"),
      };
      const movedCommand = (...args: string[]) =>
        spawnSync(process.execPath, [join(spare, "piship.mjs"), ...args], {
          cwd: temp,
          env: movedEnv,
          encoding: "utf8",
        });
      // The earlier install's marker names mypi: its state is adopted.
      const moved = movedCommand("install", spare);
      expect(moved.status, moved.stderr).toBe(0);
      const movedLauncher = join(
        temp,
        "moved-bin",
        process.platform === "win32" ? "mypi.cmd" : "mypi",
      );
      const resumed =
        process.platform === "win32"
          ? spawnSync("cmd.exe", windowsArgv(movedLauncher, ["--smoke"]), {
              cwd: temp,
              env: movedEnv,
              encoding: "utf8",
              windowsVerbatimArguments: true,
            })
          : spawnSync(movedLauncher, ["--smoke"], {
              cwd: temp,
              env: movedEnv,
              encoding: "utf8",
            });
      expect(resumed.status, resumed.stderr).toBe(0);
      expect(JSON.parse(resumed.stdout)).toMatchObject({
        sessionId: firstResult.sessionId,
        resumed: true,
      });
      const movedManager = (...args: string[]) =>
        spawnSync(
          process.execPath,
          [
            join(temp, "moved-install", "apps", "mypi", "1.0.0", "piship.mjs"),
            ...args,
          ],
          { cwd: temp, env: movedEnv, encoding: "utf8" },
        );
      expect(movedManager("uninstall", "mypi", "--purge").status).toBe(2);
      expect(existsSync(movedLauncher)).toBe(true);
      const removed = movedManager("uninstall", "mypi", "--purge", "--yes");
      expect(removed.status, removed.stderr).toBe(0);
      expect(existsSync(movedLauncher)).toBe(false);
      expect(existsSync(join(temp, "moved-install", "apps", "mypi"))).toBe(
        false,
      );
    } else {
      expect(localCli("purge", "mypi").status).toBe(2);
      expect(localCli("purge", "mypi", "--yes").status).toBe(0);
    }
    expect(existsSync(join(temp, "state", "mypi"))).toBe(false);
  }, 360000);
  it("rejects managed v1alpha1 manifests before lock or build output", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-managed-"));
    temporary.push(temp);
    const manifest = join(temp, "piship.yaml");
    writeFileSync(
      manifest,
      [
        "schema: piship/v1alpha1",
        "app:",
        "  id: managedblocked",
        "  name: Managed Blocked",
        "  command: managedblocked",
        "  version: 1.0.0",
        "runtime:",
        '  pi: "1.11.0"',
        "deployment:",
        "  mode: managed",
        "",
      ].join("\n"),
    );
    for (const command of ["validate", "lock", "build"]) {
      const result = cli(command, manifest);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain("deployment.mode");
      expect(result.stderr).toContain(
        "managed requires schema piship/v1alpha2",
      );
    }
    expect(existsSync(join(temp, "piship.lock"))).toBe(false);
    expect(existsSync(join(root, "dist/managedblocked"))).toBe(false);
  });
  it("fails validate like lock when a certified digest does not match", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-certified-"));
    temporary.push(temp);
    const example = join(temp, "demo-company");
    cpSync(join(root, "examples/demo-company"), example, { recursive: true });
    rmSync(join(example, "piship.lock"), { force: true });
    const manifest = join(example, "piship.yaml");
    const original = readFileSync(manifest, "utf8");
    const reviewed = /integrity: (sha256-[0-9a-f]{64})/.exec(original)?.[1];
    expect(reviewed).toBeDefined();
    const tampered = `sha256-${"0".repeat(64)}`;
    writeFileSync(manifest, original.replace(`${reviewed}`, tampered));
    for (const command of ["validate", "lock"]) {
      const result = cli(command, manifest);
      expect(result.status, command).toBe(1);
      expect(result.stderr).toContain("resources.skills.certified");
      expect(result.stderr).toContain("Integrity mismatch");
      expect(result.stderr).toContain("re-review it and update the integrity");
      expect(result.stdout).not.toContain("Manifest is valid");
    }
    expect(existsSync(join(example, "piship.lock"))).toBe(false);
    writeFileSync(manifest, original);
    expect(cli("validate", manifest).status).toBe(0);
    expect(existsSync(join(example, "piship.lock"))).toBe(false);
  }, 180000);
  it("rejects secret-looking values and fields without echoing them", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-secret-"));
    temporary.push(temp);
    const example = join(temp, "demo-company");
    cpSync(join(root, "examples/demo-company"), example, { recursive: true });
    const manifest = join(example, "piship.yaml");
    const original = readFileSync(manifest, "utf8");
    const token = ["ghp", "Z9y8X7w6V5u4T3s2R1q0"].join("_");
    writeFileSync(
      manifest,
      original.replace(
        "banner: AcmeCode managed demo distribution (fictional)",
        `banner: ${token}`,
      ),
    );
    const banner = cli("validate", manifest);
    expect(banner.status).toBe(1);
    expect(banner.stderr).toContain("app.banner");
    expect(banner.stderr).toContain("looks like secret material");
    expect(banner.stderr).not.toContain(token);
    writeFileSync(
      manifest,
      original.replace(
        "  liveCatalog: true\n",
        "  liveCatalog: true\n  apiKey: plain-value-123\n",
      ),
    );
    const field = cli("validate", manifest);
    expect(field.status).toBe(1);
    expect(field.stderr).toContain("inference.apiKey");
    expect(field.stderr).toContain(
      "Unknown field; secrets are not allowed in piship.yaml",
    );
    expect(field.stderr).not.toContain("plain-value-123");
    expect(field.stderr).not.toContain("REDACTED");
  });
  it("reports invalid Pi, missing resources, and YAML errors without a stack trace", () => {
    const temp = mkdtempSync(join(tmpdir(), "piship-errors-"));
    temporary.push(temp);
    const example = join(temp, "personal");
    cpSync(join(root, "examples/personal"), example, { recursive: true });
    const manifest = join(example, "piship.yaml");
    const original = readFileSync(manifest, "utf8");
    writeFileSync(manifest, original.replace('"1.11.0"', '"0.88.0"'));
    expect(cli("validate", manifest).stderr).toContain(
      "Pinned runtime: 1.11.0",
    );
    writeFileSync(
      manifest,
      original.replace("./resources/AGENTS.md", "./resources/missing.md"),
    );
    expect(cli("validate", manifest).stderr).toContain(
      "missing resource at resources.instructions",
    );
    writeFileSync(manifest, "app: [broken\n");
    const parsed = cli("validate", manifest);
    expect(parsed.status).toBe(1);
    expect(parsed.stderr).toContain("YAML parse failure");
    expect(parsed.stderr).not.toContain("at runCli");
  });
});
