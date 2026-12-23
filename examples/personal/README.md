# Personal distribution example

MyPi is the neutral personal reference distribution on `piship/v1`. It needs no enterprise infrastructure: no identity provider, credential broker, gateway, audit backend, or private network. It shows:

- **Isolated Pi state.** State defaults to `~/.piship/mypi` (or `$PISHIP_STATE_HOME/mypi`), separate from your personal `~/.pi`, which MyPi does not read. Pi's crash log and the `fd` and `rg` binaries it downloads go to MyPi's state too ([interactive launch](#interactive-launch)). A project's own `AGENTS.md`, skills, and themes load (a project with no recognised origin is asked once per launch), project extensions and `.mcp.json` servers ask first, and hooks, agents, and providers stay denied (`policy.projectTrust`).
- **An exact pinned Pi**, 1.11.0.
- **Personal resources**: instructions, a skill, a TypeScript extension, a prompt, and a branded theme, all in the `user` trust class.
- **No identity and Pi-native access**: `identity.mode: none`, with `credential.provider: pi-native` and `inference.provider: pi-native`. Pi's own providers and sign-in are used, with their credentials kept in MyPi's state. The [local model variant](#local-model-variant) uses a local secret and a direct OpenAI-compatible endpoint instead.
- **A user-managed MCP server.** `mcp.mode: explicit` declares `notes`, a tiny stdio server in `resources/mcp/notes-server.mjs`. It serves two in-memory notes as `mcp__notes__list_notes` and `mcp__notes__read_note`, uses no network and no credential, and must report `serverInfo.name` `mypi-notes`.
- **Optional sandbox and no audit.** `sandbox.required: false` and `audit.enabled: false`. Set `sandbox.required: true` in a copy on Linux or macOS to contain `bash`, `!` commands, and the MCP server.
- **Signed releases, update, and rollback.** `updates` offers the `stable` and `candidate` channels and reads the channel from `${MYPI_UPDATE_SOURCE}`, which is resolved only when `update` runs. The example pins no update trust (no `updates.trust.bootstrap`), so `update` fails closed, and a release built from it is update-disabled, until you add your own key.

## Build, install, and run

From the repository root with Node.js 22.19.0 or newer:

```bash
npm ci
npm run build
node packages/cli/dist/bin.js validate examples/personal/piship.yaml
node packages/cli/dist/bin.js lock examples/personal/piship.yaml
node packages/cli/dist/bin.js test examples/personal/piship.yaml
node packages/cli/dist/bin.js build examples/personal/piship.yaml
node dist/mypi/piship.mjs install dist/mypi
~/.local/bin/mypi --version
~/.local/bin/mypi --smoke
~/.local/bin/mypi doctor
~/.local/bin/mypi capabilities
~/.local/bin/mypi
node dist/mypi/piship.mjs inspect mypi
node dist/mypi/piship.mjs uninstall mypi
```

On Windows (PowerShell), `~` is `$HOME` and the installed command is `$HOME\.local\bin\mypi.cmd`: run `mypi` by name once that folder is on `PATH` (`install` prints the line that adds it), and write paths with `\` or `/`.

This example builds a bundled and stripped payload (`release.bundle` and `release.strip`, on by default in `piship/v1` and written out as `true` in `piship.yaml`): 124 files, 7 of them the bundled `fd` and `rg`, where an unbundled one has about 17,000, which is what keeps an install, an update, and a start fast on a machine that scans every file. A bundled payload carries the runtime commands (`install`, `update`, `rollback`, `doctor`) but not the build input, so it cannot build another distribution: run `build`, `release`, `dev`, and `test` from the PiShip source checkout, as above. Set both to `false` and run `lock` again for an unbundled payload. It also bundles `fd` and `rg` (`runtime.searchTools`), pinned for Linux, macOS, and Windows: a distribution of your own that omits `runtime.searchTools`, on a machine without `fd` and `rg` on `PATH`, launches Pi offline with no file-name autocomplete and no `rg`, and `doctor` warns (`PISHIP_ALLOW_TOOL_DOWNLOAD=1` lets Pi download them instead, which holds its interactive start for about 30 seconds). See [performance](../../docs/performance.md).

`piship test` runs its acceptance launch against MyPi's real state directory (`~/.piship/mypi`, or `$PISHIP_STATE_HOME/mypi`), so it creates that state and marks it as created by `piship test`; the first install adopts it. Reinstalling after an uninstall adopts the state the same id left behind. Install refuses state that another distribution or nothing marked created (for example a directory you made by hand) unless `--use-existing-state` adopts it; without the flag it fails with `State already exists for mypi`. On Windows, use the installed `mypi.cmd` in the bin directory. The installed payload is independent of this checkout; installation and the headless commands (`--version`, `--smoke`, `doctor`, `capabilities`) do not fetch packages.

`--smoke` uses Pi's real SDK, the declared TypeScript extension, the read tool, and a separate persisted acceptance session without a model request. It reports the declared resources, `access` (`identity: null`, `pi-native` credential and inference), and a `governance` summary in which the `notes` MCP server is `healthy` with its two tools. It reports the same session ID with `resumed: true` on every run after the first, and the first `mypi --smoke` here already resumes the session that `piship test` created. `doctor` shows `mcp notes healthy (stdio; 2 tool(s))`, identity mode `none`, and the Pi-native credential as `delegated (no PiShip secret)`. The interactive command uses its own session directory; sign in to a model provider there as with plain Pi, and the credential stays in MyPi's state. Uninstall retains state; `node dist/mypi/piship.mjs purge mypi --yes` explicitly removes it after uninstall, and `node dist/mypi/piship.mjs uninstall mypi --purge --yes` does both in one command.

### Interactive launch

The interactive `mypi` is Pi's own interactive mode. PiShip sets Pi's defaults on every launch: Pi does not ask pi.dev for a newer Pi version (so there is no "Update Available ... Run `pi update`" notice, and a newer Pi comes only with a new MyPi release; MyPi pins Pi 1.11.0), sends no provider attribution headers, keeps its crash log (`crashes.json`) in MyPi's state, starts without the Pi logo, key hints, or resource listing, and leaves the terminal's own scrollback in place instead of taking over the screen. A few things stay Pi's, and PiShip does not change them:

- If `fd` or `rg` is neither on `PATH` nor in `~/.piship/mypi/agent/bin/` (or `$PISHIP_STATE_HOME/mypi/agent/bin/`), Pi downloads it from github.com into that directory. That is MyPi's state, not your `~/.pi`, so `purge` removes it and `uninstall` keeps it; each distribution downloads its own copies.
- Pi may refresh model catalogs over the network.
- On exit Pi prints "To resume this session: pi --session-dir ... --session ...", and the terminal title is "π". `mypi` continues the project's most recent session by itself, and `mypi --new-session` starts a new one.
- Pi's `/share` command uploads the session file as a GitHub gist through your own `gh` CLI.

Start it with `PI_OFFLINE=1` set to stop the download and Pi's other network requests. Pi then warns that `fd` and `rg` were not found, unless they are on `PATH`; the resume hint is still printed. Installing `fd` and `rg` on `PATH` avoids the download without going offline.

## Release, update, and rollback

The lifecycle works as for the demo company ([release](../../docs/release.md)), with nothing to sign in to. Work in a copy so the example stays unchanged:

1. Create a release key outside the repository, then generate the bootstrap root from its printed public key, with the key in both the root and the channel role. A personal distribution may use one key for both roles, so ignore the warning that a managed distribution needs two ([manifest](../../docs/manifest.md#update-trust-bootstrap-v1alpha5)). Put the printed `trust:` block under `updates` in the copy:

   ```bash
   cp -r examples/personal /tmp/mypi
   mkdir -p ~/mypi-keys
   node packages/cli/dist/bin.js keygen ~/mypi-keys/release.pem --id mypi-release
   node packages/cli/dist/bin.js trust-root init --key mypi-release=<public key> \
     --root-keys mypi-release --channel-keys mypi-release --expires-days 365
   ```

2. Lock, release for this machine, and install with the release's own script (`install.ps1` on Windows). The dependency scan needs registry access. `piship release` also runs the offline `--smoke` on the release. Uninstall any earlier `mypi` install first; uninstall keeps state, so pass `--use-existing-state` to adopt it:

   ```bash
   node packages/cli/dist/bin.js lock /tmp/mypi/piship.yaml
   node packages/cli/dist/bin.js release /tmp/mypi/piship.yaml
   tar -xzf dist/releases/mypi-1.0.0-<target>.tar.gz -C /tmp
   sh /tmp/mypi-1.0.0-<target>/install.sh --use-existing-state
   ```

   On Windows, run the same step in PowerShell: the default execution policy refuses an unsigned `.ps1`, so start it with `powershell -ExecutionPolicy Bypass -File <extracted folder>\install.ps1 --use-existing-state`. The installed command is `mypi.cmd` in the bin directory.

3. Set `app.version` to `1.1.0` in the copy, lock and release again, and sign it into a channel directory:

   ```bash
   node packages/cli/dist/bin.js sign-channel /tmp/mypi-channel dist/releases/mypi-1.1.0-<target>.tar.gz \
     --channel stable --key ~/mypi-keys/release.pem --key-id mypi-release
   export MYPI_UPDATE_SOURCE=/tmp/mypi-channel
   ~/.local/bin/mypi update --check
   ~/.local/bin/mypi update      # 1.0.0 is retained; sessions are kept
   ~/.local/bin/mypi rollback    # back to 1.0.0
   ```

On Windows, set the variable with `$env:MYPI_UPDATE_SOURCE = "$env:TEMP\mypi-channel"` in PowerShell or `set MYPI_UPDATE_SOURCE=%TEMP%\mypi-channel` in cmd.exe, and read `~/.local/bin/mypi` as `$HOME\.local\bin\mypi.cmd`.

`<target>` is `linux-x64`, `darwin-arm64`, or `win32-x64`. `MYPI_UPDATE_SOURCE` may also be an HTTPS URL, or `http` on loopback, serving the channel directory.

## Local model variant

[`local-model/piship.yaml`](local-model/piship.yaml) is MyPi Local (`mypi-local`), a smaller personal distribution for a local OpenAI-compatible model server, such as llama.cpp, Ollama, or vLLM, with no enterprise identity:

- `credential.provider: local-secret` with `storage.provider: system`: `mypi-local login` asks for the key and keeps it in the system secret store; `logout` deletes it. Use `storage: {provider: file}` for owner-only plaintext files (a personal distribution needs no `acknowledgePlaintext`), or `credential.provider: none` without `storage` for a server without a key.
- `inference.provider: openai-compatible` with `baseUrl: ${MYPI_MODEL_URL}`, `liveCatalog: true`, and a one-model catalog, `local/coder`. The URL may use HTTPS, or plain `http` to loopback or to a private or internal host (such as `192.168.1.20` or `gpu.lan`); plain HTTP to a public host is refused, and `inference.httpTransport: https` refuses it to any host but loopback. Each catalog id is sent to the server unchanged, so it must be a name the server serves, such as an Ollama tag. With `liveCatalog: true`, `mypi-local models` and launch report which allowed models the server actually lists.

`local-model/model-server.mjs` is a stand-in server with canned replies, for trying the variant without a model. It is test infrastructure, not a model. In a first terminal, from the repository root after `npm ci` and `npm run build`:

```bash
node examples/personal/local-model/model-server.mjs    # keeps running; prints MYPI_MODEL_URL and the key it accepts
```

In a second terminal, paste the printed `export MYPI_MODEL_URL=...` line (on Windows it prints a `$env:MYPI_MODEL_URL="..."` line for PowerShell and a `set MYPI_MODEL_URL=...` line for cmd.exe; paste the one for your shell), then:

```bash
node packages/cli/dist/bin.js validate examples/personal/local-model/piship.yaml
node packages/cli/dist/bin.js test examples/personal/local-model/piship.yaml   # fails with CREDENTIAL_REQUIRED: no key yet
dist/mypi-local/bin/mypi-local login    # paste the key; it is stored in the state test created
node packages/cli/dist/bin.js test examples/personal/local-model/piship.yaml --model-request
node packages/cli/dist/bin.js build examples/personal/local-model/piship.yaml
node dist/mypi-local/piship.mjs install dist/mypi-local   # adopts that state, key included
~/.local/bin/mypi-local --smoke-model   # one request to the local endpoint
~/.local/bin/mypi-local logout
node dist/mypi-local/piship.mjs uninstall mypi-local
```

Run the build folder's `login` only after `test`: `test` marks the state it creates as its own, so `install` adopts it. Without a `test` first, that `login` writes unmarked state, which `install` refuses without `--use-existing-state`; to skip `test`, install first and run the installed `~/.local/bin/mypi-local login`.

The committed `local-model/piship.lock` is current; run `piship lock` only after editing the manifest. `login` uses the system secret store, as for the demo company: on Linux it needs an unlocked Secret Service and `secret-tool`, otherwise it fails with `SECRET_STORE_UNAVAILABLE`; set `storage: {provider: file}` in a copy to use owner-only files instead. On Windows the installed command is `$HOME\.local\bin\mypi-local.cmd`.

These modes are verified against the stand-in server only; a request to a real local model server has not been recorded.

## What the tests cover

- `tests/e2e/personal-lifecycle.test.ts` releases MyPi 1.0.0 and 1.1.0 with a generated key, installs 1.0.0 with the shipped install script into an empty home, and checks `--smoke`, `doctor`, and `inspect`, including the healthy `notes` server. It updates to 1.1.0 from a signed loopback channel, rolls back, and uninstalls. Throughout, it checks that the session is resumed, that `~/.pi` is byte for byte unchanged, that no identity, credential, or audit state is written, that the channel host sees only channel requests, and that nothing goes out through a trap proxy set in the environment.
- `tests/e2e/personal-local-model.test.ts` checks that the committed `local-model/piship.lock` is current, then builds MyPi Local with the file secret store and runs `login`, `--smoke-model` against the stand-in server, and `logout`.
- `tests/e2e/personal-clean-machine.ts`, run as `personal-clean-machine-mypi.test.ts` and `personal-clean-machine-local.test.ts`, takes MyPi and MyPi Local each through one continuous flow from an empty home and state: install from a verified release, launch, credential, model request, session resume, `doctor`, update from a signed loopback channel, rollback, and uninstall. Both send a real request to the stand-in model server. MyPi delegates the key to Pi (an `auth.json` and a `models.json` in its agent directory, as Pi's own sign-in writes them), and the test checks that neither an environment key nor the user's `~/.pi` reaches the server and that the key is in state only in Pi's `auth.json`, so PiShip copies it nowhere, including into update and rollback records. MyPi Local stores the key with `login`, and `doctor` reports the endpoint's model list. Its test works on a copy of the local-model manifest, not the manifest as committed: the copy uses the file secret store in place of the declared system store, and gains a channel source and a pinned key, which the example ships neither of, for the update. The test checks that the key is in state only in the secret store's file (the file store writes it base64url-encoded, and the test looks for both forms), so no copy of it is in update or rollback records. After both the update and the rollback the session and the key are still there, and the update host is asked only for the signed channel.
- `tests/e2e/cli.test.ts` builds and installs this example as a relocated payload and checks that ambient `~/.pi` and project resources are not loaded.
