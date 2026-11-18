# GAS on native Windows

Claude Code on Windows, with every command it runs in a Linux microVM:
OpenVMM on the Windows Hypervisor Platform (WHP), the same guest kernel,
rootfs and AXIS as the Linux session microVM. No WSL, no Docker.

```text
Claude Code ─▶ GAS gateway (Node) ─▶ sandbox helper ─▶ OpenVMM (WHP) ─▶ Linux guest ─▶ AXIS ─▶ command
                    │  └─ DefenseClaw judges each turn, command and tool result
                    └─ approver: held turns wait for you (gas.ps1 approve)
```

## What the machine needs

| Need | Check | If missing |
|------|-------|------------|
| Windows 11 (tested: 24H2, build 26100) | `gas.cmd check` | |
| Windows Hypervisor Platform | `gas.cmd check` asks WHP itself | an administrator runs `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform` once and reboots; virtualization must be on in the firmware |
| Node 22.15 or later | | `winget install OpenJS.NodeJS.LTS` |
| Git for Windows | Claude Code needs its bash | `winget install Git.Git` |
| Claude Code | | `install` puts the version Linux runs (`CLAUDE_CODE_VERSION` in [`platforms/halo/versions.env`](../halo/versions.env)) in `%USERPROFILE%\.gas\claude-code`, from npm; a Claude Code on `PATH` is not used |
| A model | Lemonade on `127.0.0.1:13305` with a model, or an Anthropic-compatible endpoint | [Lemonade](https://lemonade-server.ai) |

No step after enabling WHP needs administrator rights.

## Install and run

From a terminal (PowerShell or cmd), in the repo:

```powershell
git -c http.sslBackend=schannel clone https://github.com/silogen/GAS.git; cd GAS
stack\platforms\windows\gas.cmd check      # what is there, what is missing
stack\platforms\windows\gas.cmd install    # npm deps, Claude Code, host tools, guest image, DefenseClaw
stack\platforms\windows\gas.cmd e2e        # two Claude Code turns in a fresh session, then checks the ledger
```

`schannel` makes Git for Windows check certificates against the Windows store,
which holds the corporate proxy's root; Git's own store does not, and the
clone fails with "SSL peer certificate ... was not OK".

`install` downloads the release named in [`artifacts.json`](./artifacts.json)
(the host tools and the guest image) and DefenseClaw 1.0.8, the version
Linux runs ([`versions.json`](./versions.json)), and refuses
anything whose sha256 differs from the pin. The GAS repo is private, so the
release download signs in as you: with `GITHUB_TOKEN`, `gh`, or the GitHub
login Git for Windows stored when you cloned. `gas.cmd install -From <dir>`
takes a local copy instead.

Then, for your own tasks:

```powershell
stack\platforms\windows\gas.cmd start
stack\platforms\windows\gas.cmd claude -Prompt "Run the tests and write a summary to results.txt"
stack\platforms\windows\gas.cmd claude      # an interactive Claude Code session
stack\platforms\windows\gas.cmd status
stack\platforms\windows\gas.cmd stop        # syncs every lease back, then stops
```

`claude` keeps Claude Code's settings in `%USERPROFILE%\.gas\claude` and
starts past its first-run theme and welcome; the first interactive session
asks once whether to trust its folder.

A turn that asks for changes (fix, edit, write, create) is held for approval.
`claude` waits; in a second terminal:

```powershell
stack\platforms\windows\gas.cmd approve              # list what is held
stack\platforms\windows\gas.cmd approve approve <id>
stack\platforms\windows\gas.cmd approve deny <id>
```

Unapproved, the turn runs ReadOnly. Every turn gets its own lease directory
under `%USERPROFILE%\.gas\data\state\<lease_id>`; what the agent wrote there
in the VM is synced back at session end (`gas.cmd stop`). As on Linux, the
agent does not see your other files.

Options: `-Model <id>` and `-Upstream <url>` pick the model and its endpoint;
`-NoDefenseClaw` runs without DefenseClaw (the gateway then judges commands
with the AMD rules alone). `GAS_HOME` moves everything (default
`%USERPROFILE%\.gas`); `GATEWAY_PORT` (13400) and `DEFENSECLAW_PORT` (18970)
move the ports; `LEMON_CLASSIFY_MODE` picks the turn classifier.

Claude Code is offered what a Linux launch offers it, as
`scripts/tool_gating.env.sh` computes it in Git for Windows' bash when
`start` runs: the gateway's tools (`run`, `web_fetch`, the file tools unless
`GAS_FILE_TOOLS=off`, `delegate` with `GAS_DELEGATE=on`, planning's with
`GAS_PLANNING=on`), its todo list (`GAS_HARNESS_TOOLS=bookkeeping`, the
default; `none` or `planning`), and none of its settings, hooks or other MCP
servers. It is told GAS's system prompt (`GAS_HARNESS_PROMPT=gas`, the
default; `minimal` or `native`), and its tools are never deferred
(`ENABLE_TOOL_SEARCH=false`). The gateway records that launch on the session,
the Claude Code release among it, and refuses a
session that calls a tool it was not offered (`GAS_UNGOVERNED_TOOLS=refuse`,
the default here). Its model calls carry the session's token, which the
gateway requires (`GATEWAY_MODEL_AUTH=token`, the default here), so another
process on the machine cannot move the session's turns. Set these before
`start`; `claude` uses what `start` computed. `GAS_PROJECT_MEMORY`, `GAS_REGISTRY_HOP` and `GAS_SKILLS` are not on Windows yet: `start` stops when one is set.

`gas.cmd uninstall` stops everything and deletes `%USERPROFILE%\.gas`
(lease directories and the ledger included).

Logs are in `%USERPROFILE%\.gas\logs`, the ledger in
`%USERPROFILE%\.gas\data\audit.db`, approver decisions in
`%USERPROFILE%\.gas\approver\decisions.jsonl`.

## Limitations

Tested on one machine: a Ryzen 7 PRO 7840U laptop, Windows 11 24H2 build
26100.9168, Node 22.23, Claude Code 2.1.121, Lemonade with Qwen3-8B on the
Radeon 780M. Not yet tried on another machine, another Windows build or a
managed device; enterprise policy may forbid virtualization.

- **Claude Code runs on the host.** On Linux it runs in the session microVM
  (`HARNESS_IN_VM=1`); here it runs as you and reaches the gateway over
  loopback with a bearer token, because the Go helper has no `start_harness`
  yet (#73). Its own tools that touch the machine are disallowed, and its
  commands and file tools still run in the VM.
- **Linux commands only.** Commands run in the Linux guest; Windows tools
  (PowerShell, MSVC, .NET) are not available inside the sandbox. That needs
  host AXIS on Windows, which waits on MXC (see
  [`experiments/windows_native/README.md`](../../../experiments/windows_native/README.md#host-axis-on-native-windows)).
- **Sandbox helper is a prototype.** The host side is the Go helper in
  `experiments/windows_native/ovmm`, not the Rust `sandbox-helper` (Linux
  only today). The OpenVMM process runs in a kill-on-close job object with
  no further confinement; the agent's commands are still confined by the VM
  and AXIS, a compromised VMM process is not.
- **Approver runs as you.** On Linux it runs as its own user so the gateway
  cannot approve its own turns; that needs an administrator to create. Here
  its pipes are yours. The agent's commands, in the VM, cannot reach them.
- **Catalog file effects are off.** The file applier needs Linux `openat2`;
  on Windows those requests are refused with `file_effects_linux_only`.
- **Outside stdio MCP servers are not contained.** On Linux each one in
  `GAS_MCP_SERVERS` runs as its own account under AXIS; here there is no host
  AXIS, so the gateway does not start one unless its entry says
  `"contain": false`, and then it runs as you, beside the gateway, recorded as
  uncontained. HTTP servers work as on Linux.
- **The corporate proxy blocks the host tools.** On the AMD network, Zscaler
  cuts off the download of `gas-windows-host-<tag>.tar.gz` (unsigned `.exe`
  files) just before the end; `install` then reports a sha256 mismatch and
  points here. Until
  that is cleared, take the archive from a machine that has it with
  `install -From <dir>`.
- **The release is a preview.** Each `windows-v*` release is a GitHub
  prerelease; `artifacts.json` names the one this clone uses. CI
  (`.github/workflows/windows-release.yml`) builds the host tools, with
  `openvmm.exe` from OpenVMM's CI build; the guest image is
  `guest/build-rootfs.sh`'s build on Linux, attached by hand.
- **One release per clone.** The helper and guest speak the sandbox protocol
  of the commit that pins them in `artifacts.json`, so `start` refuses an
  installed release this clone does not pin; run `install` after pulling. A
  PR that changes the protocol, the runner, the guest or the Go helper must
  pin a new release (CI checks this).
- **The default classifier is the keyword one** (`LEMON_CLASSIFY_MODE=keyword`),
  as in development on Linux. The `llm` classifier with Qwen3-8B produced no
  usable category here; Linux measured it with Qwen3-Coder-30B.
- **The development profile.** `gas.ps1` never sets `GAS_PROFILE=production`,
  which would refuse to start here anyway (no broker, the keyword
  classifier). In its place `gas.ps1` sets what Linux's interactive harness
  needs: `GAS_UNGOVERNED_TOOLS=refuse` unless you set another value, with
  Claude Code offered only the gateway's tools and its todo list (above).
- **Slower start.** A VM boots in about 1 s (no snapshots yet); a session's
  first command waits for it.
- **Not wired yet:** the Claude Code hook (`CLAUDE_HOOK=log`), the credential
  proxy and GitHub App token, the semantic router, and the device sampler
  (it reads `/proc` and `/sys`).
