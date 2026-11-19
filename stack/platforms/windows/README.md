# GAS on native Windows

Claude Code on Windows, running with every command it runs in a Linux
microVM: OpenVMM on the Windows Hypervisor Platform (WHP), the same guest
kernel, rootfs and AXIS as the Linux session microVM. No WSL, no Docker.

```text
gas.cmd claude ─▶ sandbox helper ─▶ OpenVMM (WHP) ─▶ Linux guest: Claude Code ─┐
                                                                               │ model calls, the gateway's tools
             GAS gateway (Node) ◀─ named pipe ◀─ sandbox helper ◀──────────────┘
               │  ├─ DefenseClaw judges each turn, command and tool result
               │  └─ approver: held turns wait for you (gas.cmd approve)
               └─▶ sandbox helper ─▶ the same guest ─▶ AXIS ─▶ command
```

## What the machine needs

| Need | Check | If missing |
|------|-------|------------|
| Windows 11 (tested: 24H2, build 26100) | `gas.cmd check` | |
| Windows Hypervisor Platform | `gas.cmd check` asks WHP itself | an administrator runs `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform` once and reboots; virtualization must be on in the firmware |
| Node 22.15 or later | | `winget install OpenJS.NodeJS.LTS` |
| Git for Windows | `start` computes Claude Code's launch in its bash | `winget install Git.Git` |
| Claude Code | | `install` takes the version Linux runs (`CLAUDE_CODE_VERSION` in [`platforms/halo/versions.env`](../halo/versions.env)) from npm: the Linux build, checked against the sha512 in [`versions.json`](./versions.json), which a VM writes onto the read-only harness drive (`%USERPROFILE%\.gas\vmm\harness.ext4`), and the Windows build in `%USERPROFILE%\.gas\claude-code`, for `HARNESS_IN_VM=0`; a Claude Code on `PATH` is not used |
| A model | Lemonade on `127.0.0.1:13305` with a model, or an Anthropic-compatible endpoint | [Lemonade](https://lemonade-server.ai) |

No step after enabling WHP needs administrator rights.

## Install and run

From a terminal (PowerShell or cmd), in the repo:

```powershell
git -c http.sslBackend=schannel clone https://github.com/silogen/GAS.git; cd GAS
stack\platforms\windows\gas.cmd check      # what is there, what is missing
stack\platforms\windows\gas.cmd install    # npm deps, Claude Code, host tools, guest image, harness drive, DefenseClaw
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
stack\platforms\windows\gas.cmd claude      # attach to Claude Code; Ctrl-] detaches
stack\platforms\windows\gas.cmd claude -Prompt "Run the tests and write a summary to results.txt"
stack\platforms\windows\gas.cmd status
stack\platforms\windows\gas.cmd stop        # syncs every lease back, then stops
```

`start` boots the session VM and starts Claude Code in it, as on Linux: as
the harness user, from the read-only harness drive, on a terminal of its
own, past its first-run theme and welcome. `claude` attaches this terminal
to it; Claude Code goes on when you detach, and the next `claude` comes back
to the same conversation. `claude -Prompt` types one task into it and
returns once the gateway has the turn and Claude Code's prompt is back. The
model is fixed at `start` (`-Model`).

`HARNESS_IN_VM=0` before `start` runs Claude Code on the host instead, as
you, with its settings in `%USERPROFILE%\.gas\claude`: it reaches the
gateway over loopback with a bearer token, its own tools that touch the
machine are disallowed, and its commands and file tools still run in the
VM. `claude` then runs it there, `-Prompt` as a `-p` run.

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
`%USERPROFILE%\.gas`); `DEFENSECLAW_PORT` (18970) moves DefenseClaw's port;
`LEMON_CLASSIFY_MODE` picks the turn classifier. The gateway serves the
session VM on the pipe `\\.\pipe\gas-gateway-<user>` and opens no TCP port;
with `HARNESS_IN_VM=0` it listens on `GATEWAY_PORT` (13400) instead.

Claude Code is offered what a Linux launch offers it, as
`scripts/tool_gating.env.sh` computes it in Git for Windows' bash when
`start` runs: the gateway's tools (`run`, `web_fetch`, the file tools unless
`GAS_FILE_TOOLS=off`, `delegate` with `GAS_DELEGATE=on`, planning's with
`GAS_PLANNING=on`), its todo list (`GAS_HARNESS_TOOLS=bookkeeping`, the
default; `none`, or `planning`, which needs `GAS_PLANNING=on` or
`GAS_PLAN_FIRST=on`), and none of its settings, hooks or other MCP
servers. It is told GAS's system prompt (`GAS_HARNESS_PROMPT=gas`, the
default; `minimal` or `native`), and its tools are never deferred
(`ENABLE_TOOL_SEARCH=false`). The gateway records that launch on the session,
the Claude Code release among it, and refuses a
session that calls a tool it was not offered (`GAS_UNGOVERNED_TOOLS=refuse`,
the default here). Its model calls carry the session's token, which the
gateway requires (`GATEWAY_MODEL_AUTH=token`, the default here), so another
process on the machine cannot move the session's turns. Set these before
`start`; `claude` uses what `start` computed. `GAS_PROJECT_MEMORY`, `GAS_REGISTRY_HOP` and `GAS_SKILLS` are not on Windows yet: `start` stops when one is set. So does `GAS_DELEGATE=on` without `GAS_DELEGATE_HARNESS`: the default subagent harness is a bash script, which the gateway cannot run on Windows.

`gas.cmd uninstall` stops everything and deletes `%USERPROFILE%\.gas`
(lease directories and the ledger included).

Logs are in `%USERPROFILE%\.gas\logs`, the ledger in
`%USERPROFILE%\.gas\data\audit.db`, approver decisions in
`%USERPROFILE%\.gas\approver\decisions.jsonl`.

## Limitations

Tested on one machine: a Ryzen 7 PRO 7840U laptop, Windows 11 24H2 build
26100.9711, Node 22.23, Claude Code 2.1.317, Lemonade with Qwen3-8B on the
Radeon 780M. Not yet tried on another machine, another Windows build or a
managed device; enterprise policy may forbid virtualization.

- **One terminal per session.** A second `claude` is refused while one is
  attached, as on Linux.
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
  PR that changes the protocol, the runner, `axis-channel` (the guest's
  proxy to the gateway), the guest or the Go helper must pin a new release
  (CI checks this).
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
