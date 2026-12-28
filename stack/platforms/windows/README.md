<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# GAS on native Windows

Claude Code on Windows, running with every command it runs in a Linux
microVM: OpenVMM on the Windows Hypervisor Platform (WHP), the same guest
kernel, rootfs and AXIS as the Linux session microVM. No WSL, no Docker.

```text
gas.cmd claude ─▶ sandbox helper ─▶ OpenVMM (WHP) ─▶ Linux guest: Claude Code ─┐
                                                                               │ model calls, the gateway's tools
             GAS gateway (Node, low integrity) ◀─ named pipe ◀─ sandbox helper ◀┘
               │  ├─ DefenseClaw judges each turn, command and tool result
               │  ├─ broker: grants every lease and call, the ledger's only writer
               │  └─ approver: held turns wait for you (gas.cmd approve)
               └─▶ sandbox helper ─▶ the same guest ─▶ AXIS ─▶ command
                     └─ runs a command only with the broker's receipt for it
```

## What the machine needs

| Need | Check | If missing |
|------|-------|------------|
| Windows 11 (tested: 24H2, build 26100) | `gas.cmd check` | |
| Windows Hypervisor Platform | `gas.cmd check` asks WHP itself | an administrator runs `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform` once and reboots; virtualization must be on in the firmware |
| Node 22.15 or later | | `winget install OpenJS.NodeJS.LTS` |
| Git for Windows | `start` computes Claude Code's launch in its bash | `winget install Git.Git` |
| Claude Code | | `install` takes the version Linux runs (`CLAUDE_CODE_VERSION` in [`platforms/halo/versions.env`](../halo/versions.env)) from npm's registry: the Linux build, which a VM writes onto the read-only harness drive (`%USERPROFILE%\.gas\vmm\harness.ext4`), and, when `install` runs with `HARNESS_IN_VM=0`, the Windows build's `claude.exe` in `%USERPROFILE%\.gas\claude-code`. Each package is checked against its sha512 in [`versions.json`](./versions.json) before anything in it runs, and npm does not install them, so no install script runs; a Claude Code on `PATH` is not used |
| A model | Lemonade on `127.0.0.1:13305` with a model, or an Anthropic-compatible endpoint | [Lemonade](https://lemonade-server.ai) |

No step after enabling WHP needs administrator rights, and `install`,
`start`, `claude` and `e2e` refuse to run from an elevated prompt: the
gateway's low integrity would keep an administrator's reads, and the other
processes would run as administrator.

## Install and run

From a terminal (PowerShell or cmd), in the repo:

```powershell
git -c http.sslBackend=schannel clone https://github.com/silogen/GAS.git; cd GAS
stack\platforms\windows\gas.cmd check      # what is there, what is missing
stack\platforms\windows\gas.cmd install    # npm deps, Claude Code, host tools, guest image, harness drive, DefenseClaw
stack\platforms\windows\gas.cmd e2e        # two Claude Code turns in a fresh session, then checks the ledger and what the gateway can reach
```

`schannel` makes Git for Windows check certificates against the Windows store,
which holds the corporate proxy's root; Git's own store does not, and the
clone fails with "SSL peer certificate ... was not OK".

`install` downloads the release named in [`artifacts.json`](./artifacts.json)
(the host tools and the guest image) and DefenseClaw 1.0.12, the version
Linux runs ([`versions.json`](./versions.json)), and refuses
anything whose sha256 differs from the pin. The GAS repo is private, so the
release download signs in as you: with `GITHUB_TOKEN`, `gh`, or the GitHub
login Git for Windows stored when you cloned. `gas.cmd install -From <dir>`
takes a local copy instead.

Then, for your own tasks:

```powershell
stack\platforms\windows\gas.cmd start
stack\platforms\windows\gas.cmd claude      # attach to Claude Code; Ctrl-Space detaches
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

When the ledger holds earlier work, `start` asks which, as `gas claude` does
on Linux: it lists that work and stops. `start -Resume <root>` goes on with
one (the conversation, the lease directory), `start -NewWork` starts fresh.

`HARNESS_IN_VM=0` before `install` and `start` runs Claude Code on the host
instead, as you, with its settings in `%USERPROFILE%\.gas\claude`: it reaches the
gateway over loopback with a bearer token, its own tools that touch the
machine are disallowed, and its commands and file tools still run in the
VM. `claude` then runs it there, `-Prompt` as a `-p` run.

As on a Linux developer desk, `start` uses the interactive catalog
(`catalog/interactive.catalog.json`): reading, changing, building and testing
code in the workspace need no approval, and a turn classed Publish is held
for it. The keyword classifier, the default here (below), has no word that
names Publish: a turn that asks to push is classed Development, which has
no network, so the push is refused rather than held. `start -Catalog production` takes the catalog for unattended jobs
(`catalog/deskside.catalog.json`), which holds every change too. A held
turn waits; in a second terminal:

```powershell
stack\platforms\windows\gas.cmd approve              # list what is held
stack\platforms\windows\gas.cmd approve approve <id>
stack\platforms\windows\gas.cmd approve deny <id>
```

Unapproved, the turn runs ReadOnly. A command an AMD rule holds (a force
push, a history rewrite) waits the same way; unapproved, it does not run.
The broker records both decisions. Every turn gets its own lease directory
under `%USERPROFILE%\.gas\data\gateway\state\<lease_id>`; what the agent wrote there
in the VM is synced back at session end (`gas.cmd stop`). As on Linux, the
agent does not see your other files.

Options: `-Model <id>` and `-Upstream <url>` pick the model and its endpoint;
`-Catalog interactive|production` the catalog (above);
`-NoDefenseClaw` runs without DefenseClaw (the gateway then judges commands
with the AMD rules alone). `GAS_HOME` moves everything (default
`%USERPROFILE%\.gas`); `DEFENSECLAW_PORT` (18970) moves DefenseClaw's port;
`GAS_SELECTOR` picks the turn classifier. The gateway serves the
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
gateway requires (`GATEWAY_MODEL_AUTH=token`; `start` refuses any other
value), so another process on the machine cannot move the session's turns. The environment
`tool_gating.env.sh` sets for every launch reaches Claude Code in the VM and
on the host alike, and `AXIS_WRAP_REQUIRED` stops `start`, as on Linux
without a wrap: nothing wraps Claude Code in AXIS here. Set these before
`start`; `claude` uses what `start` computed. `GAS_PROJECT_MEMORY`, `GAS_REGISTRY_HOP` and `GAS_SKILLS` are not on Windows yet: `start` stops when one is set (`GAS_REGISTRY_HOP=on`; its default, `auto`, is off here, whatever the catalog names). So does `GAS_DELEGATE=on` without `GAS_DELEGATE_HARNESS`: the default subagent harness is a bash script, which the gateway cannot run on Windows.

`gas.cmd uninstall` stops everything and deletes `%USERPROFILE%\.gas`
(lease directories and the ledger included).

Logs are in `%USERPROFILE%\.gas\logs`, the ledger in
`%USERPROFILE%\.gas\data\audit.db`, the gateway's own files (lease
directories, its debug log and fallback) in `%USERPROFILE%\.gas\data\gateway`,
approver decisions in `%USERPROFILE%\.gas\approver\decisions.jsonl`.

## Who can write what

As on Linux, the gateway does not hold the ledger or the approvals: it asks
the broker and the approver, and the sandbox helper runs a command or starts
Claude Code only with the broker's receipt for it, redeemed with the broker
before it runs. Linux separates them by user account, which needs an
administrator to create. Here they are separated by integrity level, which
does not:

| Process | Runs as | Can write |
|---------|---------|-----------|
| broker, approver, sandbox helper, DefenseClaw | you, medium integrity | what you can |
| gateway | you, low integrity | `data\gateway`, its pipes; nothing else of yours |

Windows does not let a low-integrity process write to a file or pipe at
medium (no write-up), so the gateway cannot write the ledger
(`data\audit.db`), change the code or the policies, or open the pipes on
which the helper redeems receipts, the approver records its decisions with
the broker, or you approve. It opens three: the helper's gateway pipe, which
serves everything but the terminal, and the broker's and the approver's
gateway pipes, which the helper serves to low integrity and passes on only
to a process that runs as you at medium, not to a low-integrity one that
took the name. The helper's own pipe, on which `gas.cmd claude` attaches
your terminal, stays at medium, so no low-integrity process can open it or
serve one of its own under that name. `gas.cmd e2e` checks all of this from
a low-integrity process.


## Gaps to Linux

The governance is Linux's: the same broker, receipts, catalog (the
interactive one by default), policies, AMD rules, DefenseClaw, approver and
session microVM. What differs, and why:

| Area | Linux | Windows today | Why |
|------|-------|---------------|-----|
| Service accounts | broker, sandbox helper, gateway, approver, credential proxy each run as their own account (`install_service_accounts.sh`) | all run as you; only the gateway is set apart, at low integrity (above). Any other program you run can reach the broker and the approver, and so can Claude Code with `HARNESS_IN_VM=0` (on the host, at medium; its own tools that touch the machine are disallowed) | creating accounts needs an administrator |
| What the gateway can read | what its own account may | everything you can read: low integrity stops writes up, not reads | as above |
| Who approves | the approvers the operator names at install (`--approver <user>`, group `gas-approvers`), named by the kernel; nobody approves their own session's request (`self_approval`) beyond the plans `APPROVER_SELF_APPROVE` allows, which the developer approves on their own socket (`gas-ask`). Like a Windows standard user, whose UAC prompt asks for an administrator's credentials | you approve your own session's requests, like an administrator answering a UAC consent prompt, recorded under the name `gas.cmd approve` sends (`approver_source: claimed`); no `gas-ask` socket, so held plans and questions go to `gas.cmd approve` too. The broker records every decision, and the gateway cannot approve (it cannot open the admin pipe) | the approver runs as you, so a check it made against you could be bypassed by you; refusing self-approval needs an approver account, and the approver and broker under accounts of their own, which an administrator creates |
| Services and the session door | system services, started at boot and restarted on failure; `gas claude` starts or rejoins the session at the door; `gas work` lists the work to resume | `start` and `stop` run one session's processes by hand: nothing restarts after a crash, a logoff or a reboot; no `work` command (`start` lists the work to resume when it asks) | installing services needs an administrator |
| Desk users | the accounts in `GATEWAY_DESK_USERS_FILE` start the session at the door | one; tried with one. A second Windows user would run their own processes: the pipes are named per user, but DefenseClaw's port (and with `HARNESS_IN_VM=0` the gateway's) is machine-wide | no door (above) |
| Ledger checkpoints | signed with a key in the TPM (`install_ledger_key.sh`) for a witness to hold | off: the ledger is not signed | the key installer uses Linux's TPM tools; not ported |
| Attested checkpoints | each checkpoint quoted by an EK-rooted attestation key over what the broker started under (`install_attestation_key.sh`) | off: no checkpoint to attest | tpm2-tools only; not ported |
| Ledger to Splunk | `splunk/ship_ledger.mjs`, run by hand as the broker's user | not tried | |
| Pushes and credentials | the credential proxy with the person sign-in (`gas_signin.mjs`) and the GitHub App token; an approved push goes out through the gateway's egress hop | not wired: an approved push has no credential and fails | not ported yet |
| `GAS_PROFILE=production` | the installed desk's profile | refused at start (`GAS_LAYOUT=user`, the keyword classifier, unsigned checkpoints); `gas.ps1` sets what Linux's interactive harness needs instead: `GAS_UNGOVERNED_TOOLS=refuse` unless you set another value, Claude Code offered only the gateway's tools and its todo list | follows from the rows above |
| Where commands run | host AXIS or the session microVM | the session microVM only, so Linux commands only: no PowerShell, MSVC or .NET in the sandbox | host AXIS on Windows waits on MXC ([`experiments/windows_native/README.md`](../../../experiments/windows_native/README.md#host-axis-on-native-windows)) |
| Sandbox helper | the Rust `sandbox-helper`; bubblewrap limits what the VMM process can reach | the Go prototype in `experiments/windows_native/ovmm`; the OpenVMM process runs in a kill-on-close job object, no further confinement (the agent's commands are still confined by the VM and AXIS; a compromised VMM process is not) | the Rust helper is Linux only today |
| Catalog file effects | the `openat2` file applier | refused (`file_effects_linux_only`) | `openat2` is Linux's |
| Outside stdio MCP servers | each in `GAS_MCP_SERVERS` runs as its own account under AXIS | not started unless its entry says `"contain": false`, and then it runs as you, beside the gateway, recorded as uncontained; HTTP servers work as on Linux | no host AXIS |
| Harnesses | Claude Code, `GAS_HARNESS=opencode`, `copilot-cli` | Claude Code only | the harness drive is built for Claude Code; the others are not tried |
| Optional features | `GAS_PROJECT_MEMORY`, `GAS_REGISTRY_HOP`, `GAS_SKILLS`, the default `delegate` harness | refused at start (`GAS_DELEGATE=on` needs `GAS_DELEGATE_HARNESS`: the default is a bash script) | not ported |
| Claude Code's own file tools | `GAS_NATIVE_FILE_TOOLS=staged`: Claude Code's `Read`, `Edit`, `Write` and `Bash` work on a view of the turn's lease in the session VM, each call judged at the hold | refused at start: the gateway asks for `high_assurance` on Firecracker and a helper with `"view_drive": true` | the Go helper has no view drive; not ported |
| Claude Code hook, semantic router, device sampler | `CLAUDE_HOOK=log`, `LEMON_ROUTER`, the GPU and power sampler | not wired (the sampler reads `/proc` and `/sys`) | not ported |
| Session start | ≈55 ms from the snapshot template, ≈145 ms cold (`isolation_sandbox/README.md`) | about 1 s, cold boot only; a session's first command waits for it | OpenVMM save/restore not used yet |

`gas.cmd e2e` runs under the deskside catalog, as Linux's
`halo_claude_session_microvm_e2e.sh` does: under the interactive one the
keyword classifier puts its first turn, which also tries a write, in
Development rather than Investigation.

## Other limitations

Tested on one machine: a Ryzen 7 PRO 7840U laptop, Windows 11 24H2 build
26100.9711, Node 22.23, Claude Code 2.1.317, Lemonade with Qwen3-8B on the
Radeon 780M. Not yet tried on another machine, another Windows build or a
managed device; enterprise policy may forbid virtualization.

- **Lemonade's defaults do not fit Claude Code.** It loads a model with a
  4,096-token context, and Claude Code's first request is about 5,000
  tokens, so it is refused. With Qwen3's thinking on, Lemonade streams
  nothing while the model thinks, minutes on this GPU. The gateway sends
  Claude Code a ping every 15 s meanwhile (`GAS_SSE_PING_MS`), and `start`
  lets the model stay silent for 20 minutes (`UPSTREAM_TIMEOUT_MS`; Node's
  default cut it at 300 s, and Claude Code sent the request again from the
  start), so such a turn finishes, slowly. Load the model with a larger
  context, and for faster turns without thinking, once:

  ```powershell
  lemonade load Qwen3-8B-GGUF --ctx-size 32768 --llamacpp-args "--reasoning-budget 0" --save-options
  ```

  Without thinking, `e2e`'s turns took 34 s and 25 s; with it, about 3
  minutes each. `e2e` stops a turn as soon as its model call is refused,
  three fail, or Claude Code shows the error it gave up on, rather than
  after 600 s.

- **One terminal per session.** A second `claude` is refused while one is
  attached, as on Linux.
- **The corporate proxy blocks the host tools.** On the AMD network, Zscaler
  cuts off the download of `gas-windows-host-<tag>.tar.gz` (unsigned `.exe`
  files) just before the end; `install` then reports a sha256 mismatch and
  points here. Until that is cleared, take the archive from a machine that
  has it with `install -From <dir>`.
- **The release is a preview.** Each `windows-v*` release is a GitHub
  prerelease; `artifacts.json` names the one this clone uses. CI
  (`.github/workflows/windows-release.yml`) builds the host tools, with
  `openvmm.exe` from OpenVMM's CI build, and packs the guest image from the
  session microVM's kernel and rootfs in a GAS Linux release or nightly, which
  must have been built from the same sandbox sources. Both archives carry `LICENSE` and
  `THIRD_PARTY_NOTICES.md`. A GAS release
  (`vX.Y.Z`, `.github/workflows/release.yml`) has no Windows archive of its
  own: on Windows it is that tag's source, whose `artifacts.json` names the
  `windows-v*` release `install` downloads.
- **One release per clone.** The helper and guest speak the sandbox protocol
  of the commit that pins them in `artifacts.json`, so `start` refuses an
  installed release this clone does not pin; run `install` after pulling. A
  PR that changes the protocol, the runner, `axis-channel` (the guest's
  proxy to the gateway), the guest or the Go helper must pin a new release
  (CI checks this).
- **The default classifier is the keyword one** (`GAS_SELECTOR=keyword`),
  as in development on Linux. The `llm` classifier with Qwen3-8B produced no
  usable category here; Linux measured it with Qwen3-Coder-30B.
