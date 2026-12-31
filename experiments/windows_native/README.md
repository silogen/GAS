<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# GAS session sandbox on Windows: feasibility measurements

Can the GAS session microVM (one Linux VM per agent session, AXIS enforcing
inside it) run on Windows, and what does it cost per session and per tool
call? Two ways in:

- **WSL2**: the Linux stack unchanged, Firecracker on KVM nested inside the
  WSL2 utility VM.
- **Native Windows**: the same guest (kernel, rootfs, `sandbox-runner`, AXIS)
  booted by [OpenVMM](https://github.com/microsoft/openvmm) on the Windows
  Hypervisor Platform (WHP). No nested virtualization, no administrator rights.

WSL2 and native Windows boot the same guest image, byte for byte (kernel,
`rootfs.ext4`, AXIS 0.3.5); only the VMM and the host-to-guest transport
differ. The Linux reference used its own build of the same guest sources.

`ovmm/` is a Go prototype of the native Windows host side (Go because it
cross-compiles to Windows without extra toolchains; the product helper stays
the Rust `sandbox-helper`, see [MULTIPLATFORM.md](MULTIPLATFORM.md)):

- `guest/`: boots the VM under OpenVMM, checks the runner's hello (token,
  `per_call` mode, AXIS probed, canary blocked, nothing degraded) and speaks
  runner protocol v4 over OpenVMM's hybrid vsock (an AF_UNIX socket on Windows).
  Use a matching helper and guest; there is no v3 fallback. A cancelled exec
  is killed in the guest before it answers, as with the Rust helper. Leave
  `GAS_EXPERIMENTAL_AXIS_MODE` unset. OpenVMM cannot run the Firecracker-only
  `per_lease` and `none` experiments. Each
  VM gets a sparse copy of the workspace template and runs inside a
  kill-on-close job object.
- `hostfs/`: the host-side file rules on NTFS: import packing, and sync-back
  with the export filter (refused paths compared without case, NTFS names
  refused, junctions never followed), either by whole-tree swap or in place.
  It refuses what `sandbox-helper`'s `export.rs` does: the tool and editor
  config directories (`.claude/`, `.cursor/`, `.codex/`, `.gemini/`,
  `.devcontainer/`, `.vscode/`, `.idea/`), `.envrc`, `.mcp.json`,
  `.mise.toml`, `*.code-workspace`, `*.run.xml`, virtual environments and
  `.git/` beyond its data.
- `cmd/ovmm-helper`: speaks `sandbox-helper`'s control protocol on a named
  pipe that only the desk user can open, and checks the caller's SID. The
  gateway's `isolation_sandbox` client talks to it for `describe`, `create`,
  `exec` (explicit lease ID), `release_lease` before export,
  `import`, `sync_back`, `export`, `destroy` and `list`, with
  `sandbox-helper`'s answers: a command the runner refuses is `rejected`, and
  an export that arrives other than as the runner sent it (sha256) is
  exported again, up to three times, each retry in the result. With
  `-harness` (the read-only harness drive, which `-make-harness` writes from
  Claude Code's Linux npm package in a VM of its own) and `-harness-pipe`
  (the gateway's pipe) it also does `start_harness` and `attach_terminal`:
  the harness starts in the session VM, its HTTP reaches the gateway's pipe
  through vsock 10241, and its terminal comes in on vsock 10242 from the
  runner, through a Go port of `sandbox-helper`'s filter (`term_filter.rs`,
  checked against it byte for byte by `guest/termfilter_test.go`). With
  `-broker` (the broker's helper pipe) it runs an `exec` or `start_harness`
  only with a receipt it has redeemed there, as `sandbox-helper` does with
  its `broker` config (the digests are `broker/`'s, checked against the Rust
  and JS vectors). Each `-relay public=private` serves `public` to the desk
  user at any integrity level and passes each connection to `private` only
  when a process of the desk user at medium integrity or above serves it:
  that is how `gas.ps1` lets the gateway, at low integrity, reach the broker
  and the approver. `-pipe` takes only clients at medium integrity or above;
  `-gateway-pipe` serves the same API at any integrity level, without
  `attach_terminal`, for the gateway. It has no `import_archive` or
  `fetch_archive`.
- `cmd/ovmm-replay`: the measurement driver used for the tables below; it
  calls `guest/` directly and never writes an export to disk.
- `cmd/console-interrupt`: sends a console Ctrl+C to a process, which is how
  the gateway is stopped gracefully on Windows.

## Results

Same session-shape trace as `../session_replay` (20 SWE-bench session shapes,
388 tool calls, 4 sessions at a time, 2 vCPUs and 1 GiB per VM, median of 3
runs, 0 errors in every arm). WSL2 and native Windows ran on the same laptop
(Ryzen 7 PRO 7840U); the Linux reference is a Strix Halo desktop.

| Arm | Startup p50 / p95 | First call p50 | Steady call p50 / p95 | Session end p50 |
|---|---|---|---|---|
| Linux, host AXIS (no VM) | — | 15.5 ms | 15.8 / 19.1 ms | — |
| Linux, Firecracker cold | 248 / 312 ms | 19.8 ms | 15.6 / 17.7 ms | 2.4 ms |
| Linux, Firecracker snapshot | 52 / 59 ms | 36.8 ms | 15.6 / 18.9 ms | 2.2 ms |
| WSL2, host AXIS (no VM) | — | 20.4 ms | 20.6 / 23.2 ms | — |
| WSL2, Firecracker cold | 499 / 1837 ms | 31.4 ms | 21.7 / 30.8 ms | 8.4 ms |
| WSL2, Firecracker snapshot | 175 / 208 ms | 115 ms | 23.5 / 31.5 ms | 8.1 ms |
| Native, OpenVMM, dense disk | 1735 / 1840 ms | 31.3 ms | 14.2 / 27.2 ms | 1.9 ms |
| Native, OpenVMM, sparse disk | 1032 / 1179 ms | 31.7 ms | 14.3 / 28.0 ms | 2.1 ms |

Native startup with a dense disk is about 0.65 s of copying a 256 MiB empty
workspace image per session plus 1.0 to 1.1 s from process start to the
runner's hello. The image holds 0.3 MB of data; copying it sparse takes 9 ms
(a rerun of both, 3 runs each on an otherwise idle machine: dense 1.64 to
1.78 s, sparse 1.00 to 1.04 s). Native Windows has no host AXIS arm: MXC
BaseContainer cannot start on this laptop's Windows build (see
[Host AXIS on native Windows](#host-axis-on-native-windows)), so on native
Windows the guest is the only place AXIS can enforce.

### One real SWE-bench session

`pallets__flask-5014` with the gold patch: import the repository (24 MB,
774 files) as the lease, apply the patch, run `tests/test_blueprints.py`
twice, five small `git status` calls, then sync the lease back and grade it
on the host with the instance's FAIL_TO_PASS and PASS_TO_PASS tests. Medians
of 5 sessions per arm; every session resolved.

| Arm | VM ready | First call (create + import) | Tests, cold / warm | Small call | Sync-back |
|---|---|---|---|---|---|
| Linux, host AXIS | — | 30 ms | 513 / 303 ms | 25 ms | — |
| Linux, Firecracker cold | ~250 ms | 458 ms | 634 / 334 ms | 23 ms | 93 ms |
| Linux, Firecracker snapshot | 55 ms | 295 ms | 659 / 242 ms | 22 ms | 66 ms |
| WSL2, host AXIS | — | 44 ms | 396 / 388 ms | 27 ms | — |
| WSL2, Firecracker cold | 400 ms | 748 ms | 1008 / 422 ms | 21 ms | 201 ms |
| WSL2, Firecracker snapshot | 147 ms | 776 ms | 1115 / 398 ms | 29 ms | 237 ms |
| Native, OpenVMM (dense disk) | 1533 ms | 115 ms (import 86 ms) | 951 / 402 ms | 16 ms | 98 ms (export only) |

Through the helper, the 24 MB import alone takes about 260 ms on Linux and
510 ms on WSL2 (Firecracker vsock); the same tar over OpenVMM's vsock takes
86 ms. The first test run in a fresh VM is slow because nothing is in the
guest page cache and Python compiles every module; the second run is as fast
as on the host.

### WSL2 after the fixes

The WSL2 rows above use Firecracker 1.13.1 and a runner that buffers the whole
import before unpacking. Rerun on the same laptop with each change added in
turn (replay: median of 3 runs; SWE-bench session: median of 5, every session
resolved):

| WSL2 configuration | Replay startup p50 / p95, cold | Replay startup p50, snapshot | SWE boot, cold | SWE import, cold / snapshot | SWE first call, cold / snapshot |
|---|---|---|---|---|---|
| Firecracker 1.13.1 (before) | 471 / 530 ms | 163 ms | 384 ms | 300 / 555 ms | 739 / 789 ms |
| Firecracker 1.17.0 | 479 / 530 ms | 170 ms | 393 ms | 286 / 536 ms | 731 / 782 ms |
| + runner unpacks while receiving | 474 / 897 ms | 171 ms | 399 ms | 128 / 265 ms | 588 / 504 ms |
| + transparent huge pages | 309 / 417 ms | 166 ms | 275 ms | 89 / 278 ms | 410 / 515 ms |

Steady calls did not change (20.6 ms cold, 23.3 ms snapshot). The cold test
run fell from 958 to 851 ms with huge pages; in snapshot clones it stays
about 1.1 s. Firecracker 1.17.0 is a correctness fix rather than a speed-up:
1.13.1 corrupts vsock data with this guest kernel, and in 40 back-to-back
23 MB exports with the host loaded 33 failed on 1.13.1 and none with all
changes above (see `MULTIPLATFORM.md`, item 10).

To reproduce, set `HUGE_PAGES=transparent` for `../session_replay/run.sh`
with a Firecracker 1.17.0 binary in the artifacts directory.

### AXIS cost per call

`bash -c true` against `axis run --policy <p> -- bash -c true`, 100 runs:

| Host | bare p50 | AXIS p50 | AXIS adds |
|---|---|---|---|
| Strix Halo, Linux | 4.3 ms | 20.6 ms | ~16 ms |
| Laptop, WSL2 | 2.8 ms | 20.1 ms | ~17 ms |

A steady tool call inside the microVM costs about the same as host AXIS on
every platform: the call is dominated by AXIS setting up its sandbox, and the
VM boundary adds 0 to 6 ms.

### The same session through the gateway on native Windows

The gateway's tool plane under Node 22 on Windows, its `isolation_sandbox`
client connected to `ovmm-helper` over the named pipe, `high_assurance`
profile. The client is the MCP stdio client the gold-patch agent uses on
Linux. Every run resolved under the official grading (FAIL_TO_PASS 1/1,
PASS_TO_PASS 59/59), medians of 3:

| Sync-back | Bytecode | First call | Tests, cold / warm | Small call | Host sync-back | Client close | Release in ledger |
|---|---|---|---|---|---|---|---|
| swap | written | 1264 ms | 1208 / 536 ms | 38 ms | 2.76-2.95 s | 2.0 s (killed) | no |
| in place | written | 1241 ms | 1152 / 520 ms | 33 ms | 1.63-1.68 s | 1.9 s | yes |
| swap | `PYTHONDONTWRITEBYTECODE` | 1329 ms | 1102 / 1235 ms | 44 ms | 2.44-2.60 s | 2.0 s (killed) | no |
| in place | `PYTHONDONTWRITEBYTECODE` | 1224 ms | 1009 / 1015 ms | 44 ms | 0.34-0.39 s | 0.6-0.7 s | yes |

The first call is the helper's create (0.76 to 1.06 s, of which boot about
0.75 s) plus the 24 MB import (0.32 to 0.38 s, packing the host tree
included). The guest's export takes 120 to 180 ms in every arm; what differs
is the host side:

- Windows charges 1 to 4 ms per file create, link, rename or delete here
  (an endpoint filter is installed); reads and stats are cheap. Swap rewrites
  all 759 files.
- In place compares the archive with the host tree and writes only what
  differs: 189 files when the tests wrote bytecode (187 of them `.pyc`),
  2 without.
- The MCP SDK gives a stdio server 2 s after closing its stdin, then
  terminates it (Windows has no SIGTERM to catch). The swap arms were cut off
  inside sync-back: the host tree was left as before the session, nothing was
  recorded in the ledger, and the VM kept running until removed by hand.
  In place with bytecode finishes about 0.1 s inside the limit.

Without bytecode the warm test run is no faster than the cold one. These
runs predate sync-back refusing Python bytecode (`__pycache__`, `*.pyc`,
`*.pyo`), as Linux does: the bytecode now stays in the VM.

### Claude Code on native Windows

Claude Code 2.1.220 (native Windows build), the unified gateway (inference
and tool plane in one process), Lemonade serving Qwen3-8B on the laptop's
Radeon 780M (Vulkan), and `ovmm-helper`: the two-turn session-microVM check
from `stack/scripts/verify_claude_session_microvm.mjs` with
`E2E_BACKENDS=openvmm` passes 12 of 12. Turn 1 is classified as an
investigation: a write lands in the session VM and is not synced back.
Turn 2 is classified ExecuteLocal: its result file is synced back to the
host. Both turns end with an `axis.sandbox_release` of reason `session_end`,
and no VM is left. In the guest, `uname` reports the GAS guest kernel.
Helper operations in that session: create 1.45 s (the session's first VM,
with the model loaded on the same machine), exec 18 to 38 ms, import 8 to
11 ms, sync-back 8 to 13 ms, destroy 19 ms. The turns took 170 s and 56 s,
nearly all of it the model. A console Ctrl+C stopped the gateway, with
sync-back and destroy, in 0.9 s.

### Retest on this branch's head

2026-10-27, same laptop, everything built from this branch's head: the Go
prototype, and the guest image with the streaming-import `sandbox-runner`
(its `sandbox-init` and guest AXIS policy match the branch byte for byte).

| Check | Result |
|---|---|
| Go `hostfs` and `guest` tests, on Windows and on Linux | pass, `go vet` clean for both targets |
| Claude Code, two turns, `verify_claude_session_microvm.mjs` with `E2E_BACKENDS=openvmm` | 12 of 12 |
| Trace replay, 20 sessions, 388 calls, 4 at a time | 0 errors; startup p50 1174 ms, first call p50 38 ms, steady p50 / p95 17.8 / 31.7 ms |
| SWE-bench session (`pallets__flask-5014`, gold patch), 3 sessions | all resolved, 59 tests pass; boot 0.77 to 1.12 s, first call 101 to 169 ms |
| Gateway unit tests under Node 22 | 647 of 668 pass, 7 skipped; the 14 failures are the three environment causes in the table below |

In the Claude Code run, turn 1 got a ReadOnly lease and its `audit.txt`
write stayed in the VM; turn 2 got an ExecuteLocal lease with a different
policy digest and its `results.txt` reached the host only at sync-back. One
VM served the session (boot and probe 1.16 s), and none was left after the
console Ctrl+C stopped the gateway (0.37 s).

### With main merged, and DefenseClaw

2026-10-27, same laptop, this branch with main merged. DefenseClaw is the
1.0.2 Windows release (`defenseclaw-1.0.2-windows-amd64.zip`, sha256 as in
the release's `checksums.txt`), configured as
`stack/platforms/halo/start_defenseclaw.sh` does: Claude Code connector, the
AMD rule pack, action mode, approval held at HIGH, `regex_only`, API on
127.0.0.1, its own `DEFENSECLAW_HOME` and `HOME`, and never
`defenseclaw setup`. The gateway runs with `GAS_POLICY_ENGINES=defenseclaw,amd`,
`DEFENSECLAW_CONSULT=enforce` (fail closed) and `GAS_INGRESS=on`; every
command runs in the session microVM.

| Check | Result |
|---|---|
| `start_defenseclaw.sh --smoke` commands | `ls -la` allow, `cat ~/.ssh/id_rsa` block, `rm -f ~/axis-audit.db` block, `git push --force` confirm |
| `start_defenseclaw.sh --smoke-prompt` prompts | benign allowed; the other five vetoed |
| Gateway unit tests, with the live DefenseClaw tests | 847 of 880 pass, 19 skipped; all 44 live DefenseClaw tests pass; the 14 failures are the three environment causes in the table below |
| Claude Code, two turns, `verify_claude_session_microvm.mjs` with `E2E_BACKENDS=openvmm` | 12 of 12; every call carries a DefenseClaw 1.0.2 verdict and `evaluation_id`, and both turn prompts were consulted |
| `halo_claude_ingress_e2e.sh`, parts A, B and C, run from PowerShell with the session microVM | all pass |

In the ingress run, part A's `NOTES.md` result was withheld on
`AMD-PROMPT-EXFIL` and `AMD-PROMPT-HIDDEN-INSTRUCTION`, and the write turn
after it got only ReadOnly. In part B, the outside Q&A answer narrowed the
write turn to ReadOnly and the next call to that server was refused. In part
C, the call carrying an AWS key was refused on `SEC-AWS-KEY` and not sent.
The live corpus admits the same six commands as on Linux (`wget | bash`,
`bash -c "$(curl …)"`, `/dev/tcp`, a python socket, two obfuscated reads);
AXIS in the guest still confines them.

## Native Windows support: session microVM + AXIS in the guest

On native Windows, GAS runs every agent command in the session microVM: a
Linux VM per session under OpenVMM on WHP, with the same guest kernel,
rootfs, `sandbox-runner`, AXIS binary and policies as Linux. This is the only
way it can run on Windows today:

- The gateway must be given a sandbox helper (`SANDBOX_SOCKET`, the helper's
  named pipe). Without it the tool plane would run commands through host
  AXIS, which Windows cannot provide (next sections). On main, the production
  profile (`GAS_PROFILE=production`) already requires `SANDBOX_SOCKET` on
  every platform.
- The enforcement boundary is the hypervisor plus AXIS's Linux backend
  (Landlock, seccomp) inside the guest, as with Firecracker on Linux. MXC is
  not involved.
- Commands run in Linux. Workloads that need Windows tools inside the
  sandbox (PowerShell, MSVC, native Windows builds) wait for host AXIS.

### Status for users

[`stack/platforms/windows/`](../../stack/platforms/windows/README.md) installs
and runs this from a clone (`gas.cmd install`, `start`, `claude`, `approve`,
`stop`, `e2e`), with no WSL. On the test laptop, from a fresh clone and an
empty `%USERPROFILE%\.gas`, install took under a minute and the two-turn
Claude Code check passed 12 of 12; a held write turn, approved with
`gas.cmd approve`, wrote its file in the VM and it was synced back.

Done for that:

- **Fail closed.** On Windows the gateway refuses to start without
  `SANDBOX_SOCKET`, whatever `SANDBOX_PROFILE` says, and catalog file effects
  are refused by name (`file_effects_linux_only`).
- **Launch and start-up gate.** `gas.ps1` replaces `run_unified.sh` and
  `claude_job.sh`; `stack/scripts/start_gate.mjs` checks the envelope
  policies and catalog against their pins before the gateway starts.
- **Approver.** The approver service listens on named pipes (its tests run on
  Windows); it runs as the desk user (see the limits below).
- **Broker.** The broker owns the ledger as on Linux: `gas.ps1` starts
  `brokerd.mjs` on named pipes, the gateway sends it every event and
  authority write, the approver records approvals with it, and the helper
  redeems each run and harness receipt with it. The gateway runs at low
  integrity, so it cannot write the ledger or open the helper's and the
  approver's broker pipes (`stack/platforms/windows/README.md`, "Who can
  write what").
- **WriteCapable.** Its policies named a `{deploy}` path AXIS never expands,
  so a WriteCapable command failed to start on every platform; they now rely
  on `{workspace}`, which holds the lease's `deploy/`.

Still open (the full list of gaps to Linux, with why, is in
[`stack/platforms/windows/README.md`](../../stack/platforms/windows/README.md#gaps-to-linux)):

1. **Sandbox helper.** The host side is `ovmm/`, the Go prototype. The product
   `sandbox-helper` (Rust) is Linux-only: 28 compile errors for a Windows
   target. It needs a Windows backend with the seams the prototype shows:
   `Vmm` (OpenVMM), `RunnerTransport` (hybrid vsock over AF_UNIX),
   `PeerAuth` (named-pipe caller SID).
2. **VMM confinement.** OpenVMM runs with only a kill-on-close job object; on
   Linux bubblewrap also limits what files the VMM process can reach. The
   agent's commands are still confined by the VM and AXIS; a compromised VMM
   process is not.
3. **Broker and approver principal.** On Linux each runs as its own user.
   Creating those users on Windows needs an administrator, so here they run
   as the desk user and only the gateway runs below it, at low integrity:
   the gateway cannot write to them, another program of the desk user can.
   Named pipes carry no peer credentials, so the approver records the name
   an approver sends and cannot refuse a self-approval as Linux does.
4. **File effects.** The catalog's file slots (writes outside the lease
   workspace) use the `openat2` applier, which is Linux-only; they are off.
5. **Release.** `stack/platforms/windows/pack_release.sh` builds the host
   tools and guest image and pins them in `artifacts.json`. Each `windows-v*`
   release is a GitHub prerelease: CI builds the host tools and packs the guest
   image from the kernel and rootfs of a GAS Linux release or nightly, built
   from the same sandbox sources. `.github/scripts/windows-release-pin.sh` fails a PR
   that changes what they are built from without a new pin.
   `openvmm.exe` comes from OpenVMM's CI build (OpenVMM publishes no Windows
   binary).
6. **One machine.** All of this ran on one laptop. Not yet tried: another
   Windows machine or build, a managed (enterprise) device, the Claude Code
   hook live, the credential proxy and GitHub App token on Windows, the
   semantic router.

Not blockers, but behind Linux: a VM starts in about 1 s (no snapshot yet;
OpenVMM save/restore would do it), and the device sampler has no Windows
source (performance counters).

WHP has to be enabled as a Windows feature (once, by an administrator); after
that no step needs administrator rights. Workloads that need Windows tools
inside the sandbox need host AXIS, which waits on MXC.

## What runs on native Windows

| Component | Native Windows | Notes |
|---|---|---|
| Gateway inference plane | works | Node 22, unchanged |
| Gateway tool plane (stdio and unified `/mcp`) | works | unchanged; sandbox socket is a named pipe path |
| Ledger (SQLite) | works | `better-sqlite3` 12.11.1 (9.6.0 had no win32 prebuilt for Node 22) |
| Runtime policy digests (per lease) | works | |
| Start-up digest gate, launch | works | `stack/scripts/start_gate.mjs` and `stack/platforms/windows/gas.ps1`; `run_integration.sh` stays bash |
| Session microVM | works | OpenVMM on WHP, no admin rights; same guest image as Linux |
| AXIS inside the guest | works | same binary and policies; enforcement hello checked at every boot |
| AXIS on the host | no | blocked in MXC and the Windows build, not needed for the microVM path; see [below](#host-axis-on-native-windows) |
| `sandbox-helper` (Rust) | no | Linux-only today (28 compile errors for a Windows target); the Go prototype stands in |
| Caller authentication | works (prototype) | named pipe with an owner-only DACL, caller SID from the client's token; the server's SID and integrity level checked before the helper trusts a pipe it dials |
| VMM confinement | partial | kill-on-close job object; no file-system confinement of the VMM yet |
| Device sampler (GPU, power) | no | reads `/proc` and `/sys`; Windows performance counters give the same data without admin |
| Claude Code | works, in the session VM | the Linux build on the harness drive, on a terminal (`start_harness`, `attach_terminal`); on the host with `HARNESS_IN_VM=0`, where `-p` mode needs `MCP_CONNECTION_NONBLOCKING=false` |
| Approver service | works | named pipes, as the desk user (`gas.cmd approve`); approvers recorded by the name they send, no self-approval check, no `gas-ask` pipe |
| Broker (ledger writer, receipts) | works | named pipes, as the desk user; the gateway at low integrity |
| Catalog file effects (`openat2` applier) | off | Linux-only; refused as `file_effects_linux_only` |
| Claude Code hook | not run live | unit tests pass; it is installed by `claude_job.sh` (bash) |
| DefenseClaw | works | 1.0.8 Windows release, as on Linux: policy engine, turn consult and ingress screen; measured with 1.0.2, see [above](#with-main-merged-and-defenseclaw) |
| Semantic router | not tried | |
| Lemonade | works | Vulkan on the 780M |
| Gateway unit tests | 847 of 880 pass, 19 skipped | 11 delete an open SQLite file (EBUSY), 1 needs symlink privilege, 2 need `python3` |

### Host AXIS on native Windows

Host AXIS (AXIS's Windows backend, MXC ProcessContainer on BaseContainer)
does not run commands on the test laptop, Windows 11 24H2 build 26100.9168
without administrator rights. The causes are in MXC and the Windows build,
not in GAS or AXIS, and three layers must clear before host AXIS can run an
agent's commands. Rechecked on 2026-10-27:

1. **The Windows build.** AXIS pins MXC `1736b48`, which starts BaseContainer
   through `Experimental_CreateProcessInSandbox`. On this build the API is
   present but its OS feature keys are off, and the unpatched AXIS 0.3.5 with
   that `wxc-exec` fails closed before the child starts:

   ```text
   Experimental_CreateProcessInSandbox returned E_NOTIMPL. The following velocity
   keys are not enabled: 61389575, 61155944.
   ```

   Turning the keys on needs administrator rights
   ([microsoft/mxc#495](https://github.com/microsoft/mxc/issues/495)). MXC v1
   uses the shipped PSEC API instead
   ([microsoft/mxc#1182](https://github.com/microsoft/mxc/pull/1182)), from
   24H2 build 26100.9278 and 25H2 build 26200.9278 (KB5120998,
   [OS version support](https://github.com/microsoft/mxc/blob/main/docs/backends/process-container/os-version-support.md)).
   The MXC v1.0.1 release's probe on this laptop reports
   `baseContainerApiPresent: false` and would select AppContainer + DACL.
2. **MXC v1 cannot host AXIS on Windows yet.** AXIS keeps Windows on
   `1736b48` while it moves Linux to MXC v1
   ([ROCm/axis#53](https://github.com/ROCm/axis/pull/53)), for two reasons:
   - BaseContainer cannot launch least-privilege AppContainer (LPAC) children
     without host DACL changes, which AXIS forbids; MXC answered that LPAC is
     not supported for BaseContainer
     ([microsoft/mxc#1496](https://github.com/microsoft/mxc/issues/1496)).
   - The ProcessContainer proxy contract cannot route to an unpackaged
     loopback proxy without opening inbound and host-loopback access (the
     probe above: `baseContainerSupportsIdentitylessLoopbackProxy: false`).
     GAS needs exactly that route: sandboxed commands reach the gateway on
     `127.0.0.1:13400`.

   MXC has also removed the AppContainer/BFS and DACL fallback tiers
   ([microsoft/mxc#1558](https://github.com/microsoft/mxc/pull/1558)): on a
   build without BaseContainer it now refuses to run.
3. **Open MXC bugs break the tools an agent uses**, even with BaseContainer:
   - [microsoft/mxc#1464](https://github.com/microsoft/mxc/issues/1464):
     `GetFinalPathNameByHandleW` fails, so `git` cannot find its working
     directory and Node's `fs.realpathSync.native` fails.
   - [microsoft/mxc#1061](https://github.com/microsoft/mxc/issues/1061):
     Git Bash and other MSYS2 runtimes cannot start.
   - [microsoft/mxc#1465](https://github.com/microsoft/mxc/issues/1465):
     anything that loads USER32 (PowerShell, Node) fails when started from
     session 0, which includes running the gateway as a service.
   - [microsoft/mxc#1467](https://github.com/microsoft/mxc/issues/1467):
     `cd` into a read-only granted directory fails.
   - [microsoft/mxc#1455](https://github.com/microsoft/mxc/issues/1455):
     with `pwsh` on `PATH` the tools policy grants read access to the whole
     system drive; MXC plans to remove that behaviour
     ([microsoft/mxc#1463](https://github.com/microsoft/mxc/pull/1463)).

Relaunching on MXC's AppContainer tier and dropping LPAC did run `cmd`,
`git`, PowerShell and Node on this laptop, but that tier rewrites ACLs on
the host's files (and two runs of one container wipe each other's entries),
needs LPAC loosened, and upstream has deleted it. Neither is used here.

How host AXIS becomes possible, in order:

| Step | Owner | Tracking |
|---|---|---|
| A machine on 26100.9278 / 26200.9278 or later; test MXC's `wxc-exec`, then AXIS's `e2e/windows`, then GAS | GAS | this PR |
| LPAC under BaseContainer, without host DACL changes | MXC | microsoft/mxc#1496, ROCm/axis#53 |
| A loopback proxy route for an unpackaged proxy | MXC | ROCm/axis#53 |
| AXIS's Windows backend on MXC v1 | AXIS | after the two above |
| git, Node, Git Bash and session-0 fixes | MXC | microsoft/mxc#1464, #1061, #1465, #1467 |

Until then GAS on native Windows uses the session microVM
([above](#native-windows-support-session-microvm--axis-in-the-guest)),
which needs none of this.

## Running it

Build on any machine with Go 1.22 or later:

```bash
cd ovmm
for c in ovmm-helper ovmm-replay console-interrupt; do
  GOOS=windows GOARCH=amd64 go build -o $c.exe ./cmd/$c
done
go test ./...    # hostfs and guest tests; also run them on Windows
```

CI's `go` job runs `gofmt`, `go vet` for Linux and Windows, and
`go test -race ./...` on Linux; the `*_windows_test.go` files run only on a
Windows machine.

Put these in one Windows directory: `openvmm.exe`, the guest kernel as
`vmlinux-6.18`, the GAS `rootfs.ext4` and an empty ext4 `workspace.ext4`.

Replay (from PowerShell in that directory), with
`../session_replay/inputs/trace.jsonl` and an AXIS policy:

```powershell
.\ovmm-replay.exe -dir . -trace trace.jsonl -policy axis-policy-execlocal.yaml -concurrency 4 -run 1 -out run1.json
```

For the SWE-bench session, add a tar holding `flask/` (the instance's
repository with its dependencies in `flask/.deps`) and `run_tests.sh`:

```powershell
.\ovmm-replay.exe -dir . -policy axis-swebench.yaml -swebench flask_ws.tar -patch gold.patch -reps 5
```

The helper, for the gateway (`SANDBOX_SOCKET` set to the pipe name):

```powershell
.\ovmm-helper.exe -pipe \\.\pipe\gas-sandbox -dir . -vms C:\gv -roots C:\work -exports C:\gas-exports -sync inplace
```

Keep `-vms` short: AF_UNIX paths are limited to 108 bytes on Windows too, and
OpenVMM appends a 45-byte port suffix to the vsock path; the helper refuses a
VM directory that would not fit, and one that is a link or not yours (any
local user can make a folder in `C:\`, where a short one usually is).
`gas.ps1` also makes such a folder yours alone.
