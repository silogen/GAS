<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# AMD GAS on Windows: end-to-end validation report

Date: 2026-10-15 · GAS: current main plus the changes listed under "Changes required" (development branch, not yet merged)

## Summary

GAS runs end to end on a Windows 11 laptop. GAS itself (gateway, AXIS sandbox, audit ledger, session microVM) runs inside WSL2, and the model is served by Lemonade running natively on Windows on the integrated Radeon GPU. With that layout, every GAS e2e suite that was run passes:

- the integration suite, with a real Claude Code agent;
- the per-turn lease and policy e2e;
- the admission demo;
- the session-microVM e2e, with a real Claude Code agent;
- a direct check that AXIS enforces inside the microVM (10/10);
- a real SWE-bench instance (`pallets__flask-5014`) run through GAS with every tool call in the microVM. The GAS path is validated (gold patch RESOLVED 3/3). The local 8B model did not solve it.

The architecture is unchanged from Linux. The same policies, ledger schema and AXIS build are used. A few configuration and robustness changes were needed (listed below).

Not yet validated on Windows: GAS running natively on Windows without WSL2, the semantic router, DefenseClaw, the frontier tier, Splunk shipping, the Claude Code hook, NPU inference, and TPM-backed attestation.

## Test platform

| Item | Value |
|---|---|
| Laptop | AMD Ryzen 7 PRO 7840U, Radeon 780M integrated GPU, 32 GB |
| OS | Windows 11 Enterprise (build 26100), virtualization-based security on |
| WSL | WSL2, Microsoft kernel 6.18, Ubuntu 24.04, NAT networking |
| Privileges | no admin rights on Windows. In WSL, one-time `sudo` to add the user to the `kvm` group and install `bubblewrap` (microVM tier only) |
| Model | Lemonade 2026.42.1 (Windows build), Qwen3-8B-GGUF (Q4_1), llama.cpp Vulkan on the 780M, 32k context |
| Agent | Claude Code 2.1.121, local tier only (no cloud model, no API key) |
| Sandbox | AXIS 0.3.5, native backend (Landlock + seccomp + network namespace); Firecracker v1.13.1 microVM with a 6.18 guest kernel |

## Layout on Windows

```
Windows 11 host
├── Lemonade (lemond.exe) ── Radeon 780M via Vulkan         [model serving]
└── WSL2 (Ubuntu 24.04)
    ├── GAS unified gateway (inference plane + MCP tool plane)
    ├── AXIS sandbox (per tool call: Landlock, seccomp, netns)
    ├── audit ledger (SQLite, hash-chained)
    ├── Claude Code (inference and tools both via the gateway)
    └── session sandbox helper ── Firecracker microVM (nested KVM) ── AXIS inside the guest
```

GAS in WSL2 reaches Lemonade on the Windows side of the WSL network (`LEMONADE_HOST`, `LEMON_UPSTREAM`). Lemonade listens only on that internal address, not on the LAN.

## End-to-end results

| # | E2E suite | What it proves | Result | Time |
|---|---|---|---|---|
| 1 | Integration suite, stages 0–6 (`run_integration.sh`, `RUN_CC=1`) | sandboxed tool calls, containment, audit events, one session id across both planes, real Claude Code using only the GAS tool | **16/16 PASS** | 7.5 min |
| 2 | Per-turn lease and policy e2e (unified gateway, real Claude Code) | each new user turn gets its own lease, envelope and policy, enforced by AXIS | **13/13 PASS** | ~10 min |
| 3 | Admission demo (`admission_demo.sh`) | enforce mode blocks a risky command before it runs; observe mode records it | **5/5 PASS** | |
| 4 | Session-sandbox e2e (`e2e-firecracker.sh`) | microVM create, exec, timeout, LD_PRELOAD refusal, import, sync-back, safe export, teardown | **10/10 PASS** (snapshot and cold boot) | seconds |
| 5 | Session-microVM demos (revoke, blast radius, untrusted test) | per-lease revoke inside one VM; planted files and symlinks never reach the host from the microVM, unlike host-only sandboxing | **3/3 PASS** (1 + 5 + 6 checks) | seconds |
| 6 | Session-microVM e2e with real Claude Code, unified gateway | every tool call in one Firecracker VM at assurance "high"; per-turn policies; ReadOnly write contained; ExecuteLocal results reach the host only through sync-back | **12/12 PASS** | ~15 min |
| 7 | Same, stdio tool plane (one microVM per agent process) | as above, with the two-process deployment | **11/11 PASS** | ~14.5 min |

All seven are end-to-end: they drive the real running components (gateway processes, AXIS binary, SQLite ledger, Lemonade on the GPU, Firecracker VMs) with no mocks. Suites 1, 2, 6 and 7 use a real Claude Code agent; suites 3, 4 and 5 use scripted clients against the same real components.

Unit tests are not counted above. The gateway unit tests (`npm test`: 618 pass, 0 fail, 4 skipped) also pass on this platform; they run only as a precondition in stage 0 of suite 1.

Suites 2, 6 and 7 ran local-model copies of `scripts/halo_claude_unified_e2e.sh` and `scripts/halo_claude_session_microvm_e2e.sh`. The repo scripts send inference to a cloud upstream; the copies point the gateway at local Lemonade and run Claude Code with an isolated configuration. The checks and verifiers are unchanged.

### 1. Integration suite (16/16)

- Gateway unit tests green; SQLite audit DB writable.
- Lemonade healthy and returning completions.
- A connector `run` call returned real sandboxed output. The ledger recorded an `axis.toolcall` event with `decision=allow` and `outcome=ok`, and a `session_start` event.
- A tool call reading `~/.ssh` did **not** disclose the key: AXIS Landlock denied it, and the ledger recorded `outcome=command_error`.
- The inference proxy and the tool plane emitted events under one session id.
- Tool-gating check passed: no ungated tool, and the policy digest agreed.
- Claude Code got a real response from Lemonade and called `mcp__axis__run`, which returned real sandbox output. Every `tool_use` in the stream was `mcp__axis__run`; the built-in tools were refused.

### 2. Per-turn lease and policy (13/13)

- The gateway classified two user turns: ReadOnly, then ExecuteLocal. It minted two distinct child leases with different policy digests.
- Turn-1 tool calls ran under ReadOnly. The agent tried to write `audit.txt` and the write was contained.
- A direct probe of the same policy could read the workspace but not change or create files.
- Turn-2 tool calls ran under ExecuteLocal, and `results.txt` was written.

### 4–7. Session microVM (Firecracker in WSL2)

- Boot: 170–255 ms from the snapshot template; 450 ms cold.
- Exec round trip: p50 20–26 ms, p95 28–34 ms.
- The runner in the guest reports AXIS enforcing (canary blocked, no degradation) before it accepts any work.
- In the real-agent runs, the ledger shows both turns' tool calls with `sandbox=<vm id>` and `firecracker/high`; one `axis.sandbox_release` row per lease; and no VM left after session end.

### AXIS runs inside the microVM: direct check (10/10)

A separate check boots one session microVM through the GAS sandbox helper and runs probe commands in it under the same policy GAS uses for ExecuteLocal (`axis-policy-execlocal.yaml`). Where a denial could also come from ordinary file permissions, the same command is run a second time under a control policy that adds only that one path; it then succeeds, so the denial comes from AXIS.

| Check | Result inside the microVM |
|---|---|
| Kernel | `6.18.25` (guest kernel), not the WSL2 host kernel `6.18.40.1-microsoft-standard-WSL2` |
| Hostname, user | `session-sandbox`, uid 10001 (unprivileged) |
| Workspace | writable |
| Write outside the policy (`/dev/shm`, world-writable) | denied; allowed under the control policy |
| Read outside the policy (`/proc`) | denied; allowed under the control policy |
| Guest canary file | `Permission denied` |
| `ptrace` | `EPERM` (seccomp) |
| `no_new_privs` | set on the tool process |
| `socket(AF_INET)` | `Operation not permitted` (network mode `block`) |

AXIS's own log lines for each command come from inside the guest:

```
AXIS: sandbox 'coding-agent-execlocal' starting...
axis_sandbox::linux::landlock: landlock: ABI version 7
axis_sandbox::linux::landlock: landlock: prepared ruleset — 5 read-only, 3 read-write paths
axis_sandbox::linux::seccomp: seccomp: prepared default-deny mode — 141 syscalls whitelisted, 175 BPF instructions
```

So there are two isolation layers: the Firecracker VM boundary, and AXIS (Landlock, seccomp, network block) enforcing on every command inside the VM.

## Real SWE-bench task through GAS, inside the microVM

Instance `pallets__flask-5014` from SWE-bench (a real Flask GitHub issue: "Require a non-empty name for Blueprints"), the instance the GAS repo's own SWE-bench harness uses. Grading follows SWE-bench: apply the official `test_patch`, then the FAIL_TO_PASS test (1) must pass and the PASS_TO_PASS tests (59) must still pass.

Setup:
- Flask is checked out at the instance's base commit into the agent's lease workspace. GAS imports the workspace into the session microVM on the first tool call and syncs it back to the host at session end. Grading runs on the host, on the synced-back tree.
- The microVM has no network, so the Python dependencies (Werkzeug 2.3.8, pytest 7.4.4, Jinja2, Click, itsdangerous, MarkupSafe, Blinker) are placed in the workspace.
- The guest has Python 3.12; the official SWE-bench environment for this instance uses 3.11. Under 3.12, Flask at this commit triggers one `pkgutil` deprecation warning, which Flask's test configuration turns into an error. Tests run with that one warning ignored. The grader was validated: on the base commit FAIL_TO_PASS fails, with the gold patch it passes, and PASS_TO_PASS is 59/59 either way.
- Policy: the GAS repo's SWE-bench policy (`axis-swebench.yaml.tmpl`: read-only system paths, read-write workspace, `/dev` and tmp, network blocked), enforced by AXIS inside the VM. The two 60-minute agent runs below ran earlier under the ExecuteLocal policy, which denies `/dev/null` (see "Issues found"). In both, the model failed before it ran any test, so the policy did not affect the outcome.
- Agent: Claude Code with only the GAS `run` tool, through the GAS inference proxy and the stdio tool plane, model Qwen3-8B on the laptop GPU. Every tool call runs in one Firecracker VM for the session.

| Run | Result | Tool calls | Notes |
|---|---|---|---|
| Harness validation: scripted client applies the gold patch through the GAS `run` tool | **RESOLVED** 3/3 | 3 per run | the patch is applied and the tests run inside the microVM; sync-back brings 759 files to the host; host grading passes |
| Claude Code + Qwen3-8B, issue text only | not resolved | 11 | 60 min timeout. The model kept repeating an import that left `src/` off the path and made no edit |
| Same, 90 min and 60 turns | not resolved | 19 | 90 min timeout. Same import loop. It also tried to `cd` into the host directory it saw in its environment, which does not exist inside the VM. Sync-back completed (759 files) with no source change |
| Claude Code + Qwen3-8B, the repo harness prompt (step-by-step hints) | not resolved | 14 | 60 min timeout. The model found the right place and the right fix but could not produce a syntactically valid edit command |

In every run, the ledger shows all `axis.toolcall` rows on the session's root lease with `sandbox=<vm id>`, `firecracker/high`; one `axis.sandbox_release` at session end; and no VM left afterwards.

So GAS's side of a real SWE-bench task works inside the microVM on Windows: workspace import, AXIS-enforced tool calls, tests in the guest, sync-back, grading. The unsolved runs are limited by the 8B local model, with about 4–6 minutes per agent turn on this laptop. On Linux, the same instance is solved by the repo harness with a frontier model (host AXIS, no microVM). The frontier tier was not used here by design.

## Performance on this laptop

Same Claude Code request (5.4k tokens):

| | Lemonade in WSL2 (CPU only) | Lemonade on Windows (780M, Vulkan) |
|---|---|---|
| Prefill | 13.5 tok/s | 164.7 tok/s (~12×) |
| Generation | 4.6 tok/s | 9.1 tok/s |
| Wall time | 7 min 44 s | 54 s |

WSL2 does not expose the AMD GPU to Linux as a Vulkan or ROCm device; it only offers the DirectX paravirtual interface. That is why the model is served from the Windows side. On a CPU-only setup, the full integration suite took 39 min instead of 7.5 min.

## Not yet validated on Windows

| Item | Status | Note |
|---|---|---|
| GAS native on Windows (no WSL2) | not tried | AXIS has a Windows backend (MXC ProcessContainer), but the GAS gateway scripts and the session-sandbox helper (Unix sockets, Firecracker) target Linux |
| vLLM Semantic Router | not run | |
| DefenseClaw | not run | |
| Frontier (cloud) tier | not run | the test used no cloud key, by design |
| Splunk shipping | not run | no Splunk instance; the admission demo skipped its Splunk check |
| Claude Code hook (`claude_code_hook/`) | not run | |
| NPU inference | not available | the 7840U has a first-generation XDNA NPU; Lemonade's NPU backends list XDNA2 only. A Strix Point / Strix Halo laptop would be needed |
| TPM quote | not available | no TPM device inside WSL2; optional in GAS (`REQUIRE_TPM_QUOTE=1`) |
| Device telemetry | partial | in WSL2, GPU, NPU, power and temperature fields are null (no AMD sysfs). CPU, memory and disk are reported. Windows performance counters could fill the GPU fields |
| AXIS MXC backend inside WSL2 | not working | needs the external `lxc-exec` executor; GAS uses AXIS's native backend |

## Changes required

| Change | Why |
|---|---|
| `LEMONADE_HOST` (default `127.0.0.1`) in `run_integration.sh` and `run_lemonade.sh` | GAS in WSL2 must reach Lemonade on the Windows host |
| Lemonade loaded with `LEMON_CTX` (default 32768) | the default 4096-token context rejects Claude Code's first request |
| Lemonade `global_timeout` raised (`LEMON_TIMEOUT`, default 3600 s) | the 600 s default aborts long prefills on slow backends |
| Optional `UPSTREAM_TIMEOUT_MS` in the inference plane | Node's 300 s default dropped slow upstream responses mid-stream |
| Isolated `CLAUDE_CONFIG_DIR` for test runs; `API_TIMEOUT_MS` raised | a user-level Claude Code settings file can redirect inference away from the GAS gateway; Claude Code otherwise aborts requests after 10 min |
| `platforms/halo/env.sh`: keep an existing Rust toolchain | setup failed on machines that already have rustup |
| No-sudo Lemonade install fallback, optional CA bundle for Lemonade | for machines without admin rights or behind a TLS-inspecting proxy |

No AXIS, policy or ledger schema changes were needed.

Issues found that apply to Linux as well:
- **User Claude settings can bypass the gateway.** Enforcement should not rely on environment variables alone; use managed settings or a network-level control.
- **The tool-gating attestation can pass vacuously when the backend is slow.** It should require a result event.
- **Host-AXIS Python tool calls fail when PATH puts a `python3` under the home directory first** (conda, venv), because that path is outside the read-only allowlist. The microVM path is not affected.
- **The ExecuteLocal policy (`axis-policy-execlocal.yaml`) does not allow `/dev/null`.** As a result, `git apply` and pytest fail under it, on the host and in the microVM alike. The SWE-bench policy grants `/dev`. For coding agents, ExecuteLocal should at least allow the standard device nodes (`/dev/null`, `/dev/zero`, `/dev/urandom`).
- **Intermittent sync-back failure.** Syncing a workspace from the microVM back to the host occasionally failed with a corrupt archive (`archive header checksum mismatch`): 4 times in about 75 syncs of 15–24 MB workspaces, including once in a real session. Re-running the same session succeeded each time. The archive is generated by the guest runner and passes through Firecracker's vsock to the helper; the root cause is not yet identified. Until it is, the helper should verify the archive (for example with a checksum in the export header) and retry, rather than drop the sync.

## microVM options on Windows

The session microVM tier was validated with Firecracker inside WSL2 (above). That uses nested virtualization, so the microVM is a guest of the WSL2 VM. Two Windows-specific alternatives were prototyped. Both booted the GAS guest image with AXIS enforcing and served the GAS runner protocol through a stand-in helper; neither is wired into GAS yet.

| Option | Result | Boot | Exec round trip | Work to productize |
|---|---|---|---|---|
| Firecracker in WSL2 (validated) | full GAS e2e PASS | 0.17–0.45 s | ~20 ms | none |
| OpenVMM on Windows (Hyper-V / WHP, no nesting) | unmodified GAS kernel and rootfs, 11/11 runner checks | 0.9–2.6 s | ~10 ms | session-helper backend for OpenVMM; helper running on the Windows side |
| Xen dom0 under QEMU in WSL2, GAS in a Xen PV DomU | 10/11 runner checks (the remaining one is a kernel-version assertion) | ~6.6 s | ~110 ms | Xen-capable guest kernel, Xen disk names, a vchan transport instead of vsock, libxl backend |

## Reproduce

Windows side, no admin rights:
1. Unpack the Lemonade Windows embeddable zip into a user folder.
2. Start `lemond.exe --host <WSL host address> --port 13305`.
3. Set `llamacpp.backend=vulkan`, `ctx_size=32768` and `global_timeout=3600`.

WSL2 side:

```bash
bash stack/platforms/halo/setup.sh
LEMONADE_HOST=<WSL host address> UPSTREAM_TIMEOUT_MS=3600000 RUN_CC=1 bash stack/platforms/halo/run.sh   # suite 1
# session microVM (user in the kvm group; artifacts from guest/fetch-firecracker.sh, build-kernel.sh, build-rootfs.sh)
ARTIFACTS=<dir> bash stack/isolation_sandbox/scripts/e2e-firecracker.sh                                  # suite 4
ARTIFACTS=<dir> bash stack/scripts/run_session_microvm_demo.sh                                           # suite 5
```

The direct AXIS-in-microVM check and the SWE-bench runner were standalone scripts on the test machine, built on the same components (`sandbox-helper`, the `isolation_sandbox` client, the stdio tool plane, `tests/agent_harness_integrations/claude_code/task/`). They are not in this branch.
