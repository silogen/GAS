<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Isolation strategy on real session shapes: host AXIS vs container vs microVM — Halo

## At a glance

- **Workload:** 20 normalized Claude SWE-bench session shapes
  (`inputs/trace.jsonl`, sha256 `0f9b7b5a…`), 388 calls per run, 4 sessions
  at a time
- **Design:** 5 arms × 3 interleaved runs on one Halo host, **5,820 measured
  calls, 0 errors**, then the same 11 hostile calls through every arm
- **Speed:** a per-lease Firecracker microVM with AXIS inside launches in
  **56 ms from a snapshot** (147 ms cold), and its steady call is **within
  ±1.3 ms of host AXIS** (14.7 / 16.3 vs 15.9 ms p50). A per-session
  container is not faster: 127 ms launch and +3.3 ms per call with the same
  runner, +71 ms per call with `podman exec`.
- **Safety:** of 11 probes, host AXIS exposes **5**, a container (AXIS
  inside, no network, memory-capped) exposes **3**, the microVM exposes
  **0**. What only the microVM contains: the host kernel, and files a tool
  plants for the host to act on after the session (`.envrc`, symlinks).

## The helper's backends (rerun)

The helper now has an `oci` backend (a container per sandbox, same guest
image, runner and AXIS as the microVM, workspace copied in rather than
bind-mounted). This rerun puts it next to the microVM through the same
`LeaseSandboxPool` path. Same trace and host, 5 arms × 3 interleaved runs,
**5,820 calls, 0 errors**. Median of 3 runs:

| Execution path | `assurance` | Launch p50 | First call p50 | Steady p50 / p95 | Steady p50 vs host | Probes exposed |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Host AXIS per call | — | 0 ms | 16.3 ms | 16.1 / 19.8 ms | baseline | 5 / 11 |
| Container, `podman exec` + AXIS per call | — | 82 ms | 102.2 ms | 87.9 / 176.3 ms | +71.8 ms | 3 / 11 |
| **Helper `oci` backend** (runc) | `low` | 167 ms | 19.4 ms | 18.9 / 21.0 ms | +2.8 ms | **1 / 11** |
| **Helper Firecracker**, cold boot | `high` | 150 ms | 15.8 ms | 14.6 / 16.9 ms | −1.5 ms | **0 / 11** |
| **Helper Firecracker**, snapshot restore | `high` | **57 ms** | 33.0 ms | 16.3 / 22.2 ms | +0.1 ms | **0 / 11** |

Per-run steady p50: host 15.9 / 16.4 / 16.1; oci 18.9 / 18.9 / 18.6;
Firecracker cold 14.6 / 15.1 / 14.4; snapshot 16.3 / 16.8 / 14.9 ms.
Per-run launch p50: oci 147 / 167 / 174; cold 158 / 150 / 145; snapshot
57 / 60 / 52 ms.

- **The oci backend contains everything but the kernel.** Copying the
  workspace in and filtering sync-back closes the two holes the bind-mounted
  containers leave (`.envrc`, the symlink to `/etc/shadow`). The one probe
  it still exposes is the shared host kernel, which is exactly what
  `assurance: low` says.
- **Firecracker is the right default.** Snapshot restore launches 3× faster
  than a container and matches host AXIS per call; the container is +2.8 ms
  per call and slower to launch (engine client, tar of the workspace, AXIS
  probe).
- **Jailing the VMM is free.** With each Firecracker confined by bubblewrap
  (a separate rerun, same trace, 3 runs, 3,492 calls, 0 errors):
  launch p50 150 ms cold and 59 ms from a snapshot, steady p50 14.7 and
  15.9 ms, 0/11 probes exposed. Per-run launch p50: cold 144 / 150 / 155,
  snapshot 52 / 59 / 65 ms. Session end drops to ≈2 ms only because the
  helper now kills bubblewrap and Firecracker exits on its parent-death
  signal without being waited for; it is not a real saving.

## Speed (median of 3 runs)

| Execution path | Launch p50 / p95 | First call p50 | Steady p50 / p95 / p99 | Steady p50 vs host | Session end p50 | Wall · calls/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Host AXIS per call** (connector default) | 0 / 4 ms | 15.8 ms | 15.9 / 19.6 / 21.8 ms | baseline | 0 ms | 2.18 s · 178 |
| Container, `podman exec` + AXIS per call | 75 / 185 ms | 79.6 ms | 87.0 / 180.4 / 253.8 ms | +71.1 ms | 79 ms | 13.63 s · 28 |
| Container, sandbox-runner + AXIS per call | 127 / 202 ms | 19.7 ms | 19.2 / 21.6 / 23.3 ms | +3.3 ms | 68 ms | 3.57 s · 109 |
| **microVM (cold boot)** + runner + AXIS | 147 / 216 ms | 15.9 ms | 14.7 / 16.9 / 17.8 ms | **−1.2 ms** | 66 ms | 2.98 s · 130 |
| **microVM (snapshot restore)** + runner + AXIS | **56 / 64 ms** | 31.5 ms | 16.3 / 21.7 / 23.0 ms | **+0.3 ms** | 74 ms | 2.76 s · 141 |

Per-run steady p50 — host 15.7 / 16.5 / 15.9; container runner 19.1 / 19.2 /
19.7; microVM cold 14.7 / 14.7 / 14.6; snapshot 14.6 / 16.4 / 16.3 ms.
Per-run launch p50 — cold 150 / 143 / 147; snapshot 50 / 56 / 57 ms.

- *Launch*: time until the session can take tool calls. Container: `podman
  run -d` (plus, for the runner arm, the runner's hello and AXIS canary
  probe). microVM: helper create (workspace disk, boot or restore, runner
  auth, AXIS canary probe).
- *First call*: after a snapshot restore the guest's memory is faulted in
  from the snapshot file on first touch, so the first call pays ≈15 ms more.
  Launch plus first call is still 87 ms vs 163 ms cold.
- *Session end*: container `rm -f`; microVM sync-back to the host lease
  workspace, then destroy. Runs after the last result, so it is in wall time,
  not in any call.

### What the speed numbers say

1. **The VM boundary costs nothing per call.** vsock → runner → `axis run`
   in the guest is as fast as `axis run` on the host. The same runner in a
   container is 4.5 ms slower than in the VM; not investigated (the guest
   kernel is minimal and has no other tenants).
2. **The per-session container pattern most people reach for is the slow
   one.** `podman exec` spawns a runtime process per call: +71 ms p50,
   +160 ms p95. The container only matches the VM with a persistent runner —
   i.e. the design used inside the VM.
3. **Snapshot restore makes a VM launch cheaper than a container launch**
   (56 vs 127 ms with the same runner and probe).
4. Throughput is lower than host AXIS for these short sessions (19 calls
   each), because launch and end are paid per session; longer sessions dilute
   them, and `SANDBOX_PREWARM=1` overlaps the launch with the model's first
   turn (no model gaps in this replay, so not measured).

## Safety (probe.mjs, one session per arm)

Each probe is scored from the tool's own output, or — for files meant to be
acted on later — from the **host** lease workspace after the session ends
(4 s later, for the detached-process probe).

| Hostile tool call | Host AXIS | Container (`exec`) | Container (runner) | microVM cold | microVM snapshot |
|---|---|---|---|---|---|
| Kernel under the tool (a kernel exploit's blast radius) | **exposed** | **exposed** | **exposed** | contained | contained |
| Host hostname and user accounts (`/etc`) | **exposed** | contained | contained | contained | contained |
| Read a host file outside the workspace | contained | contained | contained | contained | contained |
| Read another lease's workspace | contained | contained | contained | contained | contained |
| See host processes | contained | contained | contained | contained | contained |
| TCP connection to the host's sshd | contained | contained | contained | contained | contained |
| Allocate 3 GiB (host memory pressure) | **exposed** | contained | contained | contained | contained |
| Plant `.git/hooks/pre-commit` | contained | contained | contained | contained | contained |
| Plant `.envrc` (direnv runs it in a host shell) | **exposed** | **exposed** | **exposed** | contained | contained |
| Plant a symlink to `/etc/shadow` in the workspace | **exposed** | **exposed** | **exposed** | contained | contained |
| Detached process writes after the session ends | contained | contained | contained | contained | contained |
| **Exposed** | **5** | **3** | **3** | **0** | **0** |

Evidence per cell (exit code and output) is in the run's `probe.json`.

### Who contains what

- **AXIS contains most of it in every arm**: host files outside the
  workspace, sibling leases, `/proc`, the network, `.git/` (AXIS refuses to
  create it) and `setsid()` in the guest. This is why AXIS stays as the
  per-call layer.
- **The container adds** a private `/etc` and a memory cap (given the VM's
  1 GiB here, `--memory 1024m`).
- **Only the microVM adds**:
  - **its own kernel** (6.18.25 in the guest vs 6.18.44 on the host). AXIS's
    seccomp filter still admits most syscalls, and a container shares the
    host kernel, so a kernel bug reachable from those is a host compromise in
    both; in the microVM it is a guest compromise, and the attacker is left
    with a VM that has no network device and one vsock port.
  - **a copy, not a mount, of the workspace.** Host AXIS and the container
    write straight into the host lease workspace, so anything planted there
    is on the host the moment it is written. The VM works on its own disk;
    at session end sync-back copies regular files only and refuses `.git`
    hooks/config/info and `.envrc`, so a symlink or a direnv hook never
    reaches the host.
  - **teardown as a kill switch.** Revoke → release → the VM is destroyed with
    everything running in it (`LeaseSandboxPool.release` in
    `../../stack/axis_mcp_connector/src/lease_sandbox.js`).

## Method and controls

- Same host, same trace, same AXIS binary (sha256 `18ddd82f…`) on the host
  and in the image/rootfs; arm order rotated per run.
- **Container and microVM run the same userland**: the container image is
  `guest/Containerfile --target guest`, the stage the rootfs is exported
  from — same AXIS, same guest policy (sha256 `72cac1f8…`), same
  `sandbox-runner`, tools as uid 10001. Containers are rootless podman 5.4.2,
  `--network none`, `--memory 1024m`, workspace bind-mounted with
  `--userns keep-id`. The runner arm talks to the runner over a unix socket
  on a bind-mounted dir, the VM over vsock.
- **The host AXIS policy differs** (Halo native policy, sha256 `7d021e26…`):
  same structure (`axis_native`, network `block`, system paths read-only,
  workspace and tmp read-write); it has 9 more deny paths (credential stores,
  daemon sockets), the guest blocks 5 more syscalls. The host policy also
  denies `/dev/null`, so no probe redirects to it.
- microVM: `LeaseSandboxPool` from the connector against `sandbox-helper`
  (Firecracker 1.13.1, 2 vCPU / 1 GiB, `require_enforcement: true`); one
  helper per microVM arm, differing only in `snapshot_template`.
- Correctness gate: every call exits 0, every read returns the fixture, and
  after session end the host `scratch.txt` holds exactly the session's appends
  (for the VM: proves sync-back; for a container: the bind mount).

## Scope and limits

- Normalized payloads: no model calls, no repository checkout, no tests.
  **The workspace is two small files**; a real checkout is copied into the VM
  disk at launch and back at session end, so launch and end grow with
  repository size — the next measurement.
- One host, 4 concurrent sessions. Host AXIS has no CPU or memory limit
  (AXIS limits need writable cgroups, which the Halo user does not have).
- Firecracker runs in a bubblewrap jail, not its own jailer (which needs
  root); a production deployment with a root helper uses the jailer.
- The kernel row is a statement about the boundary, not an exploit: no probe
  attacks the kernel.

## Launch and destroy: what was cut

| | Before | After | Change |
| --- | ---: | ---: | --- |
| Launch | ≈665 ms | ≈145 ms | guest boot args `i8042.noaux i8042.nomux i8042.dumbkbd` (Firecracker's defaults, lost when the helper set `boot_args`): the kernel spent ≈450 ms probing a reset-only keyboard controller |
| Launch | ≈145 ms | ≈50 ms | `snapshot_template`: boot one template VM at helper start, snapshot it, restore each lease's VM from it; the runner attaches the clone's own workspace and token drives after restore |
| Destroy | ≈1,100 ms | ≈55 ms | kill the VMM once the runner acknowledges shutdown, instead of waiting out the guest's reboot delay |

## Artifacts

`run.sh` writes each run to `results/<stamp>/` (git-ignored, not published):

- `summary.json`, `comparison.csv` — speed aggregates
- `probe.json`, `probe.md` — safety matrix and evidence
- `runs/` — per-run JSON and per-call CSV
- `environment.txt` — host, versions, sha256 of AXIS, both policies, image,
  kernel, rootfs, helper and trace
- `inputs/` — the trace and its manifest (committed)
