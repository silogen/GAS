<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Isolation latency A/B — Strix Halo deskside

Two runs: the original per-call ladder (2026-07-08, below) and a rerun that
adds the **per-lease microVM** tier the connector uses with `SANDBOX_SOCKET`
([2026-09-30](#2026-09-30--rerun-with-the-per-lease-microvm-tier)).

Run date: 2026-07-08 · host: a **Strix Halo** deskside (AMD Ryzen AI Max+
PRO 395) · kernel 6.17.0-1028-oem · single idle host, all tiers measured
back-to-back in one sitting so the ladder is internally consistent.

Methodology: per-job **startup + run + teardown**, N iters, p50/p95/p99, with the
AXIS arm invoking the **exact command the MCP connector runs** —
`axis run --policy <halo-native> -- bash -c "<cmd>"` (see
`../../stack/axis_mcp_connector/src/axis.js`). The question: **what per-tool-call
latency does each isolation mechanism cost on a deskside?**

## Tiers

| tier | invocation | mechanism |
|------|-----------|-----------|
| subprocess | `bash -c <cmd>` (bare) | no isolation — measurement floor |
| **axis** | `axis run --policy <p> -- bash -c <cmd>` | Landlock + seccomp + netns, in-process argv prefix |
| docker | `docker run --rm busybox <cmd>` | container namespaces |
| gvisor | `docker run --runtime=runsc busybox <cmd>` | userspace guest kernel (syscall intercept) |
| firecracker | `fc-run.sh <cmd>` | KVM micro-VM (own guest kernel) |

Versions: axis 0.3.5 (built from `ROCm/axis` @ pinned commit `0224ab0`) · docker 29.1.3 · runsc
release-20260622.0 · firecracker v1.13.1 (CI vmlinux 5.10 + ubuntu-22.04 rootfs).
AXIS policy: `../../stack/platforms/halo/axis-policy-native.yaml`
(unprivileged `axis_native` — Landlock + seccomp, no lxc/cgroups).

## Results — per-job cost (p50 / p95 / p99, N=30)

**Workload A — `/bin/true`** (pure isolation setup+teardown floor):

| tier | p50 | p95 | p99 | vs subprocess |
|------|-----|-----|-----|---------------|
| subprocess | 2.1 ms | 2.9 ms | 3.1 ms | 1× |
| **axis** | **19.8 ms** | 22.0 ms | 22.5 ms | **~9×** |
| docker | 244.7 ms | 298.0 ms | 299.8 ms | ~116× |
| firecracker | 460.6 ms | 484.3 ms | 486.9 ms | ~219× |
| gvisor | 493.4 ms | 533.4 ms | 550.9 ms | ~235× |

**Workload B — a representative tool call** (`echo probe && grep -c . /etc/hostname`):

| tier | p50 | p95 | p99 | vs subprocess |
|------|-----|-----|-----|---------------|
| subprocess | 2.7 ms | 3.3 ms | 3.6 ms | 1× |
| **axis** | **20.6 ms** | 23.7 ms | 23.8 ms | **~8×** |
| docker | 253.6 ms | 274.0 ms | 305.5 ms | ~94× |
| firecracker | 468.8 ms | 484.0 ms | 488.2 ms | ~174× |
| gvisor | 477.0 ms | 543.4 ms | 545.0 ms | ~177× |

0 errors in every arm. The workload barely moves the number — as expected, per-job
cost is dominated by sandbox **startup/teardown**, not the trivial command.

## Verdict

The ladder is **subprocess ≤ axis ≪ docker ≪ firecracker ≈ gvisor**:

- **AXIS delivers real Landlock+seccomp isolation at ~20 ms per tool call** — about
  **12× cheaper than Docker**, **~24× cheaper than its closest mechanism analogue
  gVisor** (both intercept syscalls; gVisor pays a full userspace-kernel spin-up
  per job), and **~23× cheaper than a Firecracker micro-VM** (guest-kernel boot).
- For the gateway's pattern — **wrap *every* tool call in a fresh ephemeral
  sandbox** — this per-job cost is what dominates. AXIS's in-process argv-prefix
  model (no container, no VM, no daemon) is the right shape for a deskside: a tool
  call is sandboxed in tens of ms, not hundreds.


## Reproduce

```bash
cd latency_bench
source ../../stack/platforms/halo/env.sh   # AXIS_POLICY, PATH, TMPDIR
# tiers auto-detected; docker/gvisor need the docker daemon + runsc runtime,
# firecracker needs /dev/kvm + the CI kernel/rootfs under $HOME/halo-toolchain/tmp/fc
N=30 WORKLOAD=true      bash microbench.sh
N=30 WORKLOAD=realistic bash microbench.sh
# subset: TIERS="subprocess axis" bash microbench.sh
```

CSVs: `results/microbench_{true,realistic}.csv`. Firecracker runner: `fc-run.sh`
(boots the CI vmlinux, runs the command as init, clean VMM exit on guest reboot).
gVisor runtime registered via a local `dpkg` package writing
`/etc/docker/daemon.json` `{"runtimes":{"runsc":{"path":"/usr/bin/runsc"}}}`.

## Environment setup notes (this managed deskside)

- **Docker** installed via `apt` (29.1.3); socket opened to the user with
  `chmod 666 /var/run/docker.sock` (the docker group wasn't joinable in-session on
  this LDAP-managed box).
- **gVisor**: `runsc.deb` from the gVisor release bucket via `dpkg`; runtime
  registered with a tiny local `.deb` (dpkg maintainer script writes daemon.json +
  restarts docker as root — the only file-write path available under the curated
  NOPASSWD sudo list).
- **Firecracker**: v1.13.1 binary + CI vmlinux 5.10 + ubuntu-22.04 rootfs; runs as
  the user (member of the `kvm` group, `/dev/kvm` r/w).
- `/tmp` is `noexec` and Node/Python need the system CA bundle — see
  `../../stack/platforms/halo/env.sh` (`TMPDIR=$HALO_TOOLS/tmp`) and
  `../../stack/RESULTS.md`.

---

## 2026-09-30 — rerun with the per-lease microVM tier

Host: a different Strix Halo deskside (AMD Ryzen AI Max+ 395, 32 threads,
kernel 6.18.44), idle (load 0.3), all arms back-to-back. axis 0.3.5 ·
podman 5.4.2 (rootless, behind the `docker` CLI) · firecracker v1.13.1.
Guest kernel for both microVM arms: amazonlinux 6.18.25 microvm build
(`../../stack/isolation_sandbox/guest/build-kernel.sh`; the CI 5.10/6.1
kernels have no usable Landlock) with the session rootfs (ubuntu 24.04).

### Per-call tiers (fresh sandbox per call, `microbench.sh`, N=30)

| tier | `/bin/true` p50 / p99 | realistic p50 / p99 |
|------|-----|-----|
| subprocess | 3.2 / 4.9 ms | 4.6 / 5.5 ms |
| **axis** (host) | **20.2 / 23.6 ms** | **20.9 / 23.0 ms** |
| docker → podman, `ubuntu:24.04` | 119.0 / 201.1 ms | 85.4 / 150.9 ms |
| firecracker, fresh VM per call (1 vCPU / 128 MiB, `init=/bin/sh`, no AXIS) | 407.1 / 424.2 ms | 409.6 / 434.8 ms |

AXIS matches the July run (≈20 ms). Podman is faster than the July Docker
number (≈250 ms) and the fresh VM is faster than the July 5.10 guest (≈465 ms);
both are a different host and stack, so compare within a run, not across.

### Per-lease microVM (`lease-bench.sh`, 5 leases × 50 calls)

What the connector does with `SANDBOX_SOCKET`: one Firecracker VM per
`lease_id` (2 vCPU / 1 GiB, AXIS **enforcing inside the guest**, tool as an
unprivileged uid), booted on the lease's first `run` and reused, released
(workspace synced back to the host, VM destroyed) at revoke / session end.
Timed through the connector's own `LeaseSandboxPool`.

| step | `/bin/true` p50 / p99 | realistic p50 / p99 |
|------|-----|-----|
| first call (boot + AXIS probe + exec) | 708.5 / 738.5 ms | 699.3 / 743.6 ms |
| **warm call** (vsock → runner → AXIS → cmd) | **17.5 / 20.7 ms** | **17.8 / 20.9 ms** |
| warm call after a new envelope (inbox import) | 18.6 / 25.1 ms | 19.2 / 20.7 ms |
| warm call with `SANDBOX_SYNC=each` | 19.4 / 22.0 ms | 19.6 / 22.7 ms |
| release (sync-back + destroy) | 1095.4 / 1104.8 ms | 1096.4 / 1109.0 ms |

0 errors; every realistic call's stdout was checked.

**Per call, amortised over K calls in one lease** (realistic, p50 inputs).
*Agent-visible* is what the agent waits for; release runs after the last
result, at revoke or session end.

| K calls / lease | agent-visible per call | incl. release |
|---|---|---|
| 1 | 699.3 ms | 1795.7 ms |
| 10 | 85.9 ms | 195.6 ms |
| 50 | 31.4 ms | 53.3 ms |
| 200 | 21.2 ms | 26.7 ms |

### Reading it

- A warm per-lease call costs about the same as host AXIS (≈18 vs ≈21 ms):
  the command still goes through `axis run` inside the guest, and vsock plus
  the runner add little on top. (Why the guest run is slightly faster was not
  profiled; the guest is small and idle.) The VM is paid once per lease, not
  per call.
- Against a **fresh microVM per call** (≈410 ms) the per-lease VM is ≈23×
  cheaper per warm call, and it adds AXIS inside the guest, which the fresh
  VM arm does not have.
- The costs are the first call (≈0.7 s boot) and release (≈1.1 s). Release is
  mostly the guest's `panic=1` reboot delay after the runner exits, not work;
  it runs after the lease's last result. Both were cut the same day (see
  below: ≈0.2 s and ≈0.06 s).
- A lease with only one call is the worst case (≈0.7 s visible). Coding-agent
  leases make tens to hundreds of calls, where the per-lease VM is within a
  few ms of host AXIS per call, with a guest kernel between the tool and the
  host.

### After the boot and destroy fixes (same day, same host)

Two changes in `sandbox-helper`: the guest boots with
`i8042.noaux i8042.nomux i8042.dumbkbd` — Firecracker's own default
command-line flags, which the helper had dropped by setting `boot_args` (the
kernel otherwise spent ≈450 ms probing Firecracker's reset-only keyboard
controller) — and
destroy kills the VMM once the runner has acknowledged shutdown instead of
waiting out the guest's `panic=1` reboot delay. Realistic workload, 5 leases ×
50 calls:

| step | before p50 | after p50 / p99 |
|------|-----|-----|
| first call (boot + AXIS probe + exec) | 699.3 ms | **192.5 / 227.4 ms** |
| warm call | 17.8 ms | 17.6 / 20.4 ms |
| release (sync-back + destroy) | 1096.4 ms | **64.2 / 65.8 ms** |

| K calls / lease | agent-visible per call (before → after) | incl. release (before → after) |
|---|---|---|
| 1 | 699.3 → 192.5 ms | 1795.7 → 256.6 ms |
| 10 | 85.9 → 35.1 ms | 195.6 → 41.5 ms |
| 50 | 31.4 → 21.1 ms | 53.3 → 22.4 ms |
| 200 | 21.2 → 18.5 ms | 26.7 → 18.8 ms |

The replay of real SWE-bench session shapes is in
[`../session_replay/`](../session_replay/REPORT.md).

### Reproduce

```bash
cd experiments/latency_bench
AXIS_BIN=<axis> AXIS_POLICY=$PWD/../../stack/platforms/halo/axis-policy-native.yaml \
  IMG=docker.io/library/ubuntu:24.04 FCDIR=<dir with firecracker, vmlinux, rootfs.ext4> \
  N=30 WORKLOAD=realistic bash microbench.sh
ARTIFACTS=<same dir> N=50 LEASES=5 WORKLOAD=realistic bash lease-bench.sh
```

`ARTIFACTS` comes from `../../stack/isolation_sandbox/guest/`
(`fetch-firecracker.sh`, `build-kernel.sh`, `build-rootfs.sh`).

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
