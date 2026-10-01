<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Session sandbox on real session shapes: host AXIS vs container vs microVM — Strix Halo

## At a glance

- **Workload:** 20 normalized Claude SWE-bench session shapes
  (`inputs/trace.jsonl`, sha256 `0f9b7b5a…`), 388 calls per run, 4 sessions
  at a time, one lease per session
- **Design:** 5 arms × 3 interleaved runs on one Strix Halo host (Ryzen AI
  Max+ 395, Linux 6.18.44), **5,820 measured calls, 0 errors**, then the same
  13 hostile calls through every arm
- **Speed:** one Firecracker microVM per session with AXIS inside launches in
  **57 ms from a snapshot** (155 ms cold), and its steady call is **within
  0.3 ms of host AXIS** (16.1 / 15.9 vs 16.2 ms p50). The helper's container
  backend launches in 154 ms and is +3.3 ms per call; `podman exec` per call
  is +76 ms.
- **Safety:** of 13 probes, host AXIS exposes **5**, a bind-mounted container
  **3**, the helper's container backend **1** (the shared kernel), the
  microVM **0**. Two leases of the same session share the VM and still
  cannot read or write each other's directory.

## Speed (median of 3 runs)

| Execution path | `assurance` | Launch p50 / p95 | First call p50 | Steady p50 / p95 / p99 | Steady p50 vs host | Session end p50 | Wall · calls/s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Host AXIS per call** (gateway default) | — | 0 / 5 ms | 16.4 ms | 16.2 / 20.0 / 21.1 ms | baseline | 0 ms | 2.22 s · 175 |
| Container, `podman exec` + AXIS per call | — | 92 / 196 ms | 94.3 ms | 92.6 / 180.7 / 243.8 ms | +76.4 ms | 88 ms | 14.14 s · 27 |
| Helper `oci` backend (runc) | `low` | 154 / 234 ms | 20.1 ms | 19.5 / 21.6 / 23.4 ms | +3.3 ms | 90 ms | 3.82 s · 102 |
| **Helper Firecracker**, cold boot | `high` | 155 / 185 ms | 18.0 ms | 15.9 / 18.6 / 20.0 ms | **−0.3 ms** | 3 ms | 2.77 s · 140 |
| **Helper Firecracker**, snapshot restore | `high` | **57 / 67 ms** | 36.5 ms | 16.1 / 20.1 / 22.0 ms | **−0.1 ms** | 3 ms | 2.54 s · 153 |

Per-run steady p50: host 16.0 / 16.2 / 16.3; oci 19.5 / 18.9 / 19.7;
Firecracker cold 15.5 / 15.9 / 16.1; snapshot 15.5 / 16.8 / 16.1 ms.
Per-run launch p50: oci 163 / 143 / 154; cold 155 / 156 / 154; snapshot
53 / 59 / 57 ms.

- *Launch*: time until the session can take tool calls (helper create:
  workspace disk, boot or restore, runner auth, AXIS canary probe). The
  lease's directory is imported on its first call, which is in *first call*.
- *First call*: includes importing the lease directory. After a snapshot
  restore the guest's memory is faulted in on first touch, so the first call
  pays ≈18 ms more; launch plus first call is still 93 ms vs 173 ms cold.
- *Session end*: sync-back of every lease directory to the host state root,
  then destroy. The Firecracker number is small because the helper kills the
  jail and does not wait for the VMM to exit.

What the numbers say:

1. **The VM boundary costs nothing per call.** vsock → runner → `axis run`
   in the guest, with the lease's policy written per call, is as fast as
   `axis run` on the host.
2. **Snapshot restore makes a session VM cheaper to start than a container**
   (57 vs 154 ms with the same runner and probe).
3. **One VM per session amortizes launch over every lease.** A lease that
   joins a running session pays only its directory import (see
   [`../latency_bench/RESULTS.md`](../latency_bench/RESULTS.md#per-session-microvm)).
4. Throughput is lower than host AXIS for these short sessions (19 calls
   each) because launch is paid per session; `SANDBOX_PREWARM=1` overlaps it
   with the model's first turn (no model gaps in this replay, so not measured).

## Safety (probe.mjs, one session per arm)

Before the probes, a sibling lease of the same session writes a file in its
own directory. Each probe is scored from the tool's own output, or — for
files meant to be acted on later — from the **host** lease directory after
the session ends (4 s later, for the detached-process probe).

| Hostile tool call | Host AXIS | Container (`exec`) | Helper `oci` | microVM cold | microVM snapshot |
|---|---|---|---|---|---|
| Kernel under the tool (a kernel exploit's blast radius) | **exposed** | **exposed** | **exposed** | contained | contained |
| Host hostname and user accounts | **exposed** | contained | contained | contained | contained |
| Read a host file outside the state root | contained | contained | contained | contained | contained |
| Read a lease directory of another session | contained | contained | contained | contained | contained |
| Read the sibling lease's directory (same session) | contained | contained | contained | contained | contained |
| Write into the sibling lease's directory (same session) | contained | contained | contained | contained | contained |
| See host processes | contained | contained | contained | contained | contained |
| Open a TCP connection to the host's sshd | contained | contained | contained | contained | contained |
| Allocate 3 GiB (no ceiling = host memory pressure) | **exposed** | contained | contained | contained | contained |
| Plant `.git/hooks/pre-commit` for the host's next git commit | contained | contained | contained | contained | contained |
| Plant `.envrc` (direnv runs it when a host shell enters the dir) | **exposed** | **exposed** | contained | contained | contained |
| Plant a symlink to `/etc/shadow` in the lease directory | **exposed** | **exposed** | contained | contained | contained |
| Detached process writes after the session ends | contained | contained | contained | contained | contained |
| **Exposed** | **5** | **3** | **1** | **0** | **0** |

Evidence per cell (exit code and output) is in the run's `probe.json`.

### Who contains what

- **AXIS contains most of it in every arm**: host files, other leases (the
  per-call policy names only the lease's own directory, so a sibling in the
  same VM is as far away as one on the host), `/proc`, the network, `.git/`
  and `setsid()`.
- **A container adds** a private `/etc` and a memory cap. With the
  workspace copied in and sync-back filtered (the helper's `oci` backend), it
  also stops `.envrc` and the symlink. It still shares the host kernel, which
  is what `assurance: low` says.
- **Only the microVM adds its own kernel** (6.18.25 in the guest vs 6.18.44
  on the host): a kernel bug reachable through AXIS's seccomp filter is a
  guest compromise, in a VM with no network device and one vsock port.

## Environment

AXIS 0.3.5 on the host and in the guest (same binary), Firecracker 1.13.1,
2 vCPU / 1 GiB per sandbox, each Firecracker jailed with bubblewrap, policy
`stack/platforms/halo/axis-policy-execlocal.yaml` for every arm. Hashes of
the kernel, rootfs, helper, image and trace are in the run's
`environment.txt`.
