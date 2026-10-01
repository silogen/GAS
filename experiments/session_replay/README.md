<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# session_replay — isolation strategies on real session shapes

Replays 20 normalized Claude SWE-bench session shapes (`inputs/trace.jsonl`)
through host AXIS, two container
baselines and the per-lease microVM, compares launch, first-call,
steady-call and session-end latency, then runs the same hostile tool calls
through each and scores what is contained. Results: [`REPORT.md`](./REPORT.md).

| arm | what runs a call |
|---|---|
| `bare_host_axis` | `runInSandbox()`: host `axis run` per call (connector default) |
| `container_exec` | rootless podman container per session; `podman exec … axis run` per call |
| `container_runner` | the same container running `sandbox-runner`; calls over a unix socket |
| `lease_microvm` | `LeaseSandboxPool`: one Firecracker VM per lease (cold boot), `axis run` per call inside |
| `lease_microvm_snapshot` | the same, restored from the helper's snapshot template |

## Run

```bash
cd experiments/session_replay
AXIS_BIN=/path/to/axis \
AXIS_DIR=/dir/with/axis,axis-seccomp-launcher,axis-netns-helper \
AXIS_POLICY=$PWD/../../stack/platforms/halo/axis-policy-native.yaml \
ARTIFACTS=/dir/with/firecracker,vmlinux,rootfs.ext4 \
  RUNS=3 CONCURRENCY=4 bash run.sh
```

`ARTIFACTS` comes from `../../stack/isolation_sandbox/guest/`
(`fetch-firecracker.sh`, `build-kernel.sh`, `build-rootfs.sh`); the container
image is built by `run.sh` from the same Containerfile (`--target guest`).
Needs `/dev/kvm` r/w, cargo, node, python3 and podman. `ARMS="…"` selects
arms, `RUNS=0` runs only the probe. Output goes to `results/<timestamp>/`
(git-ignored) unless `OUT_DIR` is set.

## Files

- `run.sh` — builds the helper and image, starts a cold and a snapshot
  helper, runs the arms interleaved, writes `summary.json`, `comparison.csv`
  and `environment.txt`, then runs the probe
- `arms.mjs` — the five execution paths
- `replay.mjs` — one arm, one run
- `probe.mjs` — hostile calls through each arm; writes `probe.json`, `probe.md`
- `inputs/` — trace and manifest (sha256 checked by `run.sh`)

Raw run output is not committed; `run.sh` regenerates it.
