<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# session_replay — the gateway's execution paths on real session shapes

Replays 20 normalized Claude SWE-bench session shapes (`inputs/trace.jsonl`)
through host AXIS, a container baseline and the session sandbox helper's
backends, compares launch, first-call, steady-call and session-end latency,
then runs the same hostile tool calls through each and scores what is
contained. Results: [`REPORT.md`](./REPORT.md).

Every sandbox arm goes through the gateway's `SessionSandboxExecutor`
(`stack/gateway/tool_plane/session_sandbox.js`): one sandbox per session,
each lease in its own directory, the policy sent with every call.

| arm | what runs a call |
|---|---|
| `bare_host_axis` | `runInSandbox()`: host `axis run` per call (gateway default) |
| `container_exec` | rootless podman container per session, state root bind-mounted; `podman exec … axis run` per call |
| `session_container` | helper `oci` backend: one container per session (runc), `sandbox-runner` + AXIS inside |
| `session_microvm` | helper Firecracker backend: one microVM per session (cold boot), `sandbox-runner` + AXIS inside |
| `session_microvm_snapshot` | the same, restored from the helper's snapshot template |

## Run

```bash
cd experiments/session_replay
AXIS_BIN=/path/to/axis \
AXIS_DIR=/dir/with/axis,axis-seccomp-launcher,axis-netns-helper \
AXIS_POLICY=$PWD/../../stack/platforms/halo/axis-policy-execlocal.yaml \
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

- `run.sh` — builds the helper and image, starts one helper per sandbox arm,
  runs the arms interleaved, writes `summary.json`, `comparison.csv` and
  `environment.txt`, then runs the probe
- `arms.mjs` — the five execution paths
- `replay.mjs` — one arm, one run (one lease per session)
- `probe.mjs` — hostile calls through each arm, after a sibling lease of the
  same session has run; writes `probe.json`, `probe.md`
- `inputs/` — trace and manifest (sha256 checked by `run.sh`)

Raw run output is not committed; `run.sh` regenerates it.
