<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Per-session isolation sandbox demo

One microVM / container **per agentic session** (persistent env, booted once),
with the gateway's existing **per-lease AXIS enforcement running inside it**.
This is the per-session counterpart to the colleague's per-lease sandbox: a
session holds many leases (one per turn/subagent); they share the one sandbox,
so the environment is kept and the VM is booted once.

## What it proves

`scripts/jev_session_poster.mjs` (run via `scripts/run_jev_session_poster.sh`)
drives three lease-calls against ONE session sandbox and asserts:

1. **One boot per session.** All leases run under the same `sandbox_id`.
2. **Per-lease AXIS, inside the one sandbox.** An Investigation lease (ReadOnly)
   cannot write the workspace — AXIS contains it; a Testing lease (ExecuteLocal)
   can. The broker/catalog/LAYA selects the policy exactly as on the host
   gateway; the gateway ships the selected policy **content** into the sandbox
   per call (a small per-exec addition to the runner), so one sandbox enforces
   different per-lease policies.
3. **Revoke ≠ teardown.** "Revoking" a lease is a broker decision; the
   per-session sandbox is **not** destroyed — the other leases keep running and
   the file the Testing lease wrote is **still there**. The environment is
   preserved (the whole point of per-session vs per-lease microVMs).

## Run it

A `sandbox-helper` is booted for you; pick a backend:

```bash
# podman container per session (fast, no KVM)
BACKEND=oci bash scripts/run_jev_session_poster.sh

# Firecracker microVM per session (needs /dev/kvm + artifacts; kernel MUST have
# Landlock ABI >= 3 — AXIS refuses ABI 2)
BACKEND=firecracker \
  FC_FIRECRACKER=<firecracker> FC_KERNEL=<vmlinux> FC_ROOTFS=<rootfs.ext4> \
  bash scripts/run_jev_session_poster.sh

# host AXIS, not isolated (quickest smoke)
BACKEND=local_dev bash scripts/run_jev_session_poster.sh
```

Defaults target Strix Halo (patched AXIS at `$HOME/repos/axis/target/release/axis`).
The podman image is built on first run from `isolation_sandbox/guest/Containerfile`
(it compiles the modified `sandbox-runner` into the image). Build the Firecracker
`rootfs.ext4` the same way with `--target export`.

## Wiring it into the unified gateway

The gateway uses this automatically when `SANDBOX_SOCKET` points at a running
helper: every `mcp__axis__run` call then executes inside the one session sandbox
under the acting lease's policy (host AXIS when `SANDBOX_SOCKET` is unset). See
`gateway/tool_plane/session_sandbox.js` and `gateway/unified_server.js`.

## Validated on Strix Halo

| Backend | Boundary | Result |
|---------|----------|--------|
| `local_dev` | host AXIS (not isolated) | PASS |
| `oci` (podman) | one container / session | PASS |
| `firecracker` | one microVM / session | PASS (Landlock-ABI≥3 kernel, e.g. 6.18) |

Each: one `sandbox_id` across leases, ReadOnly write contained, ExecuteLocal
write allowed, environment preserved across a lease revoke.
