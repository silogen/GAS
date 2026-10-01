#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Boot a sandbox-helper (BACKEND=oci|firecracker|local_dev) and run the
# per-session sandbox demo (jev_session_poster.mjs) against it.
#
#   BACKEND=oci          bash scripts/run_jev_session_poster.sh   # podman container/session
#   BACKEND=firecracker  bash scripts/run_jev_session_poster.sh   # microVM/session (needs the artifacts)
#   BACKEND=local_dev    bash scripts/run_jev_session_poster.sh   # host AXIS, not isolated (quick)
#
# Config (sensible Halo defaults):
#   AXIS_BIN         patched axis (workspace_read_only) — default $HOME/repos/axis/target/release/axis
#   AXIS_DIR         dir with axis + axis-seccomp-launcher + axis-netns-helper (oci/firecracker image build)
#   OCI_IMAGE        podman image tag (built on first oci run if missing)
#   FC_FIRECRACKER / FC_KERNEL / FC_ROOTFS   firecracker artifacts (kernel needs Landlock ABI >= 3)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
ISO="$STACK/isolation_sandbox"
HALO="$STACK/platforms/halo"
BACKEND="${BACKEND:-oci}"
AXIS_BIN="${AXIS_BIN:-$HOME/repos/axis/target/release/axis}"
AXIS_DIR="${AXIS_DIR:-$(dirname "$AXIS_BIN")}"
CARGO="${CARGO:-$HOME/.cargo/bin/cargo}"
export PATH="$(dirname "$CARGO"):$PATH"
source "$HOME/.nvm/nvm.sh" 2>/dev/null && nvm use 22 >/dev/null 2>&1 || true

BIN="$ISO/target/release"
[ -x "$BIN/sandbox-helper" ] || ( cd "$ISO" && cargo build --release --bin sandbox-helper --bin sandbox-runner )

W="$(mktemp -d)"; mkdir -p "$W/src/project" "$W/state" "$W/export"
echo "hello" > "$W/src/project/existing.txt"
cleanup() { [ -n "${HPID:-}" ] && kill "$HPID" 2>/dev/null; rm -rf "$W"; }
trap cleanup EXIT

case "$BACKEND" in
  local_dev)
    cat > "$W/helper.json" <<JSON
{ "control_socket": "$W/helper.sock", "state_dir": "$W/state", "export_root": "$W/export",
  "workspace_roots": ["$W/src"], "require_enforcement": false, "profile": "standard",
  "backend": { "kind": "local_dev", "runner_bin": "$BIN/sandbox-runner", "axis": "$AXIS_BIN",
    "policy": "$HALO/axis-policy-readonly.yaml", "i_understand_this_is_not_isolated": true } }
JSON
    ;;
  oci)
    OCI_IMAGE="${OCI_IMAGE:-localhost/session-sandbox-guest:demo}"
    podman image exists "$OCI_IMAGE" 2>/dev/null || \
      podman build -q --file "$ISO/guest/Containerfile" --build-context "axis=$AXIS_DIR" \
        --target guest -t "$OCI_IMAGE" "$ISO" < /dev/null > /dev/null
    cat > "$W/helper.json" <<JSON
{ "control_socket": "$W/helper.sock", "state_dir": "$W/state", "export_root": "$W/export",
  "workspace_roots": ["$W/src"], "require_enforcement": false, "profile": "standard",
  "backend": { "kind": "oci", "engine": "$(command -v podman)", "image": "$OCI_IMAGE", "vcpus": 2, "mem_mib": 1024 } }
JSON
    ;;
  firecracker)
    FC="${FC_FIRECRACKER:?set FC_FIRECRACKER}"; K="${FC_KERNEL:?set FC_KERNEL (Landlock ABI >= 3)}"; R="${FC_ROOTFS:?set FC_ROOTFS}"
    jail=', "jail": {"enabled": false}'
    command -v bwrap >/dev/null 2>&1 && jail=', "jail": {"bwrap": "'"$(command -v bwrap)"'"}'
    cat > "$W/helper.json" <<JSON
{ "control_socket": "$W/helper.sock", "state_dir": "$W/state", "export_root": "$W/export",
  "workspace_roots": ["$W/src"], "require_enforcement": false, "profile": "high_assurance",
  "backend": { "kind": "firecracker", "firecracker_bin": "$FC", "kernel": "$K", "rootfs": "$R",
    "vcpus": 2, "mem_mib": 1024, "workspace_size_mib": 2048, "snapshot_template": true$jail } }
JSON
    ;;
  *) echo "unknown BACKEND=$BACKEND" >&2; exit 2 ;;
esac

RUST_LOG="${RUST_LOG:-warn}" "$BIN/sandbox-helper" --config "$W/helper.json" & HPID=$!
for _ in $(seq 1 300); do [ -S "$W/helper.sock" ] && break; sleep 0.1; done
[ -S "$W/helper.sock" ] || { echo "helper did not start" >&2; exit 1; }

echo "backend=$BACKEND"
SANDBOX_SOCKET="$W/helper.sock" AXIS_POLICY_DIR="$HALO" WORKSPACE="$W/src/project" \
  node "$HERE/jev_session_poster.mjs"
