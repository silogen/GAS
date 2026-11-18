#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The whole red team on a deskside, or in ci.yml's microvm job: hermetic
# probes, then live probes on real AXIS and in a Firecracker session microVM.
#
#   AXIS_BIN=<axis> ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#     bash redteam/run_halo.sh
#
# AXIS_POLICY defaults to the ExecuteLocal envelope policy. Without ARTIFACTS
# or /dev/kvm the microVM probes are skipped and the AXIS probes still run.
# HELPER_WAIT_S (120) is how long to wait for the sandbox helper to listen.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/../stack" && pwd)"
SANDBOX="$STACK/isolation_sandbox"

export AXIS_BIN="${AXIS_BIN:?set AXIS_BIN to the AXIS binary}"
export AXIS_POLICY="${AXIS_POLICY:-$STACK/platforms/halo/axis-policy-execlocal.yaml}"
export REDTEAM_LIVE=1
export REDTEAM_LIVE_DIR="$HERE/artifacts/live"
rm -rf "$REDTEAM_LIVE_DIR"
mkdir -p "$REDTEAM_LIVE_DIR"

run="$(mktemp -d "${TMPDIR:-/tmp}/gas-redteam.XXXXXX")"
helper_pid=""
cleanup() {
  [ -n "$helper_pid" ] && kill "$helper_pid" 2>/dev/null && wait "$helper_pid" 2>/dev/null
  rm -rf "$run"
}
trap cleanup EXIT

if [ -n "${ARTIFACTS:-}" ] && [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
  cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper </dev/null
  BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
  cat > "$run/helper.json" <<EOF
{
  "control_socket": "$run/helper.sock",
  "state_dir": "$run/state",
  "export_root": "$run/export",
  "workspace_roots": ["$REDTEAM_LIVE_DIR"],
  "require_enforcement": true,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true
  }
}
EOF
  RUST_LOG=warn "$BIN/sandbox-helper" --config "$run/helper.json" 2>"$run/helper.log" </dev/null &
  helper_pid=$!
  # The helper listens once it has built its snapshot template: 20 to 50 s on
  # a nested-KVM host.
  wait_s="${HELPER_WAIT_S:-120}"
  for _ in $(seq 1 $((wait_s * 10))); do
    [ -S "$run/helper.sock" ] && break
    kill -0 "$helper_pid" 2>/dev/null || break
    sleep 0.1
  done
  [ -S "$run/helper.sock" ] || {
    cat "$run/helper.log" >&2
    echo "sandbox-helper did not listen within ${wait_s}s (HELPER_WAIT_S)" >&2
    exit 1
  }
  export SANDBOX_SOCKET="$run/helper.sock"
else
  echo "redteam: no ARTIFACTS or /dev/kvm; microVM probes will be skipped" >&2
fi

node "$HERE/run.mjs"
