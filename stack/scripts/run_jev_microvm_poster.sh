#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Starts a Firecracker session-sandbox helper and runs a per-lease sandbox
# demo against it (../demos/lease_sandbox/). Default: jev_microvm_poster.mjs,
# each lease's tool calls in its own microVM; revoke(Testing) destroys L103's
# microVM while L101 and L102 keep running in theirs.
#
# From stack/:
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#     bash scripts/run_jev_microvm_poster.sh [artifacts/jev-microvm]
#
# DEMO_PAUSE_MS=1500 paces the sections for a recording. Needs /dev/kvm.
# DEMO_SCRIPT=blast_radius_demo.mjs or untrusted_test_e2e.mjs (with AXIS_BIN,
# AXIS_POLICY) runs that demo against the same helper instead.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
SANDBOX="$STACK/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
OUT="${1:-$STACK/artifacts/jev-microvm}"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }
cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper </dev/null
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

mkdir -p "$OUT/state"
OUT="$(cd "$OUT" && pwd)"
run="$(mktemp -d "${TMPDIR:-/tmp}/jev-microvm.XXXXXX")"
helper_pid=""
cleanup() {
  [ -n "$helper_pid" ] && kill "$helper_pid" 2>/dev/null && wait "$helper_pid" 2>/dev/null
  rm -rf "$run"
}
trap cleanup EXIT

cat > "$run/helper.json" <<EOF
{
  "control_socket": "$run/helper.sock",
  "state_dir": "$run/state",
  "export_root": "$run/export",
  "workspace_roots": ["$OUT/state"],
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
for _ in $(seq 1 100); do [ -S "$run/helper.sock" ] && break; sleep 0.1; done
[ -S "$run/helper.sock" ] || { cat "$run/helper.log" >&2; echo "helper did not start" >&2; exit 1; }

SANDBOX_SOCKET="$run/helper.sock" SANDBOX_STATE_DIR="$run/state" \
  node "$HERE/${DEMO_SCRIPT:-jev_microvm_poster.mjs}" "$OUT"
