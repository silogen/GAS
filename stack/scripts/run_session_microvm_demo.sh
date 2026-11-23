#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Starts a Firecracker session-sandbox helper and runs a session microVM demo
# against it (../demos/session_microvm/). Default: session_microvm_revoke_demo.mjs,
# three leases in one microVM; revoke(Testing) syncs L103 back while L101 and
# L102 keep running in the same VM.
#
# From stack/:
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#     bash scripts/run_session_microvm_demo.sh [artifacts/session-microvm-revoke]
#
# DEMO_PAUSE_MS=1500 paces the sections for a recording. Needs /dev/kvm.
# DEMO_SCRIPT=session_microvm_blast_radius.mjs or session_microvm_untrusted_test.mjs
# (with AXIS_BIN, AXIS_POLICY) runs that demo against the same helper instead.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
SANDBOX="$STACK/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
OUT="${1:-$STACK/artifacts/session-microvm-revoke}"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }
cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper </dev/null
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
run="$(mktemp -d "${TMPDIR:-/tmp}/session-microvm.XXXXXX")"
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
  "workspace_roots": ["$OUT"],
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
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$run/helper.sock" ] && break; kill -0 "$helper_pid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$helper_pid" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$run/helper.sock" ] || { cat "$run/helper.log" >&2; echo "helper $HELPER_WHY" >&2; exit 1; }

SANDBOX_SOCKET="$run/helper.sock" SANDBOX_STATE_DIR="$run/state" \
  node "$HERE/${DEMO_SCRIPT:-session_microvm_revoke_demo.mjs}" "$OUT"
