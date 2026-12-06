#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# e2e-firecracker.sh — the real thing: helper + Firecracker microVM + runner +
# AXIS, then the same checks and latency numbers as e2e-local.sh.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> bash scripts/e2e-firecracker.sh
#
# Every sandbox is restored from a snapshot template (the helper's default);
# SNAPSHOT_TEMPLATE=false boots each one instead. Each Firecracker is confined
# with bubblewrap (BWRAP, default /usr/bin/bwrap); JAIL=0 turns that off.
#
# Needs /dev/kvm read/write (user in the kvm group). Produce the artifacts with
# guest/fetch-firecracker.sh and guest/build-rootfs.sh. It builds sandbox-helper
# with cargo, unless HELPER_BIN_DIR names a directory with one built. Then STRESS_ROUNDS
# (default 10) round trips of a 5 MiB file and 3000 small ones are synced back
# and compared byte for byte (sync_back_stress.mjs), as the helper does them
# and as the gateway under its own account does (`--tree-bin`).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
ARTIFACTS="${ARTIFACTS:-$ROOT/artifacts}"
N="${N:-50}"
VCPUS="${VCPUS:-2}"
MEM_MIB="${MEM_MIB:-1024}"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible (add user to the kvm group)" >&2; exit 1; }
for f in firecracker vmlinux rootfs.ext4; do
  [ -f "$ARTIFACTS/$f" ] || { echo "missing $ARTIFACTS/$f" >&2; exit 1; }
done

if [ -n "${HELPER_BIN_DIR:-}" ]; then
  BIN="$HELPER_BIN_DIR"
  [ -x "$BIN/sandbox-helper" ] || { echo "missing $BIN/sandbox-helper" >&2; exit 1; }
else
  cargo build --release --manifest-path "$ROOT/Cargo.toml" --bin sandbox-helper >&2
  BIN="$(cargo metadata --manifest-path "$ROOT/Cargo.toml" --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/sbx-fc.XXXXXX")"
helper_pid=""
cleanup() {
  [ -n "$helper_pid" ] && kill "$helper_pid" 2>/dev/null && wait "$helper_pid" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/src/project/src"
echo 'fn main() {}' > "$work/src/project/src/main.rs"

jail=", \"jail\": {\"bwrap\": \"${BWRAP:-/usr/bin/bwrap}\"}"
if [ "${JAIL:-1}" = 0 ]; then jail=", \"jail\": {\"enabled\": false}"; fi
cat > "$work/helper.json" <<EOF
{
  "control_socket": "$work/helper.sock",
  "state_dir": "$work/state",
  "export_root": "$work/export",
  "workspace_roots": ["$work/src"],
  "require_enforcement": ${REQUIRE_ENFORCEMENT:-true},
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "vcpus": $VCPUS,
    "mem_mib": $MEM_MIB,
    "workspace_size_mib": 2048,
    "boot_args_extra": "${BOOT_ARGS_EXTRA:-}",
    "snapshot_template": ${SNAPSHOT_TEMPLATE:-true}$jail
  }
}
EOF

RUST_LOG="${RUST_LOG:-info}" "$BIN/sandbox-helper" --config "$work/helper.json" &
helper_pid=$!
# The helper binds its socket after it has built the snapshot template: 20 to
# 30 s on a nested-KVM host, longer beside an installed gas-sandbox.
for _ in $(seq 1 "${HELPER_START_TRIES:-1200}"); do
  [ -S "$work/helper.sock" ] && break
  kill -0 "$helper_pid" 2>/dev/null || break
  sleep 0.1
done
if [ ! -S "$work/helper.sock" ]; then
  if kill -0 "$helper_pid" 2>/dev/null; then echo "helper did not bind $work/helper.sock in $(( ${HELPER_START_TRIES:-1200} / 10 )) s" >&2
  else echo "helper exited before it bound its socket (its log is above)" >&2; fi
  exit 1
fi

if ! node "$HERE/session_bench.mjs" --socket "$work/helper.sock" --n "$N" --workspace "$work/src/project"; then
  echo "--- guest console (last failed boot) ---" >&2
  find "$work/state" -name console.log -exec tail -40 {} \; >&2 || true
  exit 1
fi

# A large lease directory synced back round after round, compared byte for
# byte: STRESS_ROUNDS=0 skips it.
if [ "${STRESS_ROUNDS:-10}" -gt 0 ]; then
  node "$HERE/sync_back_stress.mjs" --socket "$work/helper.sock" --root "$work/src" --rounds "${STRESS_ROUNDS:-10}"
  node "$HERE/sync_back_stress.mjs" --socket "$work/helper.sock" --root "$work/src" --rounds "${STRESS_ROUNDS:-10}" \
    --tree-bin "$BIN/sandbox-helper"
fi
