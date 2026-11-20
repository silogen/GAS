#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Phase 0, batch D, in a session VM: check 6 (what the view's sync point and
# the copy back cost on a tree of the budget's size) and check 12 in the guest
# (change-time granularity). Starts its own sandbox helper, built from this
# branch, on a rootfs built from this branch's crates (vm_cost.mjs).
#
# Usage: bash check_batch_d.sh OUT_DIR
# Env:   VM_ARTIFACTS (a directory whose rootfs.inputs match this branch;
#        found among the usual ones otherwise)
set -uo pipefail

OUT="$(mkdir -p "${1:?usage: $0 OUT_DIR}" && cd "$1" && pwd)"
HERE="$(cd "$(dirname "$0")" && pwd)"
SBX="$(cd "$HERE/../../stack/isolation_sandbox" && pwd)"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "  FAIL  /dev/kvm is not accessible"; exit 1; }
axis_dir="$(dirname "$(command -v axis)")"
want="$(cat "$axis_dir/axis" "$SBX/Cargo.lock" "$SBX"/guest/* | sha256sum | cut -d' ' -f1)
$(find "$SBX/crates" -type f -print0 | sort -z | xargs -0 cat | sha256sum | cut -d' ' -f1)"
ARTIFACTS=""
for dir in "${VM_ARTIFACTS:-}" "$HOME/masabzev/vm-native-files" "$HOME/halo-toolchain/microvm" \
  "$HOME/halo-toolchain/microvm-openings" "$(cat "$HOME/masabzev/vm-artifacts" 2>/dev/null || true)"; do
  [ -n "$dir" ] && [ -s "$dir/rootfs.ext4" ] || continue
  if [ "$(cat "$dir/rootfs.inputs" 2>/dev/null)" = "$want" ]; then
    ARTIFACTS="$dir"
    break
  fi
done
[ -n "$ARTIFACTS" ] || { echo "  FAIL  no rootfs built from this branch's crates: run native-files-check0b-halo-test.sh first"; exit 1; }
echo "  NOTE  rootfs from this branch's crates at $ARTIFACTS"

cargo build -q --release --manifest-path "$SBX/Cargo.toml" --bin sandbox-helper </dev/null >"$OUT/cargo.txt" 2>&1 \
  || { echo "  FAIL  sandbox-helper did not build: $(tail -n 3 "$OUT/cargo.txt" | tr '\n' ' ')"; exit 1; }
BIN="$(cargo metadata --manifest-path "$SBX/Cargo.toml" --format-version 1 --no-deps |
  python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
run="$(mktemp -d "${TMPDIR:-/tmp}/vm-cost.XXXXXX")"
mkdir -p "$OUT/workspace"
cat >"$run/helper.json" <<EOF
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
RUST_LOG=warn "$BIN/sandbox-helper" --config "$run/helper.json" 2>"$OUT/helper.log" </dev/null &
helper=$!
trap 'kill "$helper" 2>/dev/null; wait "$helper" 2>/dev/null; rm -rf "$run"' EXIT
for _ in $(seq 1 100); do [ -S "$run/helper.sock" ] && break; sleep 0.1; done
[ -S "$run/helper.sock" ] || { echo "  FAIL  sandbox-helper did not start: $(tail -n 3 "$OUT/helper.log" | tr '\n' ' ')"; exit 1; }

timeout 1200 node "$HERE/vm_cost.mjs" --socket "$run/helper.sock" --workspace "$OUT/workspace" \
  || echo "  FAIL  vm_cost.mjs: exit $?"
