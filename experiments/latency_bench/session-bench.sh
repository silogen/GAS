#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# session-bench.sh — per-session microVM tier: starts a sandbox-helper
# (../../stack/isolation_sandbox) on the Firecracker backend and runs
# session_bench.mjs through the gateway's SessionSandboxExecutor.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> AXIS_POLICY=<policy sent per call> \
#     SESSIONS=5 LEASES=3 N=30 WORKLOAD=realistic bash session-bench.sh
#
# Needs /dev/kvm r/w, cargo, node. The guest is 2 vCPU / 1 GiB with AXIS
# enforcing inside (require_enforcement=true), the same as the gateway's
# SANDBOX_SOCKET deployment. SNAPSHOT_TEMPLATE=false boots every VM instead
# of restoring it from the helper's snapshot template.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SBX="$(cd "$HERE/../../stack/isolation_sandbox" && pwd)"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to a dir with firecracker, vmlinux, rootfs.ext4}"
AXIS_POLICY="${AXIS_POLICY:-$HERE/../../stack/platforms/halo/axis-policy-execlocal.yaml}"
SESSIONS="${SESSIONS:-5}"
LEASES="${LEASES:-3}"
N="${N:-30}"
WORKLOAD="${WORKLOAD:-realistic}"
VCPUS="${VCPUS:-2}"
MEM_MIB="${MEM_MIB:-1024}"

[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }
cargo build --release -q --manifest-path "$SBX/Cargo.toml" --bin sandbox-helper >&2
BIN="$(cargo metadata --manifest-path "$SBX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

work="$(mktemp -d "${TMPDIR:-/tmp}/session-bench.XXXXXX")"
helper_pid=""
cleanup() {
  [ -n "$helper_pid" ] && kill "$helper_pid" 2>/dev/null && wait "$helper_pid" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT
mkdir -p "$work/audit.state"

cat > "$work/helper.json" <<EOF
{
  "control_socket": "$work/helper.sock",
  "state_dir": "$work/sbx-state",
  "export_root": "$work/export",
  "workspace_roots": ["$work/audit.state"],
  "require_enforcement": true,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "vcpus": $VCPUS,
    "mem_mib": $MEM_MIB,
    "workspace_size_mib": 2048,
    "snapshot_template": ${SNAPSHOT_TEMPLATE:-true}
  }
}
EOF

RUST_LOG="${RUST_LOG:-warn}" "$BIN/sandbox-helper" --config "$work/helper.json" &
helper_pid=$!
for _ in $(seq 1 100); do [ -S "$work/helper.sock" ] && break; sleep 0.1; done
[ -S "$work/helper.sock" ] || { echo "helper did not start" >&2; exit 1; }

node "$HERE/session_bench.mjs" --socket "$work/helper.sock" --root "$work/audit.state" --policy "$AXIS_POLICY" \
  --sessions "$SESSIONS" --leases "$LEASES" --n "$N" --workload "$WORKLOAD" \
  --out "${OUT:-$HERE/results/session_bench_${WORKLOAD}_snapshot-${SNAPSHOT_TEMPLATE:-true}.csv}"
