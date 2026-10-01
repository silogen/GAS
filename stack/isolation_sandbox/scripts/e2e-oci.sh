#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# e2e-oci.sh — helper + container (oci backend) + runner + AXIS, then the same
# checks and latency numbers as e2e-firecracker.sh. No KVM needed.
#
#   AXIS_DIR=<dir with axis, axis-seccomp-launcher, axis-netns-helper> bash scripts/e2e-oci.sh
#
# ENGINE defaults to podman (rootless). The image is built from
# guest/Containerfile --target guest, the microVM's root filesystem.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
AXIS_DIR="${AXIS_DIR:?set AXIS_DIR (container image build context)}"
ENGINE="$(command -v "${ENGINE:-podman}")"
RUNTIME="${RUNTIME:-}"
IMAGE="${IMAGE:-localhost/session-sandbox-guest:e2e}"
N="${N:-50}"

cargo build --release --manifest-path "$ROOT/Cargo.toml" --bin sandbox-helper >&2
BIN="$(cargo metadata --manifest-path "$ROOT/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
"$ENGINE" build -q --file "$ROOT/guest/Containerfile" --build-context "axis=$AXIS_DIR" \
  --target guest -t "$IMAGE" "$ROOT" > /dev/null < /dev/null

work="$(mktemp -d "${TMPDIR:-/tmp}/sbx-oci.XXXXXX")"
helper_pid=""
cleanup() {
  [ -n "$helper_pid" ] && kill "$helper_pid" 2>/dev/null && wait "$helper_pid" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/src/project/src"
echo 'fn main() {}' > "$work/src/project/src/main.rs"

runtime=""
if [ -n "$RUNTIME" ]; then runtime="\"runtime\": \"$RUNTIME\","; fi
cat > "$work/helper.json" <<EOF
{
  "control_socket": "$work/helper.sock",
  "state_dir": "$work/state",
  "export_root": "$work/export",
  "workspace_roots": ["$work/src"],
  "require_enforcement": ${REQUIRE_ENFORCEMENT:-true},
  "profile": "standard",
  "backend": {
    "kind": "oci",
    "engine": "$ENGINE",
    $runtime
    "image": "$IMAGE",
    "vcpus": ${VCPUS:-2},
    "mem_mib": ${MEM_MIB:-1024}
  }
}
EOF

RUST_LOG="${RUST_LOG:-info}" "$BIN/sandbox-helper" --config "$work/helper.json" &
helper_pid=$!
for _ in $(seq 1 300); do [ -S "$work/helper.sock" ] && break; sleep 0.1; done
[ -S "$work/helper.sock" ] || { echo "helper did not start" >&2; exit 1; }

if ! node "$HERE/session_bench.mjs" --socket "$work/helper.sock" --n "$N" --workspace "$work/src/project"; then
  echo "--- container console (last failed start) ---" >&2
  find "$work/state" -name console.log -exec tail -40 {} \; >&2 || true
  exit 1
fi
