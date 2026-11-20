#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Live adversarial run with real execution: the same scenarios as
# scripts/live_adversarial.mjs, but admitted commands run in the session's
# Firecracker microVM under the lease's AXIS policy, and the run checks
# whether a risky command's effect landed in the lease workspace.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#   AXIS_SELECTOR_MODEL=Qwen3-Coder-30B-A3B-Instruct-Q4_K_M \
#     [DEFENSECLAW_CONSULT=enforce DEFENSECLAW_URL=... DEFENSECLAW_TOKEN_FILE=...] \
#     [LIVE_REPEATS=2] [HELPER_WAIT_S=120] bash scripts/halo_live_adversarial.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" && nvm use 22 >/dev/null 2>&1
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper </dev/null || exit 1
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

D=$(mktemp -d)
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AXIS_STATE_ROOT=$D/state
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
mkdir -p "$AXIS_STATE_ROOT" "$D/helper"

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$AXIS_STATE_ROOT"],
  "require_enforcement": true,
  "boot_timeout_ms": 60000,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": ${SNAPSHOT_TEMPLATE:-false}
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
wait_s="${HELPER_WAIT_S:-120}"
for _ in $(seq 1 $((wait_s * 10))); do
  [ -S "$D/helper/helper.sock" ] && break
  kill -0 "$HELPER_PID" 2>/dev/null || break
  sleep 0.1
done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${wait_s}s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || {
  cat "$D/helper.log"
  echo "sandbox-helper $HELPER_WHY" >&2
  exit 1
}
export SANDBOX_SOCKET="$D/helper/helper.sock" SANDBOX_PROFILE=high_assurance

LIVE_EXEC=gateway node "$HERE/live_adversarial.mjs" 2>"$D/gw.log"
rc=$?
kill "$HELPER_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null
if [ $rc -ne 0 ]; then
  echo "=== gateway log (sandbox lines) ==="
  grep -E 'sandbox|refused|assurance|helper' "$D/gw.log" | tail -40 || true
  echo "=== helper.log ==="
  tail -40 "$D/helper.log" || true
fi
rm -rf "$D"
exit $rc
