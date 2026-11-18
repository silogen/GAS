#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# e2e-local.sh — helper + runner + Node client end to end, no KVM needed.
#
# Uses the local_dev backend (runner as a host process, NOT isolated). If no
# real AXIS is given, a stand-in that only denies the canary is used, so this
# checks plumbing (auth, framing, timeouts, env allowlist, export filtering,
# lifecycle), not enforcement. Real enforcement is checked on Halo with
# AXIS_BIN=/path/to/axis and the Firecracker backend.
#
#   bash scripts/e2e-local.sh                 # stand-in AXIS
#   AXIS_BIN=$(command -v axis) AXIS_POLICY=... bash scripts/e2e-local.sh
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
N="${N:-50}"

cargo build --release --manifest-path "$ROOT/Cargo.toml" --bin sandbox-helper --bin sandbox-runner >&2
BIN="$(cargo metadata --manifest-path "$ROOT/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

work="$(mktemp -d "${TMPDIR:-/tmp}/sbx-e2e.XXXXXX")"
helper_pid=""
cleanup() {
  [ -n "$helper_pid" ] && kill "$helper_pid" 2>/dev/null && wait "$helper_pid" 2>/dev/null
  rm -rf "$work"
}
trap cleanup EXIT

mkdir -p "$work/src/project/src" "$work/state" "$work/export"
echo 'fn main() {}' > "$work/src/project/src/main.rs"
echo "canary-$RANDOM$RANDOM" > "$work/canary"

if [ -n "${AXIS_BIN:-}" ]; then
  case "$AXIS_BIN" in
    /*) axis="$AXIS_BIN" ;;
    *)
      echo "e2e-local: AXIS_BIN=$AXIS_BIN is not absolute (halo env.sh sets AXIS_BIN=axis)." >&2
      echo "Unset AXIS_BIN AXIS_POLICY for the stand-in, or AXIS_BIN=\$(command -v axis)." >&2
      exit 2
      ;;
  esac
  policy="${AXIS_POLICY:?set AXIS_POLICY with AXIS_BIN}"
else
  axis="$work/axis"
  policy="$work/policy.yaml"
  echo "# stand-in policy" > "$policy"
  cat > "$axis" <<EOF
#!/bin/sh
# Stand-in for 'axis run --policy P -- argv': denies the canary only.
[ "\$1" = run ] && [ "\$2" = --policy ] && [ "\$4" = -- ] || exit 64
shift 4
for arg in "\$@"; do [ "\$arg" = "$work/canary" ] && { echo "Permission denied" >&2; exit 1; }; done
exec "\$@"
EOF
  chmod +x "$axis"
fi

cat > "$work/helper.json" <<EOF
{
  "control_socket": "$work/helper.sock",
  "state_dir": "$work/state",
  "export_root": "$work/export",
  "workspace_roots": ["$work/src"],
  "require_enforcement": true,
  "profile": "standard",
  "backend": {
    "kind": "local_dev",
    "runner_bin": "$BIN/sandbox-runner",
    "axis": "$axis",
    "policy": "$policy",
    "canary": "$work/canary",
    "i_understand_this_is_not_isolated": true
  }
}
EOF

RUST_LOG="${RUST_LOG:-warn}" "$BIN/sandbox-helper" --config "$work/helper.json" &
helper_pid=$!
for _ in $(seq 1 50); do [ -S "$work/helper.sock" ] && break; sleep 0.1; done
[ -S "$work/helper.sock" ] || { echo "helper did not start" >&2; exit 1; }

if ! node "$HERE/session_bench.mjs" --socket "$work/helper.sock" --n "$N" --workspace "$work/src/project"; then
  echo "--- runner console (last failed boot) ---" >&2
  find "$work/state" -name console.log -exec tail -40 {} \; >&2 || true
  exit 1
fi
node "$HERE/archive_check.mjs" --socket "$work/helper.sock" --tree-bin "$BIN/sandbox-helper"
if [ "${STRESS_ROUNDS:-3}" -gt 0 ]; then
  node "$HERE/sync_back_stress.mjs" --socket "$work/helper.sock" --root "$work/src" --rounds "${STRESS_ROUNDS:-3}"
  node "$HERE/sync_back_stress.mjs" --socket "$work/helper.sock" --root "$work/src" --rounds "${STRESS_ROUNDS:-3}" \
    --tree-bin "$BIN/sandbox-helper"
fi
