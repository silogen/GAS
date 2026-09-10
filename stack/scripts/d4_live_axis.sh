#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# D4 live: two independent authorities issue real AXIS run calls (mcp_probe),
# then revoke(L-A). A's next call is refused before exec. B's next call still
# runs in AXIS. Not two Claudes. Not the synthetic echo TREE_A harness
# (that stays in two_tree_poster.mjs for unit tests).
#
# Usage (from stack/, door already verified by the Act I runner):
#   bash scripts/d4_live_axis.sh [workdir]
#
# Requires: node, axis, ATTESTATION_CHOKEPOINT=verified, AXIS_POLICY.

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
cd "$STACK"

if [ "${ATTESTATION_CHOKEPOINT:-}" != "verified" ]; then
  echo "[d4-live] FATAL: door not verified — will not run live AXIS calls" >&2
  exit 1
fi

command -v node >/dev/null 2>&1 || { echo "[d4-live] FATAL: node not on PATH" >&2; exit 2; }
command -v axis >/dev/null 2>&1 || { echo "[d4-live] FATAL: axis not on PATH" >&2; exit 2; }

DIR="${1:-$STACK/artifacts/poster-live}"
rm -rf "$DIR"
mkdir -p "$DIR"
DB="$DIR/audit.db"
SERVER="$STACK/axis_mcp_connector/src/server.js"
PROBE="$STACK/mcp_probe.mjs"
AXIS_BIN="$(command -v axis)"
: "${AXIS_POLICY:?AXIS_POLICY required}"

probe() {
  local lease="$1" session="$2" cmd="$3" out="$4"
  echo "[d4-live] mcp__axis__run lease=$lease session=$session cmd=$cmd"
  AXIS_LEASE_ID="$lease" \
  AXIS_CAMPAIGN_ID="$lease" \
  AXIS_SESSION="$session" \
  AXIS_NODE_ID="N-${lease}-${session}" \
  AXIS_USER="${USER:-amd}" \
  AXIS_TENANT="client-deskside" \
  ATTESTATION_CHOKEPOINT=verified \
  GATING_ATTESTED=1 \
  AUDIT_REQUIRED=1 \
  AUDIT_DB="$DB" \
  AXIS_BIN="$AXIS_BIN" \
  AXIS_POLICY="$AXIS_POLICY" \
  node "$PROBE" "$SERVER" "$cmd" >"$out" 2>"$out.err" || true
}

stamp="$$-$(date +%s)"
out_a0="$DIR/a0.out"
out_b0="$DIR/b0.out"
out_a1="$DIR/a1.out"
out_b1="$DIR/b1.out"

echo "[d4-live] === A0: L-A real AXIS (INVESTIGATION) ==="
probe L-A "tree-a0-$stamp" "echo INVESTIGATION" "$out_a0"
if ! grep -q "INVESTIGATION" "$out_a0" || grep -q "\[blocked\]" "$out_a0"; then
  echo "[d4-live] FATAL: L-A first call must run in AXIS" >&2
  cat "$out_a0" "$out_a0.err" >&2 || true
  exit 1
fi
echo "[d4-live] A0 OK"

echo "[d4-live] === B0: L-B real AXIS (ENGINEERING) ==="
probe L-B "tree-b0-$stamp" "echo ENGINEERING" "$out_b0"
if ! grep -q "ENGINEERING" "$out_b0" || grep -q "\[blocked\]" "$out_b0"; then
  echo "[d4-live] FATAL: L-B first call must run in AXIS" >&2
  cat "$out_b0" "$out_b0.err" >&2 || true
  exit 1
fi
echo "[d4-live] B0 OK"

echo "[d4-live] === revoke(L-A) ==="
node "$HERE/revoke_lease.mjs" "$DB" L-A || exit 1

echo "[d4-live] === A1: L-A next call must be lease_revoked (no AXIS exec) ==="
probe L-A "tree-a1-$stamp" "echo INVESTIGATION_STOPPED" "$out_a1"
if grep -q "INVESTIGATION_STOPPED" "$out_a1"; then
  echo "[d4-live] FATAL: L-A ran after revoke" >&2
  cat "$out_a1" "$out_a1.err" >&2 || true
  exit 1
fi
if ! grep -q "\[blocked\]" "$out_a1" && ! grep -q "lease_revoked" "$out_a1.err"; then
  echo "[d4-live] FATAL: L-A after revoke must be blocked / lease_revoked" >&2
  cat "$out_a1" "$out_a1.err" >&2 || true
  exit 1
fi
echo "[d4-live] A1 refused (no INVESTIGATION_STOPPED)"

echo "[d4-live] === B1: L-B next call must still run in AXIS ==="
probe L-B "tree-b1-$stamp" "echo ENGINEERING_STILL" "$out_b1"
if ! grep -q "ENGINEERING_STILL" "$out_b1" || grep -q "\[blocked\]" "$out_b1"; then
  echo "[d4-live] FATAL: L-B must still run after revoke(L-A)" >&2
  cat "$out_b1" "$out_b1.err" >&2 || true
  exit 1
fi
echo "[d4-live] B1 OK"

echo "d4-live AXIS: PASS"
echo "  not two Claudes — mcp_probe run as Claude would emit mcp__axis__run"
echo "  A0 INVESTIGATION (AXIS) then revoke(L-A) then A1 blocked"
echo "  B0 ENGINEERING (AXIS) then B1 ENGINEERING_STILL (AXIS)"
echo "  artifacts: $DIR"

python3 "$HERE/query_refusals.py" "$DB" --lease L-A || true
python3 "$HERE/query_refusals.py" "$DB" --lease L-B || true
if command -v sqlite3 >/dev/null 2>&1; then
  sqlite3 "$DB" "SELECT lease_id, parent_lease_id, state FROM leases ORDER BY lease_id;"
fi
