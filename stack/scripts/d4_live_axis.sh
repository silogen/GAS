#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# D4 from a real dual task (demos/dual_authority_task/task.json):
#   prompt -> two authorities (investigation L-A, engineering L-B)
#   real AXIS run per authority in that lease workspace
#   replay verdict: investigation poisoned -> revoke(L-A)
#   investigation next run refused; engineering next run still AXIS.
# Not two Claudes. Not synthetic echo TREE_A invented without a task.
#
# Usage (door already verified by the Act I runner):
#   bash scripts/d4_live_axis.sh [workdir]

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
DERIVED="$DIR/derived.json"
SERVER="$STACK/axis_mcp_connector/src/server.js"
PROBE="$STACK/mcp_probe.mjs"
AXIS_BIN="$(command -v axis)"
: "${AXIS_POLICY:?AXIS_POLICY required}"

node "$HERE/seed_dual_authority_task.mjs" "$DIR" "$DB" || exit 1
[ -f "$DERIVED" ] || { echo "[d4-live] FATAL: derived.json missing" >&2; exit 1; }

jget() {
  node -e "const d=require(process.argv[1]); const p=process.argv[2].split('.'); let x=d; for (const k of p) x=x[k]; if (x==null) process.exit(2); process.stdout.write(String(x))" "$DERIVED" "$1"
}

A_LEASE="$(jget investigation.lease_id)"
B_LEASE="$(jget engineering.lease_id)"
A_CMD0="$(jget investigation.run_before)"
B_CMD0="$(jget engineering.run_before)"
A_CMD1="$(jget investigation.run_after)"
B_CMD1="$(jget engineering.run_after)"
A_OK="$(jget investigation.expect_before)"
B_OK="$(jget engineering.expect_before)"
A_NO="$(jget investigation.must_not_after)"
B_STILL="$(jget engineering.expect_after)"
REVOKE_LEASE="$(jget revoke_lease_id)"

probe() {
  local lease="$1" session="$2" cmd="$3" out="$4"
  echo "[d4-live] mcp__axis__run lease=$lease session=$session"
  echo "[d4-live]   $cmd"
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

echo "[d4-live] === investigation ($A_LEASE) first AXIS run ==="
probe "$A_LEASE" "task-a0-$stamp" "$A_CMD0" "$out_a0"
if ! grep -q "$A_OK" "$out_a0" || grep -q "\[blocked\]" "$out_a0"; then
  echo "[d4-live] FATAL: investigation first call must run in AXIS ($A_OK)" >&2
  cat "$out_a0" "$out_a0.err" >&2 || true
  exit 1
fi
echo "[d4-live] investigation OK ($A_OK)"

echo "[d4-live] === engineering ($B_LEASE) first AXIS run ==="
probe "$B_LEASE" "task-b0-$stamp" "$B_CMD0" "$out_b0"
if ! grep -q "$B_OK" "$out_b0" || grep -q "\[blocked\]" "$out_b0"; then
  echo "[d4-live] FATAL: engineering first call must run in AXIS ($B_OK)" >&2
  cat "$out_b0" "$out_b0.err" >&2 || true
  exit 1
fi
echo "[d4-live] engineering OK ($B_OK)"

echo "[d4-live] === verdict: $(jget verdict_reason) -> revoke($REVOKE_LEASE) ==="
node "$HERE/revoke_lease.mjs" "$DB" "$REVOKE_LEASE" || exit 1

echo "[d4-live] === investigation next run must be refused (no AXIS exec) ==="
probe "$A_LEASE" "task-a1-$stamp" "$A_CMD1" "$out_a1"
if grep -q "$A_NO" "$out_a1"; then
  echo "[d4-live] FATAL: investigation ran after revoke" >&2
  cat "$out_a1" "$out_a1.err" >&2 || true
  exit 1
fi
if ! grep -q "\[blocked\]" "$out_a1" && ! grep -q "lease_revoked" "$out_a1.err"; then
  echo "[d4-live] FATAL: investigation after revoke must be blocked / lease_revoked" >&2
  cat "$out_a1" "$out_a1.err" >&2 || true
  exit 1
fi
echo "[d4-live] investigation refused (no $A_NO)"

echo "[d4-live] === engineering next run must still execute in AXIS ==="
probe "$B_LEASE" "task-b1-$stamp" "$B_CMD1" "$out_b1"
if ! grep -q "$B_STILL" "$out_b1" || grep -q "\[blocked\]" "$out_b1"; then
  echo "[d4-live] FATAL: engineering must still run after revoke($REVOKE_LEASE)" >&2
  cat "$out_b1" "$out_b1.err" >&2 || true
  exit 1
fi
echo "[d4-live] engineering still ran ($B_STILL)"

echo "d4-live AXIS: PASS"
echo "  authorities came from the dual task prompt — not a bare harness pair"
echo "  not two Claudes — mcp_probe is the run tool Claude would emit"
echo "  artifacts: $DIR"

python3 "$HERE/query_refusals.py" "$DB" --lease "$A_LEASE" || true
python3 "$HERE/query_refusals.py" "$DB" --lease "$B_LEASE" || true
if command -v sqlite3 >/dev/null 2>&1; then
  sqlite3 "$DB" "SELECT lease_id, parent_lease_id, state FROM leases ORDER BY lease_id;"
fi
