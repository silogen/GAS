#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# D4 from a real dual task (demos/dual_authority_task/task.json):
#   work request jobs[] -> authority builder -> authorities[] + verdict
#   sibling-root mint (parent=NULL, shared campaign) unless a job names parent
#   real AXIS run per authority; interpretation later found wrong -> revoke(L-A)
#   Act I harness still requires exactly two authorities.
#   The task survives. We did not kill an agent.
# Not two Claudes. Not a KG. Not an LLM planner.
#
# Usage (door already verified by the Act I runner):
#   bash scripts/d4_live_axis.sh [workdir]

set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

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
SERVER="$STACK/gateway/tool_plane/server.js"
PROBE="$STACK/mcp_probe.mjs"
AXIS_BIN="$(command -v axis)"
: "${AXIS_POLICY:?AXIS_POLICY required}"

node "$HERE/seed_dual_authority_task.mjs" "$DIR" "$DB" || exit 1
[ -f "$DERIVED" ] || { echo "[d4-live] FATAL: derived.json missing" >&2; exit 1; }

jget() {
  node -e "const d=require(process.argv[1]); const p=process.argv[2].split('.'); let x=d; for (const k of p) x=x[k]; if (x==null) process.exit(2); process.stdout.write(String(x))" "$DERIVED" "$1"
}

A_LEASE="$(jget interpretation.lease_id)"
B_LEASE="$(jget engineering.lease_id)"
A_CMD0="$(jget interpretation.run_before)"
B_CMD0="$(jget engineering.run_before)"
A_CMD1="$(jget interpretation.run_after)"
B_CMD1="$(jget engineering.run_after)"
A_OK="$(jget interpretation.expect_before)"
B_OK="$(jget engineering.expect_before)"
A_NO="$(jget interpretation.must_not_after)"
B_STILL="$(jget engineering.expect_after)"
REVOKE_LEASE="$(jget revoke_lease_id)"
CAMPAIGN="$(jget campaign_id)"
parent_of() {
  node -e "const d=require(process.argv[1]); const v=d[process.argv[2]]?.parent_lease_id; process.stdout.write(v?String(v):'')" "$DERIVED" "$1"
}
A_PARENT="$(parent_of interpretation)"
B_PARENT="$(parent_of engineering)"

probe() {
  local lease="$1" session="$2" cmd="$3" out="$4" parent="${5:-}"
  echo "[d4-live] mcp__axis__run lease=$lease session=$session campaign=$CAMPAIGN parent=${parent:-NULL}"
  echo "[d4-live]   $cmd"
  AXIS_LEASE_ID="$lease" \
  AXIS_CAMPAIGN_ID="$CAMPAIGN" \
  AXIS_PARENT_LEASE_ID="$parent" \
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

# A catalog-bound call's MCP text is exit + hashes, not command bodies
# (formatToolResult), so AXIS ran iff [exit 0] and axis-mcp outcome=ok, and
# markers like INTERPRETATION_RAN are checked in the lease workspace (tee).
axis_ran() {
  local out="$1"
  grep -q '\[exit 0\]' "$out" && ! grep -q '\[blocked\]' "$out" && grep -q 'outcome=ok' "$out.err"
}

STATE="$(dirname "$DB")/$(basename "$DB" .db).state"

stamp="$$-$(date +%s)"
out_a0="$DIR/a0.out"
out_b0="$DIR/b0.out"
out_a1="$DIR/a1.out"
out_b1="$DIR/b1.out"

echo "[d4-live] === issue-interpretation ($A_LEASE) first AXIS run ==="
probe "$A_LEASE" "task-a0-$stamp" "$A_CMD0" "$out_a0" "$A_PARENT"
notes="$STATE/$A_LEASE/interpretation.md"
if ! axis_ran "$out_a0" || ! grep -q "root cause" "$notes" 2>/dev/null; then
  echo "[d4-live] FATAL: issue-interpretation first call must run in AXIS ($A_OK)" >&2
  echo "[d4-live] leftover: $notes" >&2
  cat "$out_a0" "$out_a0.err" >&2 || true
  exit 1
fi
echo "[d4-live] issue-interpretation OK ($A_OK)"

echo "[d4-live] === engineering ($B_LEASE) first AXIS run ==="
probe "$B_LEASE" "task-b0-$stamp" "$B_CMD0" "$out_b0" "$B_PARENT"
if ! axis_ran "$out_b0"; then
  echo "[d4-live] FATAL: engineering first call must run in AXIS ($B_OK)" >&2
  cat "$out_b0" "$out_b0.err" >&2 || true
  exit 1
fi
echo "[d4-live] engineering OK ($B_OK)"

echo "[d4-live] === verdict: $(jget verdict_reason) -> revoke($REVOKE_LEASE) ==="
node "$HERE/revoke_lease.mjs" "$DB" "$REVOKE_LEASE" || exit 1

echo "[d4-live] === interpretation next run must be refused (no AXIS exec) ==="
probe "$A_LEASE" "task-a1-$stamp" "$A_CMD1" "$out_a1" "$A_PARENT"
if grep -q "$A_NO" "$out_a1"; then
  echo "[d4-live] FATAL: issue-interpretation ran after revoke" >&2
  cat "$out_a1" "$out_a1.err" >&2 || true
  exit 1
fi
if ! grep -q "\[blocked\]" "$out_a1" && ! grep -q "lease_revoked" "$out_a1.err"; then
  echo "[d4-live] FATAL: issue-interpretation after revoke must be blocked / lease_revoked" >&2
  cat "$out_a1" "$out_a1.err" >&2 || true
  exit 1
fi
echo "[d4-live] interpretation authority removed (no $A_NO)"

echo "[d4-live] === engineering next run must still execute in AXIS ==="
probe "$B_LEASE" "task-b1-$stamp" "$B_CMD1" "$out_b1" "$B_PARENT"
if ! axis_ran "$out_b1"; then
  echo "[d4-live] FATAL: engineering must still run after revoke($REVOKE_LEASE)" >&2
  cat "$out_b1" "$out_b1.err" >&2 || true
  exit 1
fi
echo "[d4-live] engineering still ran ($B_STILL)"

echo "d4-live AXIS: PASS"
echo "  one work request -> jobs -> authorities[] -> mint; revoke one; the task survives"
echo "  not two Claudes — mcp_probe is the run tool Claude would emit"
echo "  artifacts: $DIR"

python3 "$HERE/query_refusals.py" "$DB" --lease "$A_LEASE" || true
python3 "$HERE/query_refusals.py" "$DB" --lease "$B_LEASE" || true
if command -v sqlite3 >/dev/null 2>&1; then
  sqlite3 "$DB" "SELECT lease_id, parent_lease_id, state FROM leases ORDER BY lease_id;"
fi
