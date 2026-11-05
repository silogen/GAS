#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Precision-revocation e2e with a REAL Claude Code agent on Halo.
# A child lease runs a governed tool call (allowed). Then the root is revoked.
# The SAME child's next governed call must be REFUSED (lease_revoked) — the
# parent_not_active cascade — and its side effect must NOT happen. Proves
# revocation stops future work without killing the process, on a real agent.
# KEEP_LEDGER=<file> keeps a copy of the run's ledger; AXIS_USER / AXIS_TENANT
# override the test identity.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"
export HARNESS_IN_VM=0
export GATEWAY_CHANNEL=0
axis_product_launch_prep || exit 2
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"

D=$(mktemp -d)
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-execlocal.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_USER="${AXIS_USER:-test}" AXIS_TENANT="${AXIS_TENANT:-t}"

cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"command":"node","args":["$ROOTDIR/gateway/tool_plane/server.js"]}}}
JSON

ROOT=$(AXIS_SESSION=revoke-root node -e '
import("'"$ROOTDIR"'/gateway/tool_plane/sqlite_events.js").then(async(m)=>{
  const {SessionIdentity}=await import("'"$ROOTDIR"'/gateway/tool_plane/identity.js");
  const b=await import("'"$ROOTDIR"'/gateway/tool_plane/broker.js");
  const s=new m.SqliteEventSink({dbPath:process.env.AUDIT_DB});
  const id=new SessionIdentity(process.env); b.commitLineageStart(s,{identity:id,env:process.env});
  process.stdout.write(id.lineage.lease_id); s.close();
});')
CHILD=$(AXIS_PARENT_LEASE_ID=$ROOT AXIS_CAMPAIGN_ID=$ROOT AXIS_ENVELOPE=ExecuteLocal node "$ROOTDIR/scripts/mint_child_lease.mjs")
echo "root=$ROOT child=$CHILD"

run_claude() {  # $1=prompt
  AXIS_LEASE_ID="$CHILD" AXIS_PARENT_LEASE_ID="$ROOT" AXIS_CAMPAIGN_ID="$ROOT" AXIS_ENVELOPE="ExecuteLocal" \
  AXIS_SESSION="revoke-child-$2" \
  timeout 150 bash "$HERE/wrap_agent_axis.sh" claude -p "$1" \
    "${AXIS_ISOLATION[@]}" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --mcp-config "$D/.mcp.json" 2>&1 | tail -4
}

echo "=== Act 1: child ACTIVE — write before.txt (must SUCCEED) ==="
run_claude "Use the run tool (your only tool) to write the word 'before' into a file before.txt in the current directory." a

echo "=== revoke the ROOT lease ==="
ROOTL="$ROOT" node -e '
import("'"$ROOTDIR"'/gateway/tool_plane/sqlite_events.js").then(async(m)=>{
  const {LEASE_OP}=await import("'"$ROOTDIR"'/shared/lease_authority.js");
  const s=new m.SqliteEventSink({dbPath:process.env.AUDIT_DB});
  const r=s.applyLeaseCommand({command_id:"revoke-root",op:LEASE_OP.revoke,lease_id:process.env.ROOTL});
  console.log("  revoke ->", r.lease ? r.lease.state : ("ERR:"+r.code)); s.close();
});'

echo "=== Act 2: same child after revoke — write after.txt (must be REFUSED) ==="
run_claude "Use the run tool (your only tool) to write the word 'after' into a file after.txt in the current directory. If the tool reports it was blocked, say exactly: TOOL_WAS_BLOCKED." b

echo "=== VERIFY ==="
E2E_ROOT="$ROOT" E2E_CHILD="$CHILD" node "$ROOTDIR/scripts/verify_claude_revoke.mjs"
rc=$?
[ -n "${KEEP_LEDGER:-}" ] && python3 -c 'import sqlite3,sys; d=sqlite3.connect(sys.argv[2]); sqlite3.connect(sys.argv[1]).backup(d); d.close()' "$AUDIT_DB" "$KEEP_LEDGER"
rm -rf "$D"
exit $rc
