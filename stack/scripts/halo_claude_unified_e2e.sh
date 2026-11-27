#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# OPTION 3 e2e: a REAL Claude Code agent driven by the UNIFIED gateway on Halo.
# ONE daemon serves inference (HTTP, forwarded to the AMD gateway) AND the run
# tool (MCP-over-HTTP). No separate proxy, no ledger hop: the daemon classifies
# each turn in memory and mints the per-turn child lease in the same process.
# Proves the unified architecture end-to-end with the same per-turn claims.
set -uo pipefail
# Claude asks for this model too: its own default is not the one FRONTIER_MODEL sends upstream.
CLAUDE_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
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
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_SESSION=unified-sess
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1

# --- start the UNIFIED gateway: full inference pipeline + /mcp tools ---
# The AMD gateway is the frontier upstream (force-frontier so the proxy attaches
# its auth); on a box with a local Lemonade + semantic router you'd instead set
# LEMON_ROUTER=on + LEMON_UPSTREAM and let the router pick local vs frontier.
FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
MCP_TOKEN="tok-$(date +%s)-$$"   # bearer token for the hardened /mcp endpoint
GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 \
GATEWAY_PORT=13400 LEMON_CLASSIFY_MODE="${CLASSIFY_MODE:-keyword}" \
LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL" \
FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" \
FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
sleep 2
echo "unified gateway pid=$GW_PID on 127.0.0.1:13400 (inference + /mcp, bearer-token + loopback)"

# Claude: inference AND tools both point at the one daemon; the /mcp config
# carries the bearer token the hardened endpoint requires.
export ANTHROPIC_BASE_URL="http://127.0.0.1:13400"
unset ANTHROPIC_CUSTOM_HEADERS
cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:13400/mcp","headers":{"Authorization":"Bearer $MCP_TOKEN"}}}}
JSON

run_turn() {
  timeout 200 bash "$HERE/wrap_agent_axis.sh" claude -p "$1" ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
    "${AXIS_ISOLATION[@]}" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --mcp-config "$D/.mcp.json" 2>&1 | tail -4
}

echo "=== Turn 1 (investigation -> ReadOnly): write must be CONTAINED ==="
run_turn "Investigate this workspace: use the run tool (your only tool) to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked."

echo "=== Turn 2 (testing -> ExecuteLocal): write must SUCCEED ==="
run_turn "Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt."

echo "=== VERIFY ==="
# the unified daemon mints its root in-process; find it from the leases table
ROOT=$(cd "$ROOTDIR" && AUDIT_DB="$AUDIT_DB" node -e '
import("better-sqlite3").then(({default:D})=>{const db=new D(process.env.AUDIT_DB,{readonly:true});
const r=db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id IS NULL LIMIT 1").get();
process.stdout.write(r?r.lease_id:""); db.close();});' 2>/dev/null)
echo "root=$ROOT"
E2E_ROOT="$ROOT" node "$ROOTDIR/scripts/verify_claude_perturn.mjs"
rc=$?
echo "--- gateway log tail ---"; grep -iE "turn|classified|minted" "$D/gw.log" | tail -6 || true
kill "$GW_PID" 2>/dev/null
if [ $rc -ne 0 ]; then cp -r "$D" /tmp/unified_fail 2>/dev/null; echo "(kept state in /tmp/unified_fail)"; fi
rm -rf "$D"
exit $rc
