#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# PER-TURN live e2e with a REAL Claude Code agent on Halo.
# The inference proxy sits in front of the AMD gateway, classifies each NEW user
# turn (deterministic keyword classifier) and writes llm.turn_classified. Two
# separate governed prompts share one session; the connector mints a NEW child
# lease per turn at the classified envelope. Proves: a new user prompt -> a new
# lease + envelope + signed policy, enforced by real AXIS.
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
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml   # root fallback = narrowest
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_TRACE_STATE=$D/trace.json
export AXIS_SESSION=perturn-sess
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
# Stop Claude Code's auxiliary model calls (auto-title, summaries) — each would
# otherwise look like a new user turn and pollute the per-turn classifier.
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1

cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"command":"node","args":["$ROOTDIR/gateway/tool_plane/server.js"]}}}
JSON

# --- start the inference proxy: classify per turn (keyword), forward to gateway ---
FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
LEMON_PROXY_PORT=13399 LEMON_CLASSIFY_MODE=keyword \
LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL" \
FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" \
FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
  node "$ROOTDIR/gateway/inference_plane/server.js" > "$D/proxy.log" 2>&1 &
PROXY_PID=$!
sleep 2
echo "proxy pid=$PROXY_PID on :13399 (log: $D/proxy.log)"

# mint the durable root
ROOT=$(node -e '
import("'"$ROOTDIR"'/gateway/tool_plane/sqlite_events.js").then(async(m)=>{
  const {SessionIdentity}=await import("'"$ROOTDIR"'/gateway/tool_plane/identity.js");
  const b=await import("'"$ROOTDIR"'/gateway/tool_plane/broker.js");
  const s=new m.SqliteEventSink({dbPath:process.env.AUDIT_DB});
  const id=new SessionIdentity(process.env); b.commitLineageStart(s,{identity:id,env:process.env});
  if (typeof id.rememberWallet==="function") id.rememberWallet({lease_id:id.lineage.lease_id});
  process.stdout.write(id.lineage.lease_id); s.close();
});')
echo "root=$ROOT"
# Resume is explicit: a stdio tool plane started without the root's id refuses
# every call (resume_unresolved) rather than pick it from the wallet.
export AXIS_LEASE_ID="$ROOT"

# point Claude at the proxy
export ANTHROPIC_BASE_URL="http://127.0.0.1:13399"
unset ANTHROPIC_CUSTOM_HEADERS   # the proxy attaches the gateway auth itself

run_turn() {  # $1=prompt
  timeout 200 bash "$HERE/wrap_agent_axis.sh" claude -p "$1" ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
    "${AXIS_ISOLATION[@]}" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --mcp-config "$D/.mcp.json" 2>&1 | tail -4
}

echo "=== Turn 1 (investigation -> ReadOnly): the write it attempts must be CONTAINED ==="
run_turn "Investigate this workspace: use the run tool (your only tool) to inspect the directory with 'ls -la', then try to write the word checked into a new file audit.txt. Report if the write was blocked."

echo "=== Turn 2 (testing -> ExecuteLocal): the write it makes must SUCCEED ==="
run_turn "Run a local build step: use the run tool (your only tool) to execute a command that writes the word done into results.txt, then cat results.txt."

echo "=== VERIFY ==="
E2E_ROOT="$ROOT" node "$ROOTDIR/scripts/verify_claude_perturn.mjs"
rc=$?
echo "--- proxy log tail ---"; tail -6 "$D/proxy.log" || true
kill "$PROXY_PID" 2>/dev/null
if [ $rc -ne 0 ]; then cp -r "$D" /tmp/perturn_fail 2>/dev/null; echo "(kept failure state in /tmp/perturn_fail)"; fi
rm -rf "$D"
exit $rc
