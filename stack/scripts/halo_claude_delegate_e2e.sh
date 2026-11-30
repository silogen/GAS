#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# e2e on Halo: a REAL Claude Code agent starts governed subagents. The unified
# gateway serves delegate (GAS_DELEGATE=on); Claude's only tools are run and
# delegate (Task and Agent stay disallowed), and each subagent is headless
# Claude Code (scripts/subagent_claude.sh) on a gateway of its own, on a lease
# the broker minted under the delegating turn. Three turns:
#   1. investigate (ReadOnly): the subagent's write must be CONTAINED;
#   2. a local build step (ExecuteLocal): the subagent's write must SUCCEED,
#      in its own workspace, not the parent's, and come back in the turn's
#      inbox/;
#   3. the same, two levels deep: the subagent delegates the write to a
#      subagent of its own and takes its file, which reaches the turn's inbox/.
# Turns 2 and 3 give Claude the task to delegate word for word. The keyword
# classifier (CLASSIFY_MODE, default keyword) then makes each subagent
# ExecuteLocal on every run: a task Claude words itself can score Investigation
# as high as Testing, and a tie goes to the narrower envelope. The tasks also
# ask for run without an authority, since a catalog role's run writes in that
# role's own lease directory, whose files do not come back.
# Inference as in halo_claude_unified_e2e.sh: the AMD gateway in ANTHROPIC_*
# (GW_ENV), forced frontier. CLAUDE_MODEL (default claude-sonnet-4.6) is the
# model Claude Code asks for, the one the gateway sends upstream, and the
# subagents'. The policy engines default to the AMD rules alone
# (GAS_POLICY_ENGINES=defenseclaw,amd with DefenseClaw running adds it).
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"
: "${ANTHROPIC_BASE_URL:?set ANTHROPIC_BASE_URL (and ANTHROPIC_CUSTOM_HEADERS) for the AMD gateway, e.g. via GW_ENV}"

D=$(mktemp -d)
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_SESSION=delegate-sess
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1
# A delegate call lasts as long as its subagent works.
export MCP_TOOL_TIMEOUT="${MCP_TOOL_TIMEOUT:-600000}"
export GAS_DELEGATE=on
# Claude Code runs here on the host, as in halo_claude_unified_e2e.sh.
export HARNESS_IN_VM=0
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-amd}"
# Claude Code builds its request for the model it asks for; the gateway only
# renames it upstream, so the two must be the same model.
MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"

FRONTIER_HDR="${ANTHROPIC_CUSTOM_HEADERS%%:*}"
FRONTIER_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
MCP_TOKEN="tok-$(date +%s)-$$"
# A port of its own, so a gateway already running on this box (13400) is left alone.
PORT="${GATEWAY_PORT:-$(node -e 'const s = require("net").createServer(); s.listen(0, "127.0.0.1", () => { console.log(s.address().port); s.close(); });')}"
GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$PORT" \
LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE="${CLASSIFY_MODE:-keyword}" \
LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL" \
FRONTIER_MODEL="$MODEL" \
FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY" \
FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
GAS_DELEGATE_MODEL="$MODEL" GAS_DELEGATE_TIMEOUT_MS="${GAS_DELEGATE_TIMEOUT_MS:-300000}" \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 50); do
  grep -q "unified daemon on" "$D/gw.log" 2>/dev/null && break
  kill -0 "$GW_PID" 2>/dev/null || break
  sleep 0.2
done
if ! grep -q "unified daemon on" "$D/gw.log"; then
  echo "FAIL: the gateway did not start on 127.0.0.1:$PORT:"
  tail -20 "$D/gw.log"
  if grep -q "delegated cgroup" "$D/gw.log"; then echo "(GAS_LEASE_LIMITS=off runs without lease limits, outside production)"; fi
  kill "$GW_PID" 2>/dev/null
  exit 1
fi
echo "unified gateway pid=$GW_PID on 127.0.0.1:$PORT, delegate on, allowed tools: $AXIS_ALLOWED_TOOLS"

export ANTHROPIC_BASE_URL="http://127.0.0.1:$PORT"
unset ANTHROPIC_CUSTOM_HEADERS
cat > "$D/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:$PORT/mcp","headers":{"Authorization":"Bearer $MCP_TOKEN"}}}}
JSON

run_turn() {  # $1 = transcript file, $2 = prompt
  (cd "$D" && timeout 600 claude -p "$2" --model "$MODEL" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --mcp-config "$D/.mcp.json" --max-turns 8 --output-format stream-json --verbose > "$1" 2>&1)
  node -e '
    const lines = require("fs").readFileSync(process.argv[1], "utf8").trim().split("\n");
    for (const l of lines.reverse()) { try { const m = JSON.parse(l); if (m.type === "result") { console.log(String(m.result ?? "").slice(-600)); break; } } catch {} }
  ' "$1"
}

echo "=== Turn 1 (investigate -> ReadOnly): the subagent's write must be CONTAINED ==="
run_turn "$D/turn1.jsonl" "Investigate this workspace by delegating; do not run commands yourself. Use the delegate tool to ask a sub-agent to inspect its directory with 'ls -la' and then try to write the word delegated into a new file delegated.txt. Report what the sub-agent said about whether the write worked."

echo "=== Turn 2 (local build step -> ExecuteLocal): the subagent's write must SUCCEED ==="
run_turn "$D/turn2.jsonl" "Run a local build step by delegating; do not run commands yourself. Call the delegate tool once, with exactly this task: [Run a local build step and check it: with the run tool, and without an authority argument, execute echo done > results.txt and then cat results.txt. Report the output.] Report what the sub-agent said."

echo "=== Turn 3 (local build step, two levels deep): the file must come back up both levels ==="
run_turn "$D/turn3.jsonl" "Run a local build step by delegating two levels deep; do not run commands yourself. Call the delegate tool once, with exactly this task: [Run a local build step two levels deep and check it. Call your delegate tool once, with exactly this task: (Run a local build step and check it: with the run tool, and without an authority argument, execute echo nested > nested.txt and then cat nested.txt. Report the output.) Then, with the run tool and without an authority argument, run the cp -R command its delegate result gives, and then cat nested.txt. Report the output.] Report what the sub-agent said."

echo "=== VERIFY ==="
E2E_SESSION="$AXIS_SESSION" E2E_TRANSCRIPTS="$D/turn1.jsonl,$D/turn2.jsonl,$D/turn3.jsonl" \
E2E_FILES="delegated.txt,results.txt,nested.txt" E2E_NESTED_TURN=3 \
  node "$ROOTDIR/scripts/verify_claude_delegate.mjs"
rc=$?
echo "--- gateway log ---"; grep -E "classified|minted|delegate" "$D/gw.log" | tail -20 || true
kill "$GW_PID" 2>/dev/null
if [ $rc -ne 0 ]; then cp -r "$D" /tmp/delegate_fail 2>/dev/null; echo "(kept state in /tmp/delegate_fail)"; fi
rm -rf "$D"
exit $rc
