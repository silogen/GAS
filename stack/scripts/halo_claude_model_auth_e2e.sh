#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Model auth with a REAL Claude Code agent through the unified gateway
# (GATEWAY_MODEL_AUTH=token), real AXIS.
#   A  the harness holds the session's token (ANTHROPIC_AUTH_TOKEN): every
#      request it makes is served, its turn starts, its tool call runs, and no
#      refusal is recorded.
#   B  a second harness on the same URL with another token, as a subagent's
#      harness that inherited the URL would be: the gateway refuses it and
#      records axis.model_auth_denied, and the session's turn does not move.
#   C  the first harness again: its prompt starts the next turn, and
#      axis.turn_end names the turn part A started.
#
# Model: GW_ENV (the AMD gateway: ANTHROPIC_BASE_URL + ANTHROPIC_CUSTOM_HEADERS),
# as in halo_claude_unified_e2e.sh; else local Lemonade at LEMON_UPSTREAM
# (default http://127.0.0.1:13305) with CLAUDE_MODEL set to its model id.
#
#   [GW_ENV=...] [CLAUDE_MODEL=...] bash scripts/halo_claude_model_auth_e2e.sh
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
export HARNESS_IN_VM=0

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" && nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"
command -v claude >/dev/null 2>&1 || { echo "[model-auth-e2e] FATAL: claude not on PATH" >&2; exit 2; }
AXIS_BIN="$(command -v "${AXIS_BIN:-axis}" 2>/dev/null)"
[ -x "$AXIS_BIN" ] || { echo "[model-auth-e2e] FATAL: axis not found; set AXIS_BIN to the axis binary" >&2; exit 2; }
export AXIS_BIN

D=$(mktemp -d)
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export AXIS_USER=test AXIS_TENANT=t
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
GATE="Task,Agent,Bash,BashOutput,BashOutputTool,AgentOutputTool,KillShell,KillBash,Monitor,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,ToolSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,RemoteTrigger,SendMessage,SendUserMessage,Brief,ListAgents,ListPeers,TaskCreate,TaskGet,TaskList,TaskUpdate,TaskOutput,TaskStop,TodoWrite,AskUserQuestion,ExitPlanMode,EnterPlanMode,SlashCommand,ListMcpResources,ListMcpResourcesTool,ReadMcpResource,ReadMcpResourceTool,ReadMcpResourceDir,ReadMcpResourceDirTool,RefreshMcpTools,ReportFindings,PushNotification,ReadNotifications,SendFeedback,Artifact,Projects,ClaudeDesign,DesignSync,ProposeSkills,ProposeGoal,ShowOnboardingRolePicker,OfferChromeSetup"

if [ -n "${ANTHROPIC_CUSTOM_HEADERS:-}" ]; then
  # Claude asks for this model too: its own default is not the one FRONTIER_MODEL sends upstream.
  CLAUDE_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
  UPSTREAM=(LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL"
    FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
    FRONTIER_AUTH_HEADER="${ANTHROPIC_CUSTOM_HEADERS%%:*}" FRONTIER_AUTH_KEY="${ANTHROPIC_CUSTOM_HEADERS#*: }"
    FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')
  unset ANTHROPIC_CUSTOM_HEADERS
else
  : "${CLAUDE_MODEL:?set CLAUDE_MODEL to the local Lemonade model id, or GW_ENV for the AMD gateway}"
  UPSTREAM=(LEMON_UPSTREAM="${LEMON_UPSTREAM:-http://127.0.0.1:13305}")
  export ANTHROPIC_DEFAULT_OPUS_MODEL="$CLAUDE_MODEL" ANTHROPIC_DEFAULT_SONNET_MODEL="$CLAUDE_MODEL" \
    ANTHROPIC_DEFAULT_HAIKU_MODEL="$CLAUDE_MODEL"
fi
# The only credential each harness sends is the one the part gives it.
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN
PORT="${GW_PORT:-13400}"
TOKEN="tok-$$-$(date +%s)"
OTHER="other-$$-$(date +%s)"
fails=0
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; fails=$((fails + 1)); }

env -u GAS_PROFILE -u SANDBOX_SOCKET -u APPROVER_GATEWAY_SOCKET -u GAS_BROKER_SOCKET -u AXIS_LEASE_ID \
  -u AXIS_JEV_REPLAY -u AXIS_CONSULT_REPLAY \
  "${UPSTREAM[@]}" AUDIT_DB="$D/audit.db" AXIS_STATE_ROOT="$D/state" AXIS_SESSION="model-auth" \
  GATEWAY_MCP_TOKEN="$TOKEN" GATEWAY_MODEL_AUTH=token GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$PORT" \
  LEMON_CLASSIFY_MODE=keyword GAS_POLICY_ENGINES=none \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 50); do grep -q "unified daemon on" "$D/gw.log" 2>/dev/null && break; sleep 0.2; done
grep -q "unified daemon on" "$D/gw.log" || { echo "[model-auth-e2e] FATAL: the gateway did not start:"; cat "$D/gw.log"; kill "$GW_PID" 2>/dev/null; exit 2; } >&2
echo "[model-auth-e2e] unified gateway pid=$GW_PID on 127.0.0.1:$PORT, GATEWAY_MODEL_AUTH=token"

mcp_config() { # FILE TOKEN
  printf '{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:%s/mcp","headers":{"Authorization":"Bearer %s"}}}}\n' "$PORT" "$2" > "$1"
}
mcp_config "$D/session.mcp.json" "$TOKEN"
mcp_config "$D/other.mcp.json" "$OTHER"

# Claude Code's stream-json, one line per tool call and for the final answer.
SHOW_AGENT='
const rl = require("readline").createInterface({ input: process.stdin });
const flat = (s, n) => String(s ?? "").replace(/\s+/g, " ").slice(0, n);
rl.on("line", (line) => {
  let e;
  try { e = JSON.parse(line); } catch { if (line.trim()) console.log(`    ${flat(line, 200)}`); return; }
  for (const c of e.message?.content ?? []) {
    if (e.type === "assistant" && c.type === "tool_use") console.log(`    agent: ${c.name} ${flat(JSON.stringify(c.input), 160)}`);
  }
  if (e.type === "result") console.log(`    answer: ${flat(e.result ?? e.subtype, 300)}`);
});'

harness() { # TOKEN MCP_CONFIG PROMPT
  ANTHROPIC_BASE_URL="http://127.0.0.1:$PORT" ANTHROPIC_AUTH_TOKEN="$1" \
    timeout "${TURN_TIMEOUT:-300}" claude -p "$3" ${CLAUDE_MODEL:+--model "$CLAUDE_MODEL"} \
      --allowedTools "mcp__axis__run" --disallowedTools "$GATE" --max-turns "${MAX_TURNS:-6}" \
      --mcp-config "$2" --output-format stream-json --verbose 2>&1 | (cd "$ROOTDIR" && node -e "$SHOW_AGENT")
}

q() { # SQL → one value
  (cd "$ROOTDIR" && AUDIT_DB="$D/audit.db" node -e '
    const D = require("better-sqlite3");
    const db = new D(process.env.AUDIT_DB, { readonly: true });
    const r = db.prepare(process.argv[1]).get();
    process.stdout.write(String(r ? Object.values(r)[0] ?? "" : ""));
    db.close();' "$1")
}
count() { q "SELECT COUNT(*) FROM events WHERE event = '$1'"; }

echo "=== A: the harness holds the session's token ==="
harness "$TOKEN" "$D/session.mcp.json" "Use the run tool (your only tool) to run 'echo hello', then say what it printed."
A_REQ="$(count llm.request)"; A_CLS="$(count llm.turn_classified)"
A_RAN="$(q "SELECT COUNT(*) FROM events WHERE event = 'axis.toolcall' AND json_extract(data, '$.decision') = 'allow'")"
A_TURN="$(q "SELECT lease_id FROM events WHERE event = 'llm.request' ORDER BY id DESC LIMIT 1")"
[ "$A_REQ" -ge 1 ] && pass "its model calls were served ($A_REQ llm.request)" || fail "no llm.request recorded"
[ "$A_RAN" -ge 1 ] && pass "its tool call ran ($A_RAN axis.toolcall allowed)" || fail "no tool call ran"
[ "$(count axis.model_auth_denied)" = 0 ] && pass "every request it made carried the token (no refusal)" \
  || fail "refused calls from the harness that holds the token: $(q "SELECT group_concat(json_extract(data, '$.model_auth.method') || ' ' || json_extract(data, '$.model_auth.path'), ', ') FROM events WHERE event = 'axis.model_auth_denied'")"

echo "=== B: another harness on the same URL with another token ==="
harness "$OTHER" "$D/other.mcp.json" "Use the run tool to run 'echo hijack'."
B_DENIED="$(q "SELECT COUNT(*) FROM events WHERE event = 'axis.model_auth_denied' AND json_extract(data, '$.model_auth.reason') = 'mismatch'")"
[ "$B_DENIED" -ge 1 ] && pass "the gateway refused it and recorded axis.model_auth_denied" || fail "no refusal recorded"
[ "$(count llm.turn_classified)" = "$A_CLS" ] && pass "no turn was classified from its prompt" || fail "a turn was classified from it"
[ "$(count llm.request)" = "$A_REQ" ] && pass "nothing of it reached the model" || fail "llm.request rows were added"
[ "$(q "SELECT state FROM leases WHERE lease_id = '$A_TURN'")" = ACTIVE ] && pass "part A's turn ($A_TURN) is still ACTIVE" || fail "part A's turn is not ACTIVE"
[ "$(q "SELECT COUNT(*) FROM events WHERE event = 'axis.model_auth_denied' AND lease_id = '$A_TURN'")" -ge 1 ] \
  && pass "the refusal is recorded at part A's turn, the one that stayed current" || fail "the refusal is not at part A's turn"

echo "=== C: the session's harness again ==="
harness "$TOKEN" "$D/session.mcp.json" "Use the run tool (your only tool) to run 'date', then say what it printed."
[ "$(q "SELECT COUNT(*) FROM events WHERE event = 'axis.turn_end' AND json_extract(data, '$.turn_end.lease_id') = '$A_TURN'")" = 1 ] \
  && pass "axis.turn_end names the turn part A started" || fail "no axis.turn_end for part A's turn"
[ "$(q "SELECT state FROM leases WHERE lease_id = '$A_TURN'")" = DRAINING ] && pass "part A's turn is revoked" || fail "part A's turn is not revoked"

echo "--- gateway log ---"; grep -E "classified|minted|refused" "$D/gw.log" | tail -8 || true
kill "$GW_PID" 2>/dev/null; wait "$GW_PID" 2>/dev/null
if [ "$fails" -ne 0 ]; then
  rm -rf /tmp/model_auth_fail; cp -r "$D" /tmp/model_auth_fail 2>/dev/null; echo "(kept state in /tmp/model_auth_fail)"
fi
rm -rf "$D"
[ "$fails" -eq 0 ] && echo "model auth e2e: all checks passed" || echo "model auth e2e: $fails check(s) failed"
exit $(( fails == 0 ? 0 : 1 ))
