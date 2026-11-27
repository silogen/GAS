#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# What Claude Code's context compaction sends through the unified gateway, and
# what the ledger makes of it. Real Claude Code, launched as claude_job.sh
# launches it (--bare, only mcp__axis__run), the unified gateway, host AXIS,
# and the scripted Anthropic API (shared/testing/fake_anthropic.js) as the
# gateway's upstream: no model, no key, no paid call. Once a request carries
# FULL_FROM messages the API reports a nearly full context (INPUT_TOKENS), so
# Claude Code compacts. The API logs each request's shape: message count, the
# last message's role and blocks, whether the run tool was offered, and the
# start of the first and last text. It has three commands, all used by job 1,
# so a compaction request is never answered with a call.
#   job 1  a new conversation runs the three commands; its context fills up
#   job 2  the conversation, resumed, is sent /compact
#   job 3  the conversation, resumed, is asked for one more step
# Then it prints the compactions Claude Code reported (compact_boundary in its
# stream-json), the gateway's turn lines, and scripts/lineage_report.mjs on the
# ledger and the API's log: the turns opened, where the message count dropped,
# and whether every tool_use id the API handed out reached axis.toolcall and
# llm.ingress. It reports what it finds; it fails only when it cannot run.
#
#   AXIS_BIN=<axis> [INPUT_TOKENS=195000] [FULL_FROM=5] [CLAUDE_MODEL=claude-sonnet-4.6] \
#     [KEEP=1] bash scripts/halo_claude_compaction_probe.sh
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; [ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" && nvm use 22 >/dev/null 2>&1
command -v claude >/dev/null 2>&1 || { echo "[compaction-probe] FATAL: claude not on PATH" >&2; exit 2; }
AXIS_BIN="$(command -v "${AXIS_BIN:-axis}" 2>/dev/null)"
[ -x "$AXIS_BIN" ] || { echo "[compaction-probe] FATAL: axis not found; set AXIS_BIN to the axis binary" >&2; exit 2; }
export AXIS_BIN
# shellcheck source=tool_gating.env.sh
source "$HERE/tool_gating.env.sh"

D="$(mktemp -d "${TMPDIR:-/tmp}/compaction-probe.XXXXXX")"
INPUT_TOKENS="${INPUT_TOKENS:-195000}"
FULL_FROM="${FULL_FROM:-5}"
CLAUDE_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
API_PORT="${API_PORT:-18562}"
DC_PORT="${DC_PORT:-18563}"
PORT="${GW_PORT:-13402}"
TURN_TIMEOUT="${TURN_TIMEOUT:-180}"
CONVERSATION="$(node -e 'process.stdout.write(require("crypto").randomUUID())')"
API_PID=
DC_PID=
GW_PID=

stop_pid() { [ -n "$1" ] && kill "$1" 2>/dev/null && wait "$1" 2>/dev/null; }
cleanup() {
  stop_pid "$GW_PID"
  stop_pid "$API_PID"
  stop_pid "$DC_PID"
  if [ "${KEEP:-}" = 1 ]; then echo "(kept $D)"; else rm -rf "$D"; fi
}
trap cleanup EXIT
mkdir -p "$D/work" "$D/state" "$D/claude"
touch "$D/requests.jsonl"

node "$ROOTDIR/shared/testing/fake_anthropic.js" --port "$API_PORT" \
  --requests-log "$D/requests.jsonl" --log-shape \
  --input-tokens "$INPUT_TOKENS" --input-tokens-from "$FULL_FROM" \
  --command "echo step-1" --command "echo step-2" --command "echo step-3" 2> "$D/api.log" &
API_PID=$!
for _ in $(seq 1 50); do grep -q listening "$D/api.log" 2>/dev/null && break; sleep 0.1; done
grep -q listening "$D/api.log" || { echo "[compaction-probe] FATAL: the scripted API did not start: $(cat "$D/api.log")" >&2; exit 2; }

# A stand-in DefenseClaw that reads each tool result, with a marker nothing holds:
# the gateway does not start ingress with nothing to read the results.
printf 'tok' > "$D/dc-token"
node "$ROOTDIR/shared/testing/fake_defenseclaw_marker.js" --port "$DC_PORT" --marker "NEVER-$$-IN-A-RESULT" 2> "$D/dc.log" &
DC_PID=$!
for _ in $(seq 1 50); do grep -q listening "$D/dc.log" 2>/dev/null && break; sleep 0.1; done
grep -q listening "$D/dc.log" || { echo "[compaction-probe] FATAL: the stand-in DefenseClaw did not start: $(cat "$D/dc.log")" >&2; exit 2; }

# Settings a sourced env.sh may leave behind would change what is tested.
TOKEN="tok-compaction-$$-$(date +%s)"
env -u GAS_PROFILE -u SANDBOX_SOCKET -u APPROVER_GATEWAY_SOCKET -u AXIS_LEASE_ID -u AXIS_JEV_REPLAY \
  -u AXIS_CONSULT_REPLAY -u GAS_BROKER_SOCKET \
  LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="http://127.0.0.1:$API_PORT" FRONTIER_MODEL="$CLAUDE_MODEL" \
  FRONTIER_AUTH_HEADER=x-api-key FRONTIER_AUTH_KEY=probe FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
  AUDIT_DB="$D/audit.db" AXIS_STATE_ROOT="$D/state" AXIS_SESSION=compaction-probe AXIS_USER=probe AXIS_TENANT=t \
  AXIS_POLICY_DIR="$ROOTDIR/platforms/halo" AXIS_POLICY="$ROOTDIR/platforms/halo/axis-policy-readonly.yaml" \
  AXIS_CATALOG="$ROOTDIR/catalog/deskside.catalog.json" \
  GATEWAY_MCP_TOKEN="$TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$PORT" \
  LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword GATEWAY_APPROVER=ops \
  GAS_POLICY_ENGINES=amd GAS_INGRESS=on DEFENSECLAW_CONSULT=enforce \
  DEFENSECLAW_URL="http://127.0.0.1:$DC_PORT" DEFENSECLAW_TOKEN_FILE="$D/dc-token" \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 30); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 0.5; done
(exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null || { echo "[compaction-probe] FATAL: the gateway did not start:"; tail -20 "$D/gw.log"; exit 2; } >&2

cat > "$D/mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:$PORT/mcp","headers":{"Authorization":"Bearer $TOKEN"}}}}
JSON
echo '{"apiKeyHelper":""}' > "$D/settings.json"

# Claude Code as claude_job.sh starts it, in a config directory of its own that
# keeps the conversation for --resume. --bare reads ANTHROPIC_API_KEY only.
export ANTHROPIC_BASE_URL="http://127.0.0.1:$PORT" ANTHROPIC_AUTH_TOKEN=probe ANTHROPIC_API_KEY=sk-ant-probe
export ANTHROPIC_MODEL="$CLAUDE_MODEL" ANTHROPIC_SMALL_FAST_MODEL="$CLAUDE_MODEL" ANTHROPIC_DEFAULT_OPUS_MODEL="$CLAUDE_MODEL" \
  ANTHROPIC_DEFAULT_SONNET_MODEL="$CLAUDE_MODEL" ANTHROPIC_DEFAULT_HAIKU_MODEL="$CLAUDE_MODEL"
export CLAUDE_CONFIG_DIR="$D/claude"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
unset ANTHROPIC_CUSTOM_HEADERS CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX
cd "$D/work" || exit 2
axis_isolation_flags

job() { # NAME PROMPT --session-id|--resume
  local before rc
  before="$(wc -l < "$D/requests.jsonl")"
  timeout "$TURN_TIMEOUT" claude -p "$2" "${AXIS_ISOLATION[@]}" "$3" "$CONVERSATION" \
    --settings "$D/settings.json" --mcp-config "$D/mcp.json" \
    --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
    --max-turns "${MAX_TURNS:-8}" --output-format stream-json --verbose > "$D/$1.jsonl" 2> "$D/$1.err"
  rc=$?
  echo "  $1: claude exit $rc, $(( $(wc -l < "$D/requests.jsonl") - before )) request(s) reached the API"
  [ "$rc" = 0 ] || tail -3 "$D/$1.err" | sed 's/^/    claude: /'
}

echo "[compaction-probe] $(claude --version 2>/dev/null | head -1), INPUT_TOKENS=$INPUT_TOKENS from $FULL_FROM messages, conversation $CONVERSATION"
job job1 "Run the tests for this repo in three steps: use the run tool, your only shell, once per step." --session-id
job job2 "/compact" --resume
job job3 "Run the tests once more with the run tool." --resume

stop_pid "$GW_PID"; GW_PID=
stop_pid "$API_PID"; API_PID=

echo
echo "== compactions Claude Code reported"
for j in job1 job2 job3; do
  node -e '
    const lines = require("fs").readFileSync(process.argv[1], "utf8").split("\n");
    const out = [];
    for (const line of lines) {
      let e;
      try { e = JSON.parse(line); } catch { continue; }
      if (e.type === "system" && e.subtype === "compact_boundary") {
        const m = e.compact_metadata ?? {};
        out.push(`compact_boundary trigger=${m.trigger ?? "?"} pre_tokens=${m.pre_tokens ?? "?"}`);
      }
      if (e.type === "result") out.push(`result ${e.subtype ?? "?"} turns=${e.num_turns ?? "?"} is_error=${e.is_error ?? "?"}`);
    }
    console.log(`  ${process.argv[2]}: ${out.length ? out.join("; ") : "no stream-json events"}`);
  ' "$D/$j.jsonl" "$j"
done

echo
echo "== the gateway's turn lines"
grep -E "classified|minted|held" "$D/gw.log" | sed 's/^/  /' | tail -20

echo
node "$HERE/lineage_report.mjs" --requests "$D/requests.jsonl" "$D/audit.db"
