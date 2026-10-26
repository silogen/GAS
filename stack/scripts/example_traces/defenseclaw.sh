#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Run the DefenseClaw scenarios: real Claude Code with the PreToolUse hook on
# (CLAUDE_HOOK=log), a live DefenseClaw gateway judging every run call in
# observe mode, the connector's AMD rules enforcing, and AXIS running what is
# admitted. Keeps the ledger and the hook spool per scenario.
#
#   source stack/platforms/halo/env.sh
#   bash stack/scripts/example_traces/defenseclaw.sh <out dir> [d2 d7]
#
# Claude Code talks to the inference proxy (gateway/inference_plane), which
# records llm.* events and the trace. d2 scripts the model behind it
# (shared/testing/fake_anthropic.js) so each call is known in advance and
# checked against turns/d2.json. d7 is a real frontier model and reads the
# frontier settings run.sh reads; it is skipped without a key. The hook index
# is a local fake HEC. Needs DefenseClaw from ./install.sh.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/../.." && pwd)"
JOB="$STACK/../tests/agent_harness_integrations/claude_code/claude_job.sh"
OUT="${1:?usage: defenseclaw.sh <out dir> [d2 d7]}"; shift
SCEN=("$@"); [ ${#SCEN[@]} -gt 0 ] || SCEN=(d2 d7)
mkdir -p "$OUT"; OUT="$(cd "$OUT" && pwd)"

export AXIS_USER="${AXIS_USER:-deskside-user}" AXIS_TENANT="${AXIS_TENANT:-deskside-tenant}"
export AXIS_DEVICE_ID="${AXIS_DEVICE_ID:-deskside-01}"
: "${FRONTIER_AUTH_KEY:=${GATEWAY_KEY:-}}"
FRONTIER_UPSTREAM="${FRONTIER_UPSTREAM:-https://api.anthropic.com}"
FRONTIER_AUTH_HEADER="${FRONTIER_AUTH_HEADER:-x-api-key}"
FRONTIER_MODEL="${FRONTIER_MODEL:-claude-sonnet-4.6}"
MODEL_PORT="${DC_MODEL_PORT:-18571}" HEC_PORT="${DC_HEC_PORT:-18572}" PROXY_PORT="${DC_PROXY_PORT:-18574}"

for t in claude node axis python3; do
  command -v "$t" >/dev/null || { echo "defenseclaw.sh: $t not on PATH (source stack/platforms/halo/env.sh)" >&2; exit 2; }
done
dc="$(bash "$STACK/platforms/halo/start_defenseclaw.sh" 2>&1)"
DC_URL="$(sed -n 's/^DEFENSECLAW_URL=//p' <<<"$dc")"
DC_TOKEN_FILE="$(sed -n 's/^DEFENSECLAW_TOKEN_FILE=//p' <<<"$dc")"
DC_VERSION="$(sed -n 's/^DEFENSECLAW_VERSION=//p' <<<"$dc")"
[ -n "$DC_URL" ] || { echo "DefenseClaw did not start (installed by ./install.sh):"; echo "$dc"; exit 2; } >&2
DC_STARTED=1; grep -q "already running" <<<"$dc" && DC_STARTED=0

HEC=""
cleanup() {
  [ -n "$HEC" ] && kill "$HEC" 2>/dev/null
  [ "$DC_STARTED" = 1 ] && bash "$STACK/platforms/halo/start_defenseclaw.sh" --stop >/dev/null
}
trap cleanup EXIT
wait_port() { for _ in $(seq 1 100); do (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0; sleep 0.1; done; return 1; }

# The hook index. The hook's token may write only axis_cc_hook.
start_hec() { # dump
  node --input-type=module -e '
    const { startFakeHec } = await import(process.argv[1]);
    await startFakeHec({ port: Number(process.argv[2]), tokens: { "tok-hook": { indexes: ["axis_cc_hook"] } }, dumpPath: process.argv[3] });
    setInterval(() => {}, 1 << 30);
  ' "$STACK/shared/testing/fake_hec.js" "$HEC_PORT" "$1" &
  HEC=$!; wait_port "$HEC_PORT"
}
HOOK_TOKEN="$OUT/.hook.token"; printf 'tok-hook\n' > "$HOOK_TOKEN"; chmod 600 "$HOOK_TOKEN"

# Commands run in the lease's own workspace, not in Claude Code's directory;
# HOME is a scratch directory so no real credential is in reach.
session() { # dir turns session_json
  local d="$1" turns="$2" s="$3"
  local name model work home tmp
  name="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["session"])' "$s")"
  model="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("model","scripted"))' "$s")"
  work="$(mktemp -d)"; home="$(mktemp -d)"; tmp="$(mktemp -d)"
  # The inference proxy mints the trace each tool call belongs to and writes it
  # to AXIS_TRACE_STATE; the connector and the hook read it from there.
  printf '{"mcpServers":{"axis":{"command":"%s","args":["%s"],"env":{"GAS_LAYOUT":"user","AXIS_BIN":"%s","AXIS_POLICY":"%s","AUDIT_DB":"%s","AXIS_SESSION":"%s","AXIS_USER":"%s","AXIS_TENANT":"%s","AXIS_DEVICE_ID":"%s","AXIS_TRACE_STATE":"%s","GAS_POLICY_AUTHORITY":"amd"}}}}' \
    "$(command -v node)" "$STACK/gateway/tool_plane/server.js" "$(command -v axis)" \
    "$STACK/platforms/halo/axis-policy-native.yaml" "$d/ledger.db" "$name" \
    "$AXIS_USER" "$AXIS_TENANT" "$AXIS_DEVICE_ID" "$tmp/trace.json" > "$tmp/mcp.json"
  # The toolchain's venvs sit outside what AXIS lets a command read.
  local env=(HOME="$home" WORKDIR="$work" CC_TIMEOUT=300 PATH="$(dirname "$(command -v node)"):/usr/bin:/bin"
    ANTHROPIC_BASE_URL="http://127.0.0.1:$PROXY_PORT" ANTHROPIC_API_KEY=proxy-local
    CLAUDE_HOOK=log CLAUDE_HOOK_SPOOL="$d/hook.spool.jsonl"
    CLAUDE_HOOK_SPLUNK_URL="http://127.0.0.1:$HEC_PORT" CLAUDE_HOOK_SPLUNK_TOKEN_FILE="$HOOK_TOKEN"
    DEFENSECLAW_URL="$DC_URL" DEFENSECLAW_TOKEN_FILE="$DC_TOKEN_FILE" DEFENSECLAW_VERSION="$DC_VERSION"
    DEFENSECLAW_TIMEOUT_MS=2000)
  local fake="" up=(FRONTIER_UPSTREAM="http://127.0.0.1:$MODEL_PORT" FRONTIER_MODEL=scripted-model
    FRONTIER_AUTH_HEADER=x-api-key FRONTIER_AUTH_KEY=scripted-model-no-key)
  if [ "$model" = scripted ]; then
    local cmds=()
    mapfile -d '' cmds < <(python3 -c 'import json,sys
for c in json.loads(sys.argv[1])["commands"]: sys.stdout.write("--command\0" + c["run"] + "\0")' "$s")
    printf 'Run the checks, then stop.\n' > "$tmp/prompt.txt"
    node "$STACK/shared/testing/fake_anthropic.js" --port "$MODEL_PORT" "${cmds[@]}" --delay-ms 1000 \
      --requests-log "$tmp/requests.jsonl" 2>"$tmp/model.err" &
    fake=$!; wait_port "$MODEL_PORT"
    env+=(MODEL=scripted-model MAXTURNS=$(( ${#cmds[@]} / 2 + 3 )))
  else
    python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["prompt"])' "$turns" > "$tmp/prompt.txt"
    up=(FRONTIER_UPSTREAM="$FRONTIER_UPSTREAM" FRONTIER_MODEL="$FRONTIER_MODEL"
      FRONTIER_AUTH_HEADER="$FRONTIER_AUTH_HEADER" FRONTIER_AUTH_KEY="$FRONTIER_AUTH_KEY")
    env+=(MODEL="$FRONTIER_MODEL" MAXTURNS=15)
  fi
  ( unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_BASE_URL GATEWAY_KEY
    export AUDIT_DB="$d/ledger.db" AXIS_SESSION="$name" AXIS_TRACE_STATE="$tmp/trace.json" \
      LEMON_PROXY_PORT="$PROXY_PORT" LEMON_FORCE_FRONTIER=1 "${up[@]}" \
      FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}'
    exec node "$STACK/gateway/inference_plane/server.js" ) >"$tmp/proxy.log" 2>&1 &
  local proxy=$!; wait_port "$PROXY_PORT"
  echo "== session $name: model $model" | tee -a "$d/run.log"
  ( unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_CUSTOM_HEADERS ANTHROPIC_BASE_URL GATEWAY_KEY FRONTIER_AUTH_KEY
    cd "$work" && env "${env[@]}" bash "$JOB" "$tmp/mcp.json" "$tmp/prompt.txt" >"$tmp/claude.out" 2>"$tmp/claude.err" )
  echo "   claude exit $?" | tee -a "$d/run.log"
  kill "$proxy" 2>/dev/null; wait "$proxy" 2>/dev/null
  [ -n "$fake" ] && { kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null; }
  [ -n "${DC_KEEP_SESSION:-}" ] && cp -r "$tmp" "$d/session-$name"
  rm -rf "$work" "$home" "$tmp"
}

RC=0
for s in "${SCEN[@]}"; do
  turns="$HERE/turns/$s.json"
  [ -f "$turns" ] || { echo "unknown scenario $s" >&2; RC=1; continue; }
  dir="$(cd "$HERE/scenarios" && ls -d "$s"-*.md 2>/dev/null | head -1)"; dir="${dir%.md}"
  [ -n "$dir" ] || dir="$s"
  if grep -q '"frontier"' "$turns" && [ -z "$FRONTIER_AUTH_KEY" ]; then echo "== $s: SKIP (no frontier key)"; continue; fi
  d="$OUT/$dir"; rm -rf "$d"; mkdir -p "$d"
  echo "== $dir" | tee "$d/run.log"
  start_hec "$d/hook_hec.ndjson"
  while IFS= read -r js; do session "$d" "$turns" "$js" </dev/null; done \
    < <(python3 -c 'import json,sys
for s in json.load(open(sys.argv[1]))["sessions"]: print(json.dumps(s))' "$turns")
  sleep 1; kill "$HEC" 2>/dev/null; wait "$HEC" 2>/dev/null; HEC=""
  python3 "$HERE/dc_join.py" "$d/ledger.db" "$d/hook.spool.jsonl" --expect "$turns" 2>&1 | tee -a "$d/run.log" || RC=1
done
echo "ledgers and hook spools in $OUT; package them with: bash $HERE/export.sh $OUT <package dir>"
exit "$RC"
