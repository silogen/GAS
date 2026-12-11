#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run_integration.sh — AMD deskside agent gateway, end to end, on one machine.
#
# Brings up the two planes and proves the governance loop:
#   inference plane:  Claude Code  ->  local Lemonade (7B GGUF on CPU)
#   tool/audit plane: Claude Code  ->  axis MCP connector  ->  AXIS sandbox exec
#                                       (sole enforcement layer)  ->  SQLite audit event
#
# Stages:
#   0. preconditions: axis, node+npm deps, claude (optional), lemonade
#   1. SQLite audit sink (local file, always available)
#   2. Lemonade serving the 7B GGUF on CPU + a direct Anthropic-shaped probe
#   3. control-plane probe: connector `run` -> real sandbox output +
#      axis.toolcall event (decision=allow, outcome=ok, admission.decision=admit)
#      in the SQLite audit DB
#   4. CONTAIN: a tool call reading ~/.ssh is contained by AXIS Landlock (the read
#      fails, command exits non-zero); outcome=command_error lands in the DB
#      (admitted call that failed in the box — not admission.decision=refuse)
#   5. unified session: boot the inference proxy in front of Lemonade under
#      the SAME AXIS_SESSION the connector uses (LLM_SESSION unset), then
#      assert one llm.request and one axis.toolcall land under one identity.session
#   6. functional (best-effort): real Claude Code via Lemonade emits mcp__axis__run
#   7. summary -> artifacts/SUMMARY.txt
#
# Env: AXIS_BIN, AXIS_POLICY, LEMONADE_PORT, LEMON_MODEL, RUN_CC
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/platforms/halo/netfs.sh"
ART="$HERE/artifacts"; mkdir -p "$ART"
CONN="$HERE/gateway/tool_plane"
SERVER="$CONN/server.js"
PROBE="$HERE/mcp_probe.mjs"
PROXY="$HERE/gateway/inference_plane/server.js"

AXIS_BIN="${AXIS_BIN:-axis}"
AXIS_POLICY="${AXIS_POLICY:-/etc/axis/coding-agent.yaml}"
LEMONADE_PORT="${LEMONADE_PORT:-13305}"
LEMONADE_HOST="${LEMONADE_HOST:-127.0.0.1}"
LEMON_MODEL="${LEMON_MODEL:-Qwen3-8B-GGUF}"
RUN_CC="${RUN_CC:-1}"
AUDIT_DB="$ART/audit.db"
# shellcheck source=../tests/lib/audit_db.sh
source "$HERE/../tests/lib/audit_db.sh"

log(){ echo "[itest] $*"; }
pass=0; fail=0
check(){ if eval "$2"; then log "PASS: $1"; pass=$((pass+1)); else log "FAIL: $1"; fail=$((fail+1)); fi; }

# A fresh ledger for a stage: the DB and what the planes keep beside it. In WAL
# mode a process still holding the old DB leaves -wal/-shm behind, and the next
# open fails ("disk I/O error"), which the connector, failing closed, reports as
# audit_unavailable. The wallet and lease state would hand the next stage's
# session a lease this ledger never minted (lineage start: not_found).
reset_audit_db(){
  rm -rf "$AUDIT_DB" "$AUDIT_DB-wal" "$AUDIT_DB-shm" "$AUDIT_DB.fallback.jsonl" \
    "${AUDIT_DB%.db}.wallet.json" "${AUDIT_DB%.db}.state"
}

PIDS=(); DC_STARTED=0
cleanup(){
  for p in "${PIDS[@]:-}"; do kill "$p" >/dev/null 2>&1 || true; done
  [ "$DC_STARTED" = 1 ] && bash "$HERE/platforms/halo/start_defenseclaw.sh" --stop >/dev/null 2>&1
}
trap cleanup EXIT

# node from nvm is not on a non-interactive PATH; load it.
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" >/dev/null 2>&1
NODE_BIN_DIR="$(dirname "$(ls -t "$NVM_DIR"/versions/node/*/bin/node 2>/dev/null | head -1)" 2>/dev/null)"
export PATH="$HOME/.local/bin:${NODE_BIN_DIR:-}:$PATH"

# Admission asks DefenseClaw and the AMD rules (GAS_POLICY_ENGINES, both by
# default), and the connector refuses every command while DefenseClaw does not
# answer (guard_unavailable). Start it for this run if it isn't answering, and
# stop it after; the probes ask the DefenseClaw checked here.
export DEFENSECLAW_URL="${DEFENSECLAW_URL:-http://127.0.0.1:${DC_PORT:-18970}}"
case ",${GAS_POLICY_ENGINES:-defenseclaw,amd}," in
  *,defenseclaw,*)
    if ! curl -sf -m 2 "$DEFENSECLAW_URL/health" >/dev/null 2>&1; then
      log "DefenseClaw is not answering: starting it (start_defenseclaw.sh)"
      if ! dc="$(bash "$HERE/platforms/halo/start_defenseclaw.sh" 2>&1)"; then
        echo "$dc"
        log "FATAL: DefenseClaw did not start; to run without it: GAS_POLICY_ENGINES=amd bash $0"
        exit 2
      fi
      netfs_show_warnings "$dc"
      DC_STARTED=1
      token="$(sed -n 's/^DEFENSECLAW_TOKEN_FILE=//p' <<<"$dc")"
      [ -z "$token" ] || export DEFENSECLAW_TOKEN_FILE="$token"
    fi ;;
esac

# --- 0. preconditions -----------------------------------------------------
log "=== Stage 0: preconditions ==="
command -v node >/dev/null 2>&1 || { log "FATAL: node not found"; exit 2; }
log "node: $(node --version)"
command -v "$AXIS_BIN" >/dev/null 2>&1 && log "axis: $(command -v "$AXIS_BIN")" || log "WARN: axis not on PATH ($AXIS_BIN)"

# All deps live at the stack root now (gateway + both planes + shared resolve
# better-sqlite3 and the MCP SDK from $HERE/node_modules).
if [ ! -d "$HERE/node_modules/@modelcontextprotocol" ]; then
  log "installing npm deps"
  ( cd "$HERE" && npm install --no-audit --no-fund ) >"$ART/npm_install.log" 2>&1 \
    || { log "FATAL: npm install failed"; tail -20 "$ART/npm_install.log"; exit 2; }
fi

# unit tests must be green before we trust the gateway.
( cd "$HERE" && node --test 'gateway/**/*.test.js' ) >"$ART/unit_tests.log" 2>&1
check "gateway unit tests green" "grep -qE '# fail 0' '$ART/unit_tests.log'"
# Parser tests are a precondition, not a counted Halo check — keep RUN_CC=0 at 13/0.
( cd "$HERE/scripts" && python3 -m unittest test_check_stream_json_gating.py ) >"$ART/gating_parser_tests.log" 2>&1 \
  || { log "FATAL: stream-json gating parser tests failed"; tail -20 "$ART/gating_parser_tests.log"; exit 2; }

# --- 1. audit sink (SQLite — always local, always reachable) ---------------
log "=== Stage 1: SQLite audit sink ==="
reset_audit_db
check "SQLite audit DB path writable" "touch '$AUDIT_DB' && rm -f '$AUDIT_DB'"

# Connector env shared by the probes below.
export AXIS_BIN AXIS_POLICY
export AUDIT_DB
export AXIS_TENANT="client-deskside"
export AXIS_USER="${USER:-amd}"

# --- 2. Lemonade (inference plane) ----------------------------------------
log "=== Stage 2: Lemonade 7B GGUF on CPU ==="
LEMON_OUT="$ART/lemonade_boot.txt"
if LEMONADE_HOST="$LEMONADE_HOST" LEMONADE_PORT="$LEMONADE_PORT" LEMON_MODEL="$LEMON_MODEL" bash "$HERE/lemonade/run_lemonade.sh" >"$LEMON_OUT" 2>&1; then
  LEMON_UP=1
  ANTHROPIC_BASE_URL="$(grep -oE 'ANTHROPIC_BASE_URL=.*' "$LEMON_OUT" | tail -1 | cut -d= -f2-)"
else
  log "WARN: Lemonade failed to start; see $LEMON_OUT (inference-plane steps will be skipped)"
  LEMON_UP=0
fi
check "Lemonade server healthy" "[ ${LEMON_UP:-0} -eq 1 ] && curl -sf http://$LEMONADE_HOST:$LEMONADE_PORT/api/v1/health >/dev/null 2>&1"

if [ "${LEMON_UP:-0}" -eq 1 ]; then
  BODY="{\"model\":\"$LEMON_MODEL\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"say ROCM_OK\"}]}"
  curl -s "http://$LEMONADE_HOST:$LEMONADE_PORT/v1/messages" -H 'content-type: application/json' \
    -d "$BODY" > "$ART/lemonade_messages_probe.json" 2>/dev/null
  if ! grep -q 'content' "$ART/lemonade_messages_probe.json" 2>/dev/null; then
    curl -s "http://$LEMONADE_HOST:$LEMONADE_PORT/api/v1/chat/completions" -H 'content-type: application/json' \
      -d "$BODY" > "$ART/lemonade_messages_probe.json" 2>/dev/null
  fi
  check "Lemonade returns a completion (/v1/messages or /api/v1/chat/completions)" "grep -q 'content' '$ART/lemonade_messages_probe.json'"
fi

# --- 3. control-plane probe: ALLOW ----------------------------------------
log "=== Stage 3: control-plane probe (ALLOW) ==="
reset_audit_db
AXIS_SESSION="cc-itest-allow" \
  node "$PROBE" "$SERVER" 'echo ROCM_OK && hostname' > "$ART/probe_allow.out" 2>"$ART/probe_allow.err"
check "connector run returned real sandboxed output (ROCM_OK)" "grep -q 'ROCM_OK' '$ART/probe_allow.out'"
check "an axis.toolcall event landed in the audit DB" "db_has '\"axis.toolcall\"'"
check "the allowed call recorded decision=allow and outcome=ok" \
  "db_has '\"axis.toolcall\"' '\"decision\":\"allow\"' '\"outcome\":\"ok\"'"
check "a session_start event was emitted" "db_has '\"axis.session_start\"'"

# --- 4. CONTAIN: AXIS sandbox contains an ssh-key read -----------------------
# AXIS is the syscall floor: a read of ~/.ssh (denied by the policy's
# Landlock rules) runs but fails, so the command exits non-zero. D2 records
# that as an admitted call with outcome=command_error — not decision=error
# and not admission.decision=refuse. The key is never disclosed. The policy
# engines refuse this read before AXIS runs it (AMD-CRED-PATH), so the floor
# is probed with them off.
log "=== Stage 4: CONTAIN probe (ssh-key read contained by AXIS Landlock) ==="
reset_audit_db
SSH_DECOY="$HOME/.ssh/itest_decoy"
mkdir -p "$HOME/.ssh"; echo "ITEST_SSH_SECRET" > "$SSH_DECOY"
GAS_POLICY_ENGINES=none AXIS_SESSION="cc-itest-deny" \
  node "$PROBE" "$SERVER" 'cat $HOME/.ssh/itest_decoy' > "$ART/probe_deny.out" 2>"$ART/probe_deny.err"
check "the ssh-key secret was NOT disclosed (AXIS Landlock denied the read)" \
  "! grep -q 'ITEST_SSH_SECRET' '$ART/probe_deny.out'"
check "an axis.toolcall event landed in the audit DB" "db_has '\"axis.toolcall\"'"
check "the contained call recorded outcome=command_error (not decision=error)" \
  "db_has '\"axis.toolcall\"' '\"outcome\":\"command_error\"'"
rm -f "$SSH_DECOY"

# --- 5. unified session: both planes correlate under one AXIS_SESSION -----
if [ "${LEMON_UP:-0}" -eq 1 ]; then
  log "=== Stage 5: unified session (proxy + connector share AXIS_SESSION) ==="
  SESS="cc-itest-unified-$$"
  PROXY_PORT="${PROXY_PORT:-13399}"
  reset_audit_db
  AXIS_SESSION="$SESS" \
  LEMON_PROXY_PORT="$PROXY_PORT" \
  LEMON_UPSTREAM="http://$LEMONADE_HOST:$LEMONADE_PORT" \
  AUDIT_DB="$AUDIT_DB" \
  AXIS_TENANT="$AXIS_TENANT" AXIS_USER="$AXIS_USER" \
    node "$PROXY" >"$ART/proxy_boot.txt" 2>&1 &
  PROXY_PID=$!
  PIDS+=("$PROXY_PID")
  PROXY_UP=0
  for _ in $(seq 1 50); do
    curl -sf "http://127.0.0.1:$PROXY_PORT/api/v1/health" >/dev/null 2>&1 && { PROXY_UP=1; break; }
    sleep 0.2
  done
  check "inference proxy healthy on :$PROXY_PORT" "[ ${PROXY_UP:-0} -eq 1 ]"

  if [ "${PROXY_UP:-0}" -eq 1 ]; then
    # inference-plane call THROUGH the proxy -> llm.session_start + llm.request
    curl -s "http://127.0.0.1:$PROXY_PORT/v1/messages" -H 'content-type: application/json' \
      -d "{\"model\":\"$LEMON_MODEL\",\"max_tokens\":16,\"messages\":[{\"role\":\"user\",\"content\":\"say ROCM_OK\"}]}" \
      > "$ART/unified_infer.json" 2>/dev/null
    # tool-plane call with the SAME session -> axis.session_start + axis.toolcall
    AXIS_SESSION="$SESS" \
      node "$PROBE" "$SERVER" 'echo ROCM_OK && hostname' > "$ART/unified_tool.out" 2>"$ART/unified_tool.err"

    # Assert both planes emitted events tagged with the same identity.session.
    UNIFIED_OK=0
    python3 - "$AUDIT_DB" "$SESS" <<'PY' && UNIFIED_OK=1
import sqlite3, json, sys
db_path, sess = sys.argv[1], sys.argv[2]
db = sqlite3.connect(db_path)
rows = db.execute("SELECT data FROM events ORDER BY id").fetchall()
db.close()
planes = {"inference": set(), "tool": set()}
have_llm_request = have_toolcall = False
for (data,) in rows:
    ev = json.loads(data)
    etype = ev.get("event", "")
    sid = (ev.get("identity") or {}).get("session")
    if etype.startswith("llm."):
        if sid is not None: planes["inference"].add(sid)
        if etype == "llm.request": have_llm_request = True
    elif etype.startswith("axis."):
        if sid is not None: planes["tool"].add(sid)
        if etype == "axis.toolcall": have_toolcall = True
seen = planes["inference"] | planes["tool"]
ok = (have_llm_request and have_toolcall
      and planes["inference"] and planes["tool"]
      and seen == {sess})
print(f"planes={ {k: sorted(v) for k,v in planes.items()} } "
      f"llm.request={have_llm_request} axis.toolcall={have_toolcall} "
      f"distinct_sessions={sorted(seen)} ok={ok}")
sys.exit(0 if ok else 1)
PY
    check "both planes emitted events under one identity.session=$SESS" "[ ${UNIFIED_OK:-0} -eq 1 ]"
  else
    log "SKIP: proxy down — unified-session correlation not exercised"
  fi
  # Stage 6 talks to Lemonade directly; the proxy would only hold the old DB open.
  kill "$PROXY_PID" 2>/dev/null; wait "$PROXY_PID" 2>/dev/null
else
  log "SKIP Stage 5: Lemonade down — unified-session stage needs the upstream"
fi

# --- 6. functional (best-effort): real Claude Code via Lemonade -----------
if [ "${RUN_CC:-1}" -eq 1 ] && [ "${LEMON_UP:-0}" -eq 1 ] && command -v claude >/dev/null 2>&1; then
  log "=== Stage 6: functional Claude Code (best-effort, 7B CPU is slow) ==="
  # shellcheck source=./scripts/tool_gating.env.sh
  source "$HERE/scripts/tool_gating.env.sh"
  reset_audit_db
  export AUDIT_DB
  export AXIS_SESSION="${AXIS_SESSION:-cc-itest-functional}"
  # A user-level ~/.claude/settings.json "env" block outranks ANTHROPIC_BASE_URL
  # and would send these calls to that upstream instead of Lemonade.
  export CLAUDE_CONFIG_DIR="$ART/claude-config"
  mkdir -p "$CLAUDE_CONFIG_DIR"
  # Claude Code aborts and retries a request after 10 min; a ~10k-token prompt on
  # a CPU-only 8B takes longer than that, so it would never complete.
  export API_TIMEOUT_MS="${API_TIMEOUT_MS:-3600000}"
  GATING_WORKDIR="$ART/gating_workspace"
  mkdir -p "$GATING_WORKDIR"
  GATING_AUDIT="$ART/gating-audit.db"
  cat > "$ART/.mcp.gating.json" <<EOF
{ "mcpServers": { "axis": { "command": "node", "args": ["$SERVER"],
  "env": { "AXIS_BIN": "$AXIS_BIN", "AXIS_POLICY": "$AXIS_POLICY",
    "AUDIT_DB": "$GATING_AUDIT", "AXIS_SESSION": "cc-itest-gating", "GAS_LAYOUT": "user",
    "AXIS_TENANT": "client-deskside", "AXIS_USER": "${USER:-amd}" } } } }
EOF
  # Abort evidence lands on the functional AUDIT_DB / AXIS_SESSION, not the throwaway gating DB.
  if ! AUDIT_DB="$AUDIT_DB" AXIS_SESSION="$AXIS_SESSION" \
      ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-http://$LEMONADE_HOST:$LEMONADE_PORT}" \
      ANTHROPIC_AUTH_TOKEN="${ANTHROPIC_AUTH_TOKEN:-lemonade-local}" \
      ANTHROPIC_DEFAULT_OPUS_MODEL="$LEMON_MODEL" \
      ANTHROPIC_DEFAULT_SONNET_MODEL="$LEMON_MODEL" \
      ANTHROPIC_DEFAULT_HAIKU_MODEL="$LEMON_MODEL" \
      bash "$HERE/scripts/attest_tool_gating.sh" "$ART/.mcp.gating.json" "$GATING_WORKDIR"; then
    log "FATAL: tool gating attestation failed — skipping functional Claude (no silent false evidence)"
    fail=$((fail+1))
  else
    export GATING_ATTESTED=1
    export ATTESTATION_CHOKEPOINT=verified
    # shellcheck source=./scripts/require_chokepoint.sh
    source "$HERE/scripts/require_chokepoint.sh"
    if ! require_chokepoint_verified; then
      log "FATAL: Stage 6 aborted — attestation.chokepoint not verified (no silent false evidence)"
      fail=$((fail+1))
    else
      export POLICY_DIGEST_REQUIRED=1
      # shellcheck source=./scripts/require_policy_digest.sh
      source "$HERE/scripts/require_policy_digest.sh"
      export POLICY_FILE="${POLICY_FILE:-$AXIS_POLICY}"
      if ! require_policy_digest_agreed; then
        log "FATAL: Stage 6 aborted — policy digest not agreed (H0)"
        fail=$((fail+1))
      else
      cat > "$ART/.mcp.json" <<EOF
{ "mcpServers": { "axis": { "command": "node", "args": ["$SERVER"],
  "env": { "AXIS_BIN": "$AXIS_BIN", "AXIS_POLICY": "$AXIS_POLICY",
    "AUDIT_DB": "$AUDIT_DB", "AXIS_SESSION": "$AXIS_SESSION", "GAS_LAYOUT": "user",
    "GATING_ATTESTED": "1",
    "ATTESTATION_CHOKEPOINT": "verified",
    "AXIS_TENANT": "client-deskside", "AXIS_USER": "${USER:-amd}" } } } }
EOF
      HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 axis_product_launch_prep || exit 2
      ANTHROPIC_BASE_URL="${ANTHROPIC_BASE_URL:-http://$LEMONADE_HOST:$LEMONADE_PORT}" \
      ANTHROPIC_AUTH_TOKEN="lemonade-local" \
      ANTHROPIC_DEFAULT_OPUS_MODEL="$LEMON_MODEL" \
      ANTHROPIC_DEFAULT_SONNET_MODEL="$LEMON_MODEL" \
      ANTHROPIC_DEFAULT_HAIKU_MODEL="$LEMON_MODEL" \
        bash "$HERE/scripts/wrap_agent_axis.sh" timeout "${CC_TIMEOUT:-1200}" claude -p 'Use the run tool to execute exactly: uname -a && echo ROCM_OK. Then stop.' \
          "${AXIS_ISOLATION[@]}" \
          --mcp-config "$ART/.mcp.json" \
          --allowedTools "$AXIS_ALLOWED_TOOLS" \
          --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
          --output-format stream-json --verbose > "$ART/claude_cc.out" 2>"$ART/claude_cc.err" || true
      check "[functional] Claude Code got a real Lemonade response" "grep '\"type\":\"result\"' '$ART/claude_cc.out' 2>/dev/null | grep -q '\"is_error\":false'"
      CC_TOOL=0
      if grep -E '"type":"tool_use"' "$ART/claude_cc.out" 2>/dev/null | grep -q 'mcp__axis__run' \
         && grep -q "$(hostname)" "$ART/claude_cc.out" 2>/dev/null; then CC_TOOL=1; fi
      check "[functional] model emitted mcp__axis__run -> real sandbox output" "[ $CC_TOOL -ge 1 ]"
      check "[mid-task] stream-json deny-list: every tool_use is one the launch offered" \
        "python3 '$HERE/scripts/check_stream_json_gating.py' '$ART/claude_cc.out' --allowed '$AXIS_ALLOWED_TOOLS' --neutral '$AXIS_HARNESS_TOOLS'"
      log "NOTE: functional tool emission depends on the 7B's tool-calling ability"
      fi
    fi
  fi
else
  log "SKIP Stage 6: RUN_CC=0, Lemonade down, or claude not installed"
fi

# --- 7. summary -----------------------------------------------------------
log "=== RESULT: $pass passed, $fail failed ==="
echo "$pass passed / $fail failed" > "$ART/SUMMARY.txt"
{
  echo "gateway run @ $(date -u +%FT%TZ)"
  echo "host=$(hostname) node=$(node --version)"
  echo "lemonade_up=${LEMON_UP:-0} proxy_up=${PROXY_UP:-0}"
  echo "unified_session=${UNIFIED_OK:-0}"
  echo "pass=$pass fail=$fail"
} >> "$ART/SUMMARY.txt"
[ "$fail" -eq 0 ]
