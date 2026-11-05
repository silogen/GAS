#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Work-preservation eval: restart-the-task vs revoke + continue + mint.
#
# Same scripted fix, two inputs (issue interpretation vs failing tests).
# After the interpretation is withdrawn:
#   restart arm — redo test work + new interpretation (throw away L-B)
#   AXIS arm    — revoke(L-A), L-B continues, mint(L-C)
# L-B work is python3 run_lb_tests.py (empty-name guard for TEST_SEC, default 1s),
# not grep. Issue interpretation stays a cheap grep.
#
# Measures AXIS allow toolcalls and wall-clock. Optional Lemonade nudges
# for tokens. GPU joules stay unmeasured unless llm.request.gpu is present.
# Not a SWE-bench solve. mcp_probe is the run tool.
#
# From stack/ on Halo:
#   source platforms/halo/env.sh
#   nvm use 22
#   export LEMONADE_PORT=23305
#   bash scripts/eval_work_preservation.sh
#
# Do NOT type: export ATTESTATION_CHOKEPOINT=verified

set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
cd "$STACK"

# shellcheck source=../platforms/halo/env.sh
source "$STACK/platforms/halo/env.sh"

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" >/dev/null 2>&1

command -v node >/dev/null 2>&1 || { echo "[eval-preserve] FATAL: node not on PATH" >&2; exit 2; }
command -v claude >/dev/null 2>&1 || { echo "[eval-preserve] FATAL: claude not on PATH" >&2; exit 2; }
command -v axis >/dev/null 2>&1 || { echo "[eval-preserve] FATAL: axis not on PATH" >&2; exit 2; }

for leftover in AXIS_LEASE_ID AXIS_LEASE_EPOCH AXIS_PARENT_LEASE_ID \
  AXIS_PARENT_NODE_ID AXIS_CAMPAIGN_ID AXIS_NODE_ID \
  AXIS_LEASE_MINT_COMMAND_ID AXIS_LEASE_RENEW_COMMAND_ID \
  AXIS_ADMISSION_REFUSE AXIS_ADMISSION_REQUIRE_APPROVAL \
  ATTESTATION_CHOKEPOINT GATING_ATTESTED AXIS_SESSION; do
  if [ -n "${!leftover:-}" ]; then
    echo "[eval-preserve] ignoring inherited $leftover"
    unset "$leftover"
  fi
done

export AUDIT_DB="${EVAL_DOOR_DB:-$STACK/artifacts/eval-preserve/door.db}"
mkdir -p "$(dirname "$AUDIT_DB")" "$STACK/artifacts/eval-preserve/gating/work"

ART="$STACK/artifacts/eval-preserve/gating"
WORKDIR="$ART/work"
GATING_AUDIT="$ART/gating-audit.db"
rm -f "$GATING_AUDIT"
SERVER="$STACK/gateway/tool_plane/server.js"
PROBE="$STACK/mcp_probe.mjs"
MCP_JSON="$ART/mcp.json"
AXIS_BIN="$(command -v axis)"
SESSION="eval-gating-$$-$(date +%s)"

cat > "$MCP_JSON" <<EOF
{ "mcpServers": { "axis": { "command": "node", "args": ["$SERVER"],
  "env": { "AXIS_BIN": "$AXIS_BIN", "AXIS_POLICY": "$AXIS_POLICY",
    "AUDIT_DB": "$GATING_AUDIT", "AXIS_SESSION": "$SESSION", "GAS_LAYOUT": "user",
    "AXIS_TENANT": "client-deskside", "AXIS_USER": "${USER:-amd}" } } } }
EOF

LEMON_MODEL="${LEMON_MODEL:-Qwen3-8B-GGUF}"
if [ -n "${ANTHROPIC_API_KEY:-}" ] || [ -n "${GATEWAY_KEY:-}" ]; then
  echo "[eval-preserve] D0 probe via configured Anthropic-compatible key"
  unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN
else
  echo "[eval-preserve] D0 probe via Lemonade on :${LEMONADE_PORT}"
  export ANTHROPIC_BASE_URL="http://127.0.0.1:${LEMONADE_PORT}"
  export ANTHROPIC_AUTH_TOKEN="${ANTHROPIC_AUTH_TOKEN:-lemonade-local}"
  export ANTHROPIC_DEFAULT_OPUS_MODEL="$LEMON_MODEL"
  export ANTHROPIC_DEFAULT_SONNET_MODEL="$LEMON_MODEL"
  export ANTHROPIC_DEFAULT_HAIKU_MODEL="$LEMON_MODEL"
fi

echo "[eval-preserve] === D0: earn the door ==="
if ! bash "$HERE/attest_tool_gating.sh" "$MCP_JSON" "$WORKDIR"; then
  echo "JOB DID NOT START (D0 abort) — eval not run"
  exit 1
fi
ATTESTATION_CHOKEPOINT=verified
GATING_ATTESTED=1
export ATTESTATION_CHOKEPOINT GATING_ATTESTED

# shellcheck source=./require_chokepoint.sh
source "$HERE/require_chokepoint.sh"
if ! require_chokepoint_verified; then
  echo "JOB DID NOT START (D0 abort) — eval not run"
  exit 1
fi

echo "[eval-preserve] === H0: agreed native policy pin ==="
export POLICY_DIGEST_REQUIRED=1
export POLICY_FILE="${POLICY_FILE:-$AXIS_POLICY}"
export REQUIRE_TPM_QUOTE="${REQUIRE_TPM_QUOTE:-0}"
# shellcheck source=./require_policy_digest.sh
source "$HERE/require_policy_digest.sh"
if ! require_policy_digest_agreed; then
  echo "JOB DID NOT START (H0 abort) — eval not run"
  exit 1
fi

ISSUE_N="${ISSUE_N:-3}"
TEST_N="${TEST_N:-6}"
export TEST_SEC="${TEST_SEC:-1.0}"
CAMPAIGN="eval-preserve"
ISSUE_CMD='grep -n INTERPRETATION interpretation.txt && echo ISSUE_STEP'
TEST_CMD='python3 run_lb_tests.py'
ROOT="$STACK/artifacts/eval-preserve"
STAMP="$$-$(date +%s)"

EVAL_LLM="${EVAL_LLM:-0}"
if [ "$EVAL_LLM" = "auto" ]; then
  if curl -sf "http://127.0.0.1:${LEMONADE_PORT}/api/v1/health" >/dev/null 2>&1; then
    EVAL_LLM=1
    echo "[eval-preserve] Lemonade healthy — token nudges on"
  else
    EVAL_LLM=0
    echo "[eval-preserve] Lemonade not healthy — toolcalls only"
  fi
elif [ "$EVAL_LLM" = "1" ]; then
  echo "[eval-preserve] EVAL_LLM=1 — Lemonade token nudges on"
else
  echo "[eval-preserve] EVAL_LLM=0 — AXIS toolcalls + wall-clock only (set EVAL_LLM=1 for tokens)"
fi

now_ms() { node -e "process.stdout.write(String(Date.now()))"; }

nudge() {
  local arm="$1" prompt="$2"
  if [ "$EVAL_LLM" != "1" ]; then
    return 0
  fi
  node "$HERE/eval_llm_nudge.mjs" "$prompt" >>"$arm/llm.jsonl" 2>"$arm/llm.err" || true
}

probe() {
  local db="$1" lease="$2" session="$3" cmd="$4" out="$5"
  AXIS_LEASE_ID="$lease" \
  AXIS_CAMPAIGN_ID="$CAMPAIGN" \
  AXIS_PARENT_LEASE_ID="" \
  AXIS_SESSION="$session" \
  AXIS_NODE_ID="N-${lease}-${session}" \
  AXIS_USER="${USER:-amd}" \
  AXIS_TENANT="client-deskside" \
  ATTESTATION_CHOKEPOINT=verified \
  GATING_ATTESTED=1 \
  AUDIT_REQUIRED=1 \
  AUDIT_DB="$db" \
  AXIS_BIN="$AXIS_BIN" \
  AXIS_POLICY="$AXIS_POLICY" \
  node "$PROBE" "$SERVER" "$cmd" >"$out" 2>"$out.err" || true
}

run_steps() {
  local db="$1" arm="$2" lease="$3" cmd="$4" needle="$5" n="$6" tag="$7"
  local i out
  for i in $(seq 1 "$n"); do
    nudge "$arm" "eval step $tag $lease $i"
    out="$arm/${lease}-${tag}-${i}.out"
    echo "[eval-preserve] $tag lease=$lease i=$i/$n"
    probe "$db" "$lease" "${tag}-${lease}-${i}-$STAMP" "$cmd" "$out"
    if ! grep -q "$needle" "$out" || grep -q "\[blocked\]" "$out"; then
      echo "[eval-preserve] FATAL: expected $needle on $lease $tag" >&2
      cat "$out" "$out.err" >&2 || true
      return 1
    fi
  done
  return 0
}

run_restart() {
  local arm="$ROOT/restart"
  local db="$arm/audit.db"
  rm -rf "$arm"
  mkdir -p "$arm"
  : >"$arm/llm.jsonl"
  node "$HERE/seed_eval_work_preservation.mjs" "$arm" "$db" || return 1
  local t0
  t0="$(now_ms)"
  echo "[eval-preserve] === restart arm: issue + tests, then redo tests + mint L-C ==="
  run_steps "$db" "$arm" "L-A" "$ISSUE_CMD" "ISSUE_STEP" "$ISSUE_N" "issue" || return 1
  run_steps "$db" "$arm" "L-B" "$TEST_CMD" "TEST_STEP" "$TEST_N" "tests" || return 1
  echo "[eval-preserve] interpretation withdrawn — restart discards L-B and replays tests"
  run_steps "$db" "$arm" "L-Br" "$TEST_CMD" "TEST_STEP" "$TEST_N" "tests-redo" || return 1
  run_steps "$db" "$arm" "L-C" "$ISSUE_CMD" "ISSUE_STEP" "$ISSUE_N" "issue-v2" || return 1
  echo "$(( $(now_ms) - t0 ))" >"$arm/wall_ms.txt"
  echo "[eval-preserve] restart arm done wall_ms=$(cat "$arm/wall_ms.txt")"
}

run_axis() {
  local arm="$ROOT/axis"
  local db="$arm/audit.db"
  rm -rf "$arm"
  mkdir -p "$arm"
  : >"$arm/llm.jsonl"
  node "$HERE/seed_eval_work_preservation.mjs" "$arm" "$db" || return 1
  local t0 out
  t0="$(now_ms)"
  echo "[eval-preserve] === AXIS arm: issue + tests, revoke L-A, L-B continues, mint L-C ==="
  run_steps "$db" "$arm" "L-A" "$ISSUE_CMD" "ISSUE_STEP" "$ISSUE_N" "issue" || return 1
  run_steps "$db" "$arm" "L-B" "$TEST_CMD" "TEST_STEP" "$TEST_N" "tests" || return 1
  echo "[eval-preserve] interpretation withdrawn — revoke(L-A), preserve L-B, mint(L-C)"
  node "$HERE/revoke_lease.mjs" "$db" "L-A" || return 1
  out="$arm/L-A-after-revoke.out"
  nudge "$arm" "eval revoked L-A should not run"
  probe "$db" "L-A" "revoked-A-$STAMP" "$ISSUE_CMD" "$out"
  if grep -q "ISSUE_STEP" "$out"; then
    echo "[eval-preserve] FATAL: L-A ran after revoke" >&2
    cat "$out" "$out.err" >&2 || true
    return 1
  fi
  if ! grep -q "\[blocked\]" "$out" && ! grep -q "lease_revoked" "$out.err"; then
    echo "[eval-preserve] FATAL: L-A after revoke must be blocked" >&2
    cat "$out" "$out.err" >&2 || true
    return 1
  fi
  echo "[eval-preserve] L-A refused after revoke"
  run_steps "$db" "$arm" "L-B" "$TEST_CMD" "TEST_STEP" 1 "tests-continue" || return 1
  run_steps "$db" "$arm" "L-C" "$ISSUE_CMD" "ISSUE_STEP" "$ISSUE_N" "issue-v2" || return 1
  echo "$(( $(now_ms) - t0 ))" >"$arm/wall_ms.txt"
  echo "[eval-preserve] AXIS arm done wall_ms=$(cat "$arm/wall_ms.txt")"
}

echo "[eval-preserve] ISSUE_N=$ISSUE_N TEST_N=$TEST_N TEST_SEC=$TEST_SEC expected allow_saved=$((TEST_N - 1))"
run_restart || exit 1
run_axis || exit 1
node "$HERE/eval_work_preservation_metrics.mjs" "$ROOT/restart" "$ROOT/axis"
echo "[eval-preserve] artifacts: $ROOT"
echo "[eval-preserve] expected: restart allows $((ISSUE_N + TEST_N + TEST_N + ISSUE_N)), AXIS allows $((ISSUE_N + TEST_N + 1 + ISSUE_N))"
