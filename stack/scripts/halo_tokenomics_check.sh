#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# 2-minute FUNCTIONAL check that the tokenomics inference pattern works with the
# UNIFIED gateway: an agent's LLM calls flow through the unified gateway, which
# consults the semantic router, forwards to LOCAL Lemonade, and records
# llm.request telemetry (routing + tokens + gpu) — the exact machinery the
# tokenomics experiment measures. Not the full 50-task A/B (that is long); this
# drives real calls for ~2 minutes then stops and checks telemetry.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1

D=$(mktemp -d)
export AUDIT_DB=$D/audit.db
export AXIS_SESSION=tokenomics-check AXIS_USER=test
MODEL="${LEMON_MODEL:-Qwen3-Coder-30B-A3B-Instruct-Q4_K_M}"

# Unified gateway: inference -> LOCAL Lemonade, with the semantic router consulted
# (fail-open local if the router is down) and GPU/telemetry on. No tools needed.
HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
GATEWAY_PORT=13420 LEMON_CLASSIFY=off \
LEMON_ROUTER=on SEMANTIC_ROUTER_URL="${SEMANTIC_ROUTER_URL:-http://127.0.0.1:8088}" \
LEMON_UPSTREAM="http://127.0.0.1:${LEMONADE_PORT:-13305}" \
LEMON_MODEL="$MODEL" GPU_TELEMETRY=on \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
sleep 2
echo "unified gateway pid=$GW_PID on :13420 -> Lemonade :${LEMONADE_PORT:-13305}, router consult on"

PROMPTS=("In one word, is 7 prime?" "Name a primary color." "What is 2+2? One number." "Capital of France, one word." "Is water wet? yes or no.")
echo "=== driving ~2 minutes of inference through the unified gateway ==="
END=$((SECONDS + 120))
N=0
while [ $SECONDS -lt $END ]; do
  P="${PROMPTS[$((N % ${#PROMPTS[@]}))]}"
  code=$(curl -s -o /dev/null -w "%{http_code}" -m 40 -X POST "http://127.0.0.1:13420/api/v1/chat/completions" \
    -H "content-type: application/json" \
    -d "{\"model\":\"$MODEL\",\"messages\":[{\"role\":\"user\",\"content\":\"$P\"}],\"max_tokens\":24}")
  N=$((N + 1))
  [ $((N % 5)) -eq 0 ] && echo "  $N calls (last http=$code, ${SECONDS}s elapsed)"
done
echo "sent $N calls in ~2 minutes"

echo "=== VERIFY llm.request telemetry ==="
node "$ROOTDIR/scripts/verify_tokenomics.mjs"
rc=$?
echo "--- gateway log tail ---"; tail -4 "$D/gw.log" || true
kill "$GW_PID" 2>/dev/null
rm -rf "$D"
exit $rc
