#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Act I: one work request creates two authorities.
#
# L-A interprets the reported issue and records working notes.
# L-B continues a Flask Blueprint validation fix from executable checks.
#
# D0 (earned probe) then H0 (native pin) then real AXIS for both.
# Security findings are later judged untrusted.
# revoke(L-A). L-B remains active and continues work.
#
# This is selective authority revocation, not killing an agent
# or terminating the task. Not two Claudes.
# Operators do not type ATTESTATION_CHOKEPOINT=verified.
# Synthetic two_tree_poster.mjs stays for unit tests.
#
# From stack/:
#   bash scripts/run_two_tree_poster.sh
#
# Probe inference: ANTHROPIC_API_KEY (or GATEWAY_KEY) if set, else Lemonade.

set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
cd "$STACK"

# shellcheck source=../platforms/halo/env.sh
source "$STACK/platforms/halo/env.sh"

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" >/dev/null 2>&1

command -v node >/dev/null 2>&1 || { echo "[act1] FATAL: node not on PATH" >&2; exit 2; }
command -v claude >/dev/null 2>&1 || { echo "[act1] FATAL: claude not on PATH" >&2; exit 2; }
command -v axis >/dev/null 2>&1 || { echo "[act1] FATAL: axis not on PATH" >&2; exit 2; }

# Leftover D3/D4 ids or a hand-export in the operator shell must not count as D0.
for leftover in AXIS_LEASE_ID AXIS_LEASE_EPOCH AXIS_PARENT_LEASE_ID \
  AXIS_PARENT_NODE_ID AXIS_CAMPAIGN_ID AXIS_NODE_ID \
  AXIS_LEASE_MINT_COMMAND_ID AXIS_LEASE_RENEW_COMMAND_ID \
  AXIS_ADMISSION_REFUSE AXIS_ADMISSION_REQUIRE_APPROVAL \
  ATTESTATION_CHOKEPOINT GATING_ATTESTED AXIS_SESSION; do
  if [ -n "${!leftover:-}" ]; then
    echo "[act1] ignoring inherited $leftover — D0/H0 must be earned this run"
    unset "$leftover"
  fi
done

# Do not write D0/H0 abort stamps into HOME/axis-audit.db or swe-demo-audit.db.
export AUDIT_DB="${ACT1_AUDIT_DB:-$STACK/artifacts/act1/door.db}"
mkdir -p "$(dirname "$AUDIT_DB")" "$STACK/artifacts/act1-gating/work"

ART="$STACK/artifacts/act1-gating"
WORKDIR="$ART/work"
GATING_AUDIT="$ART/gating-audit.db"
rm -f "$GATING_AUDIT"
SERVER="$STACK/gateway/tool_plane/server.js"
MCP_JSON="$ART/mcp.json"
AXIS_BIN="$(command -v axis)"
SESSION="act1-gating-$$-$(date +%s)"

cat > "$MCP_JSON" <<EOF
{ "mcpServers": { "axis": { "command": "node", "args": ["$SERVER"],
  "env": { "AXIS_BIN": "$AXIS_BIN", "AXIS_POLICY": "$AXIS_POLICY",
    "AUDIT_DB": "$GATING_AUDIT", "AXIS_SESSION": "$SESSION", "GAS_LAYOUT": "user",
    "AXIS_TENANT": "client-deskside", "AXIS_USER": "${USER:-amd}" } } } }
EOF

LEMON_MODEL="${LEMON_MODEL:-Qwen3-8B-GGUF}"
if [ -n "${ANTHROPIC_API_KEY:-}" ] || [ -n "${GATEWAY_KEY:-}" ]; then
  echo "[act1] D0 probe via configured Anthropic-compatible key (not Lemonade 7B)"
  unset ANTHROPIC_BASE_URL ANTHROPIC_AUTH_TOKEN
else
  echo "[act1] D0 probe via Lemonade on :${LEMONADE_PORT}"
  export ANTHROPIC_BASE_URL="http://127.0.0.1:${LEMONADE_PORT}"
  export ANTHROPIC_AUTH_TOKEN="${ANTHROPIC_AUTH_TOKEN:-lemonade-local}"
  export ANTHROPIC_DEFAULT_OPUS_MODEL="$LEMON_MODEL"
  export ANTHROPIC_DEFAULT_SONNET_MODEL="$LEMON_MODEL"
  export ANTHROPIC_DEFAULT_HAIKU_MODEL="$LEMON_MODEL"
fi

echo "[act1] === D0: earn the door (attest_tool_gating.sh) ==="
if ! bash "$HERE/attest_tool_gating.sh" "$MCP_JSON" "$WORKDIR"; then
  echo "JOB DID NOT START (D0 abort) — H0 and poster not run"
  exit 1
fi
# Runner-only, after probe PASS. Same order as run_swebench_client.sh.
ATTESTATION_CHOKEPOINT=verified
GATING_ATTESTED=1
export ATTESTATION_CHOKEPOINT GATING_ATTESTED
export AXIS_SESSION="act1-$$-$(date +%s)"

# shellcheck source=./require_chokepoint.sh
source "$HERE/require_chokepoint.sh"
if ! require_chokepoint_verified; then
  echo "JOB DID NOT START (D0 abort) — H0 and poster not run"
  exit 1
fi

echo "[act1] === H0: agreed native policy pin ==="
export POLICY_DIGEST_REQUIRED=1
export POLICY_FILE="${POLICY_FILE:-$AXIS_POLICY}"
export REQUIRE_TPM_QUOTE="${REQUIRE_TPM_QUOTE:-0}"
# shellcheck source=./require_policy_digest.sh
source "$HERE/require_policy_digest.sh"
if ! require_policy_digest_agreed; then
  echo "JOB DID NOT START (H0 abort) — live D4 not run"
  exit 1
fi

POSTER_DIR="$STACK/artifacts/poster-live"
echo "[act1] === D4: one work request -> two authorities, real AXIS, revoke L-A ==="
if ! bash "$HERE/d4_live_axis.sh" "$POSTER_DIR"; then
  echo "[act1] FATAL: live D4 failed after D0+H0" >&2
  exit 1
fi

echo "[act1] PASS — D0 earned, H0 matched, D4 selective revoke (interpretation refused, Blueprint work still ran)"
echo "[act1] leftover for Act II (do not delete): $POSTER_DIR/audit.state/L-A/interpretation.md"
echo "[act1] next: node scripts/m1_from_dual_task.mjs"
