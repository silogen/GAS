#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# D0.2 merge gate: future changes cannot silently remove verification.
# Connector tests + stream-json parser tests + wiring (production runners
# still call the door probe). Does not require Claude or Halo.
# Live Claude e2e stays a Halo runner job (RUN_CC=0 13/0).

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$STACK/.." && pwd)"
CONN="$STACK/axis_mcp_connector"
SCRIPTS="$STACK/scripts"
SWE="$ROOT/tests/agent_harness_integrations/claude_code/run_swebench_client.sh"
ITEST="$STACK/run_integration.sh"

need() {
  local f="$1" s="$2"
  if [ ! -f "$f" ]; then
    echo "[ci_door] FAIL: missing $f" >&2
    exit 1
  fi
  if ! grep -qF "$s" "$f"; then
    echo "[ci_door] FAIL: $f does not contain: $s" >&2
    exit 1
  fi
}

cd "$CONN"
if [ ! -d node_modules ]; then
  if [ -f package-lock.json ]; then
    npm ci
  else
    npm install --no-audit --no-fund
  fi
fi
npm test

cd "$SCRIPTS"
python3 -m unittest test_check_stream_json_gating.py

need "$SCRIPTS/attest_tool_gating.sh" "check_stream_json_gating.py"
need "$SCRIPTS/attest_tool_gating.sh" "emit_gating_session_start.mjs"
need "$SCRIPTS/require_chokepoint.sh" "ATTESTATION_CHOKEPOINT"
need "$SWE" "attest_tool_gating.sh"
need "$SWE" "require_chokepoint.sh"
need "$ITEST" "attest_tool_gating.sh"
need "$ITEST" "require_chokepoint.sh"

echo "[ci_door] PASS"
