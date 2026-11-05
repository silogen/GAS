#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# GAIA against the UNIFIED gateway. gaia's MCP client is stdio-only, so it drives
# the unified gateway (HTTP tool plane) through the stdio->HTTP bridge. Proves a
# SECOND, non-Claude MCP host is governed by the unified gateway end-to-end:
# gaia.MCPClient -> bridge (stdio) -> unified gateway (/mcp) -> real AXIS -> audit DB.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
GAIA_PY="${GAIA_PY:-python3}"
PROBE="$ROOTDIR/../tests/agent_harness_integrations/gaia/gaia_mcp_probe.py"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"

D=$(mktemp -d)
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-execlocal.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_SESSION=gaia-unified
export AXIS_USER=test AXIS_TENANT=t

# Unified gateway: tools over /mcp (no inference needed for the model-independent
# gaia probe, but the full pipeline is live). Hardened: loopback + bearer token.
export GATEWAY_MCP_TOKEN="gtok-$(date +%s)-$$"
HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 \
GATEWAY_MCP_TOKEN="$GATEWAY_MCP_TOKEN" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT=13410 LEMON_CLASSIFY=off \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
sleep 2
echo "unified gateway pid=$GW_PID on 127.0.0.1:13410 (bearer-token + loopback)"

# The bridge reads GATEWAY_MCP_URL + GATEWAY_MCP_TOKEN from the env (gaia merges
# os.environ when spawning it), so gaia's stdio client authenticates to /mcp.
export GATEWAY_MCP_URL="http://127.0.0.1:13410/mcp"
BRIDGE="$ROOTDIR/gateway/mcp_stdio_bridge.js"

echo "=== gaia MCPClient -> bridge -> unified gateway ==="
"$GAIA_PY" "$PROBE" "$BRIDGE" "echo GAIA_OK && hostname" 2>&1 | tail -10
probe_rc=${PIPESTATUS[0]}

echo "=== VERIFY audit DB ==="
node "$ROOTDIR/scripts/verify_gaia_unified.mjs"
verify_rc=$?

kill "$GW_PID" 2>/dev/null
rm -rf "$D"
if [ "$probe_rc" -eq 0 ] && [ "$verify_rc" -eq 0 ]; then
  echo "GAIA UNIFIED E2E: PASS — gaia governed by the unified gateway via the stdio bridge"
  exit 0
fi
echo "GAIA UNIFIED E2E: FAIL (probe=$probe_rc verify=$verify_rc)"
exit 1
