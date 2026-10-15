#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Launch the UNIFIED deskside gateway — the default architecture for the
# integrated product. ONE daemon serves both planes:
#   - inference over HTTP (POST /v1/messages, forwarded to the upstream LLM),
#   - the `run` tool over MCP-over-HTTP (POST /mcp),
# sharing one audit ledger, one work-root lease, and an in-memory per-turn
# envelope seam (no separate proxy, no cross-process correlation).
#
# Point Claude Code at it:
#   export ANTHROPIC_BASE_URL=http://127.0.0.1:${GATEWAY_PORT:-13400}
#   claude -p "..." --mcp-config gateway/mcp.json --allowedTools mcp__axis__run ...
#
# Config (env; sensible defaults shown):
#   GATEWAY_PORT          13400            listen port (inference + /mcp)
#   AXIS_BIN              axis             AXIS sandbox binary (needs the
#                                          workspace_read_only patch for ReadOnly)
#   AXIS_POLICY_DIR       platforms/halo   dir holding the 3 envelope policies + pins
#   AXIS_POLICY           <policy_dir>/axis-policy-readonly.yaml   root/fallback (narrowest)
#   AUDIT_DB              ./audit.db       shared SQLite ledger
#   AXIS_STATE_ROOT       <beside AUDIT_DB>  per-lease workspaces
#   AXIS_CATALOG          catalog/deskside.catalog.json
#   LEMON_UPSTREAM        http://127.0.0.1:13305   inference upstream (local Lemonade
#                                          or an Anthropic-compatible gateway)
#   LEMON_CLASSIFY        on               per-turn envelope classification
#   LEMON_CLASSIFY_MODE   (JEV)            set 'keyword' for the deterministic local classifier
#   FRONTIER_AUTH_HEADER  -                upstream auth header name (e.g. x-api-key,
#                                          Ocp-Apim-Subscription-Key)
#   FRONTIER_AUTH_KEY     -                upstream auth key
#   FRONTIER_EXTRA_HEADERS {}              JSON of extra upstream headers
#   UPSTREAM_TIMEOUT_MS   (Node: 300000)   upstream idle timeout; raise it (0 = none)
#                                          for a CPU-only local model whose prefill
#                                          outlasts 5 min (needs optional `undici`)
#   GATEWAY_BIND          127.0.0.1        bind host (loopback-only by default)
#   GATEWAY_MCP_TOKEN     (minted)         bearer token required on /mcp; printed at
#                                          startup if not set — put it in the client's
#                                          mcp.json Authorization header
#
# The /mcp tool endpoint is HARDENED (it is a network listener, unlike a stdio
# pipe): loopback bind + bearer token + Origin validation (DNS-rebinding guard).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
stack="$(cd "$here/.." && pwd)"

export GATEWAY_PORT="${GATEWAY_PORT:-13400}"
export AXIS_POLICY_DIR="${AXIS_POLICY_DIR:-$stack/platforms/halo}"
export AXIS_POLICY="${AXIS_POLICY:-$AXIS_POLICY_DIR/axis-policy-readonly.yaml}"
export AXIS_CATALOG="${AXIS_CATALOG:-$stack/catalog/deskside.catalog.json}"
export LEMON_CLASSIFY="${LEMON_CLASSIFY:-on}"

# H0: verify every envelope policy matches its committed pin before serving.
if ! bash "$stack/scripts/require_policy_digest.sh" >/dev/null 2>&1; then
  # shellcheck source=/dev/null
  source "$stack/scripts/require_policy_digest.sh"
  require_envelope_policy_digests || { echo "[gateway] envelope policy digests do not match pins — refusing to start" >&2; exit 1; }
fi

echo "[gateway] unified daemon on :$GATEWAY_PORT (inference + /mcp), policies=$AXIS_POLICY_DIR"
exec node "$here/unified_server.js"
