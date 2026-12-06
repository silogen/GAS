#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# claude-tty.sh GAS_STACK_DIR RUN_DIR WORK_DIR GATEWAY_PORT MCP_TOKEN_FILE [MODEL]
# Writes a launcher RUN_DIR/claude-tty.run for an interactive Claude Code against a dev-mode GAS gateway:
# a pre-seeded config dir (no first-run dialogs; say so in the run notes), GAS's MCP endpoint only, and the
# tool lists, isolation flags and environment of GAS_STACK_DIR/scripts/tool_gating.env.sh, the build under
# test, so the run offers what that build's own launch offers. Start it with:
#   td_start cc-RUN 170 50 "bash RUN_DIR/claude-tty.run"
# Set CC_HINT to append a system-prompt line (record it). The token is read from a file on the host.
# CC_PERMISSION_MODE is Claude Code's permission mode, default as the product's own terminal launch has it
# (axis_guest_claude_tty_argv); without one, 2.1.317 starts in auto mode. Never bypassPermissions.
set -eu
case "${CC_PERMISSION_MODE:-default}" in bypassPermissions) echo "CC_PERMISSION_MODE=bypassPermissions is refused" >&2; exit 2 ;; esac
STACK=${1:?gas stack dir}; R=${2:?run dir}; W=${3:?work dir}; P=${4:?gateway port}; TOKF=${5:?mcp token file}
MODEL=${6:-claude-sonnet-5-5}
STACK=$(cd "$STACK" && pwd)
[ -f "$STACK/scripts/tool_gating.env.sh" ] || { echo "no $STACK/scripts/tool_gating.env.sh" >&2; exit 2; }
# The launcher runs in WORK_DIR, so every path it names is absolute; the work dir as Claude Code sees it.
mkdir -p "$R/cc-config"
R=$(cd "$R" && pwd); W=$(cd "$W" && pwd -P); TOKF=$(cd "$(dirname "$TOKF")" && pwd)/$(basename "$TOKF")
python3 - "$R" "$W" "$P" "$TOKF" <<'PY'
import json, sys, os
r, w, p, tokf = sys.argv[1:]
cfg = {"hasCompletedOnboarding": True, "theme": "dark",
       "projects": {w: {"hasTrustDialogAccepted": True, "allowedTools": []}}}
json.dump(cfg, open(os.path.join(r, "cc-config", ".claude.json"), "w"))
tok = open(tokf).read().strip()
mcp = {"mcpServers": {"axis": {"type": "http", "url": f"http://127.0.0.1:{p}/mcp",
                               "headers": {"Authorization": f"Bearer {tok}"}}}}
path = os.path.join(r, "mcp.json")
json.dump(mcp, open(path, "w")); os.chmod(path, 0o600)
PY
cat > "$R/claude-tty.run" <<X
source "$STACK/scripts/tool_gating.env.sh"
cd "$W"
axis_isolation_flags || exit 2
case " \${AXIS_ISOLATION[*]} " in *" --strict-mcp-config "*) STRICT=() ;; *) STRICT=(--strict-mcp-config) ;; esac
export CLAUDE_CONFIG_DIR="$R/cc-config" ANTHROPIC_BASE_URL="http://127.0.0.1:$P" DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export ANTHROPIC_AUTH_TOKEN="\$(cat "$TOKF")"
exec claude "\${AXIS_ISOLATION[@]}" \${CC_HINT:+--append-system-prompt "\$CC_HINT"} --model "$MODEL" \\
  --permission-mode "${CC_PERMISSION_MODE:-default}" \\
  --allowedTools "\$AXIS_ALLOWED_TOOLS" --disallowedTools "\$AXIS_DISALLOWED_TOOLS" \\
  \${AXIS_PERMISSION_PROMPT[@]+"\${AXIS_PERMISSION_PROMPT[@]}"} \\
  --mcp-config "$R/mcp.json" \${STRICT[@]+"\${STRICT[@]}"}
X
echo "$R/claude-tty.run"
