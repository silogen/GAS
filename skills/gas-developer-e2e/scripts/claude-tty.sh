#!/usr/bin/env bash
# claude-tty.sh RUN_DIR WORK_DIR GATEWAY_PORT MCP_TOKEN_FILE [MODEL]
# Writes a launcher RUN_DIR/claude-tty.run for an interactive Claude Code against a dev-mode GAS gateway:
# a pre-seeded config dir (no first-run dialogs; say so in the run notes), GAS's MCP endpoint only, and
# Claude Code's built-in tools disallowed so every action goes through GAS. Start it with:
#   td_start cc-RUN 170 50 "bash RUN_DIR/claude-tty.run"
# Set CC_HINT to append a system-prompt line (record it). The token is read from a file on the host.
set -eu
R=${1:?run dir}; W=${2:?work dir}; P=${3:?gateway port}; TOKF=${4:?mcp token file}; MODEL=${5:-claude-sonnet-5-5}
mkdir -p "$R/cc-config"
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
cd "$W"
DIS="Task,Agent,Bash,BashOutput,KillShell,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch"
export CLAUDE_CONFIG_DIR="$R/cc-config" ANTHROPIC_BASE_URL="http://127.0.0.1:$P" DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export ANTHROPIC_AUTH_TOKEN="\$(cat "$TOKF")"
exec claude --bare \${CC_HINT:+--append-system-prompt "\$CC_HINT"} --model "$MODEL" \\
  --allowedTools "mcp__axis__run,mcp__axis__read,mcp__axis__edit,mcp__axis__write,mcp__axis__glob,mcp__axis__grep" \\
  --disallowedTools "\$DIS" --mcp-config "$R/mcp.json" --strict-mcp-config
X
echo "$R/claude-tty.run"
