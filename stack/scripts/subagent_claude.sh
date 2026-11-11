#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The harness a delegated subagent runs in (the default GAS_DELEGATE_HARNESS,
# gateway/subagent.js): headless Claude Code on the subagent's own gateway,
# with the parent harness's tool gating: the run tool, and delegate when its
# gateway offers it. It prints the subagent's answer on stdout.
#
# Env, from the delegating gateway: GAS_SUBAGENT_BASE_URL, GAS_SUBAGENT_MCP_URL,
# GAS_SUBAGENT_MCP_TOKEN (its gateway's token, for MCP and model calls),
# GAS_SUBAGENT_TASK, GAS_SUBAGENT_CAN_DELEGATE (on|off);
# GAS_SUBAGENT_MODEL (optional). GAS_SUBAGENT_MAX_TURNS (default 20).
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
: "${GAS_SUBAGENT_BASE_URL:?}" "${GAS_SUBAGENT_MCP_URL:?}" "${GAS_SUBAGENT_MCP_TOKEN:?}" "${GAS_SUBAGENT_TASK:?}"

if ! command -v claude >/dev/null && [ -s "${NVM_DIR:-$HOME/.nvm}/nvm.sh" ]; then
  # shellcheck source=/dev/null
  . "${NVM_DIR:-$HOME/.nvm}/nvm.sh" >/dev/null 2>&1
fi
command -v claude >/dev/null || { echo "subagent_claude: no claude on PATH" >&2; exit 127; }

dir="$(mktemp -d "${TMPDIR:-/tmp}/gas-subagent.XXXXXX")" || exit 1
trap 'rm -rf "$dir"' EXIT
node -e '
  const [file, url, token] = process.argv.slice(1);
  const server = { type: "http", url, headers: { Authorization: `Bearer ${token}` } };
  require("fs").writeFileSync(file, JSON.stringify({ mcpServers: { axis: server } }), { mode: 0o600 });
' "$dir/mcp.json" "$GAS_SUBAGENT_MCP_URL" "$GAS_SUBAGENT_MCP_TOKEN" || exit 1
echo '{"apiKeyHelper":""}' > "$dir/settings.json"
mkdir -p "$dir/work" "$dir/config"

# delegate only when its gateway offers it (below GAS_DELEGATE_DEPTH).
GAS_DELEGATE="${GAS_SUBAGENT_CAN_DELEGATE:-off}"
# shellcheck source=./tool_gating.env.sh
source "$here/tool_gating.env.sh"
cd "$dir/work" || exit 1
axis_isolation_flags

# Only its own gateway, which holds the upstream's credentials; and no
# account-wide Claude Code state. The gateway ends each call by its deadline.
# Its key is its gateway's token, which a subagent's gateway requires on model
# calls and takes off before anything goes upstream.
export ANTHROPIC_BASE_URL="$GAS_SUBAGENT_BASE_URL"
export ANTHROPIC_API_KEY="$GAS_SUBAGENT_MCP_TOKEN"
unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_CUSTOM_HEADERS
export CLAUDE_CONFIG_DIR="$dir/config"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1
export MCP_TOOL_TIMEOUT=86400000

tools="Your only tool is run, which runs a shell command in your own workspace, a copy of that agent's files."
if [ "$GAS_DELEGATE" = on ]; then
  tools="Your tools are run, which runs a shell command in your own workspace, a copy of that agent's files, \
and delegate, which hands a self-contained part of the task to a sub-agent of your own. Delegate only a part \
you need not do yourself, or when the task asks you to; the files that sub-agent changes come back in your \
inbox/, for you to take or leave."
fi
prompt="You are a sub-agent doing one task for another agent. $tools Do the task, then reply with what you \
found or did. That reply is all the other agent reads; the files you changed go back to it.

Task: $GAS_SUBAGENT_TASK"
claude -p "$prompt" ${GAS_SUBAGENT_MODEL:+--model "$GAS_SUBAGENT_MODEL"} \
  "${AXIS_ISOLATION[@]}" --settings "$dir/settings.json" --mcp-config "$dir/mcp.json" \
  --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
  --max-turns "${GAS_SUBAGENT_MAX_TURNS:-20}" --output-format text
