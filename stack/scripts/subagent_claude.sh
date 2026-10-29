#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The harness a delegated subagent runs in (the default GAS_DELEGATE_HARNESS,
# gateway/subagent.js): headless Claude Code on the subagent's own gateway,
# with the parent harness's tool gating and only the run tool. It prints the
# subagent's answer on stdout.
#
# Env, from the delegating gateway: GAS_SUBAGENT_BASE_URL, GAS_SUBAGENT_MCP_URL,
# GAS_SUBAGENT_MCP_TOKEN, GAS_SUBAGENT_TASK; GAS_SUBAGENT_MODEL (optional).
# GAS_SUBAGENT_MAX_TURNS (default 20).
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

# A subagent gets the run tool only: it does not delegate.
GAS_DELEGATE=off
# shellcheck source=./tool_gating.env.sh
source "$here/tool_gating.env.sh"
cd "$dir/work" || exit 1
axis_isolation_flags

# Only its own gateway, which holds the upstream's credentials; and no
# account-wide Claude Code state.
export ANTHROPIC_BASE_URL="$GAS_SUBAGENT_BASE_URL"
export ANTHROPIC_API_KEY="gas-subagent"
unset ANTHROPIC_AUTH_TOKEN ANTHROPIC_CUSTOM_HEADERS
export CLAUDE_CONFIG_DIR="$dir/config"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1

prompt="You are a sub-agent doing one task for another agent. Your only tool is run, which runs a shell command \
in your own workspace, a copy of that agent's files. Do the task, then reply with what you found or did; \
that reply is all the other agent sees.

Task: $GAS_SUBAGENT_TASK"
claude -p "$prompt" ${GAS_SUBAGENT_MODEL:+--model "$GAS_SUBAGENT_MODEL"} \
  "${AXIS_ISOLATION[@]}" --settings "$dir/settings.json" --mcp-config "$dir/mcp.json" \
  --allowedTools "$AXIS_ALLOWED_TOOLS" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
  --max-turns "${GAS_SUBAGENT_MAX_TURNS:-20}" --output-format text
