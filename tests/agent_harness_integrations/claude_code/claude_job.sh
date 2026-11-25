#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# claude_job.sh — launch real Claude Code to solve a SWE-bench instance, with its
# inference coming from an Anthropic-compatible endpoint (bring your own access;
# see tests/lib/inference_env.sh) and its ONLY tool being the CLIENT-SIDE axis MCP
# connector's `run`. Every command the model runs therefore funnels through the
# AXIS sandbox (sole enforcement layer) -> the SQLite audit event builder (local
# AUDIT_DB).
#
# Claude Code itself is NOT a microVM. Product launch seals CLAUDE_CONFIG_DIR
# (never ~/.claude) and optionally wraps the CLI in host AXIS. Built-in tools
# are disallowed so `run` is the only *model* tool — that is an allowlist, not
# a missing route. See stack/HARDWIRE.md.
#
# Args: $1 = path to .mcp.json, $2 = prompt file
# Env:  inference access (ANTHROPIC_* or the GATEWAY_KEY alias; see
#       tests/lib/inference_env.sh), MODEL, WORKDIR (repo cwd), TASKVENV
set -uo pipefail

MCP_JSON="${1:?mcp.json path required}"
PROMPT_FILE="${2:?prompt file required}"

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
[ -s "$NVM_DIR/nvm.sh" ] && . "$NVM_DIR/nvm.sh" >/dev/null 2>&1
export PATH="$HOME/.local/bin:$PATH"

# Activate the task venv (flask + pytest) so commands the model runs inside the
# AXIS sandbox (e.g. `python -m pytest`) resolve. The MCP server is spawned as a
# child of this process and inherits this env; `axis run` passes it into the box.
if [ -n "${TASKVENV:-}" ] && [ -f "$TASKVENV/bin/activate" ]; then
  # shellcheck disable=SC1091
  source "$TASKVENV/bin/activate"
fi

# Inference plane — bring your own Anthropic-compatible access. The shared
# resolver reads the standard ANTHROPIC_* env (Anthropic direct, or any gateway
# via bearer/x-api-key or a custom header) — or the GATEWAY_KEY
# alias — and exports the base URL + the right auth mechanism for Claude Code.
_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../lib/inference_env.sh
source "$_HERE/../../lib/inference_env.sh"
resolve_inference_access || exit 2
# The Bedrock/Vertex backends would override the endpoint we just resolved.
unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX
MODEL="${MODEL:-$INFER_MODEL_DEFAULT}"
export ANTHROPIC_MODEL="$MODEL"
export ANTHROPIC_SMALL_FAST_MODEL="$MODEL"
export ANTHROPIC_DEFAULT_OPUS_MODEL="$MODEL"
export ANTHROPIC_DEFAULT_SONNET_MODEL="$MODEL"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="$MODEL"
export CLAUDE_CODE_ATTRIBUTION_HEADER=0
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export CLAUDE_CODE_MAX_OUTPUT_TOKENS=8192

MAXTURNS="${MAXTURNS:-20}"
PROMPT="$(cat "$PROMPT_FILE")"

[ -n "${WORKDIR:-}" ] && cd "$WORKDIR"

# Force Claude Code to use ANTHROPIC_API_KEY rather than session OAuth.
# Write a persistent settings file (not cleaned up before exec).
_CC_SETTINGS="/tmp/cc-settings-$$.json"
echo '{"apiKeyHelper":""}' > "$_CC_SETTINGS"

# Same allow/deny lists and launch isolation as the door probe (tool_gating.env.sh).
# shellcheck source=../../../stack/scripts/tool_gating.env.sh
source "$_HERE/../../../stack/scripts/tool_gating.env.sh"
export HARNESS_IN_VM=0
export GATEWAY_CHANNEL=0
axis_product_launch_prep || exit 2
_WRAP="$_HERE/../../../stack/scripts/wrap_agent_axis.sh"

# The work's conversation (stack/shared/work_conversation.js): AXIS_LEASE_ID
# resumes the one bound to that work, anything else starts a new one, in a
# Claude Code config directory of its own beside the audit DB that outlives
# the job. GAS_CONVERSATION=off: a new conversation each job, as before.
_CC_CONVERSATION=()
if [ "${GAS_CONVERSATION:-on}" != off ]; then
  _plan="$(node "$_HERE/../../../stack/scripts/work_conversation.mjs" plan --mcp-config "$MCP_JSON")" \
    || { echo "claude_job: cannot plan the work conversation (GAS_CONVERSATION=off skips it)" >&2; exit 2; }
  eval "$_plan"
  MCP_JSON="$GAS_MCP_CONFIG"
  _CC_CONVERSATION=("$GAS_CONVERSATION_FLAG" "$GAS_HARNESS_CONVERSATION_ID")
fi

# The Claude Code release. The gateway places every model call by it
# (stack/shared/harness_release.js); a release other than the pin is named in
# the launch record below.
_CC_VERSION="$(claude --version 2>/dev/null | head -1)"
_CC_PINNED=0
case "$_CC_VERSION" in "$CLAUDE_KNOWN_GOOD (Claude Code)"*) _CC_PINNED=1 ;; esac

# What the launch opens of Claude Code itself (stack/shared/harness_launch.js):
# by default its todo list (GAS_HARNESS_TOOLS=bookkeeping; none keeps the launch
# --bare); GAS_PROJECT_MEMORY=on passes the repository's CLAUDE.md, read from the
# work's pinned commit and screened; GAS_HARNESS_PROMPT picks the system prompt
# (GAS's by default), and GAS's pinned skill set is listed when one is installed
# (GAS_SKILLS, axis_skills_on), as are the developer's own skills with
# GAS_DEVELOPER_SKILLS=on when calls run in the session VM. GAS writes the same
# files for any harness; this adapter passes GAS's prompt with --system-prompt
# and the memory and the skills lists, in that order, with --append-system-prompt. The record
# goes to the connector, which writes it on axis.session_start.
_CC_APPEND=()
if [ -n "$AXIS_HARNESS_TOOLS" ] || [ "${GAS_PROJECT_MEMORY:-off}" != off ] ||
  [ "${GAS_HARNESS_PROMPT:-gas}" != minimal ] || axis_skills_on || [ "$_CC_PINNED" != 1 ]; then
  _launch="$(node "$_HERE/../../../stack/scripts/harness_launch.mjs" plan --workdir "$(pwd -P)" --mcp-config "$MCP_JSON" \
    --harness claude-code --harness-version "$_CC_VERSION")" \
    || { echo "claude_job: cannot plan what the launch opens (GAS_HARNESS_TOOLS, GAS_PROJECT_MEMORY, GAS_HARNESS_PROMPT, GAS_SKILLS)" >&2; exit 2; }
  eval "$_launch"
  MCP_JSON="$GAS_MCP_CONFIG"
  _append=""
  for _f in "${GAS_PROJECT_MEMORY_FILE:-}" "${GAS_SKILLS_FILE:-}" "${GAS_DEVELOPER_SKILLS_FILE:-}"; do
    [ -n "$_f" ] && _append="${_append:+$_append$'\n\n'}$(cat "$_f")"
  done
  [ -n "$_append" ] && _CC_APPEND=(--append-system-prompt "$_append")
fi
axis_isolation_flags || exit 2
for _f in "${GAS_PROJECT_MEMORY_FILE:-}" "${GAS_SKILLS_FILE:-}" "${GAS_DEVELOPER_SKILLS_FILE:-}" "${GAS_SYSTEM_PROMPT_FILE:-}"; do
  [ -n "$_f" ] && rm -rf "$(dirname "$_f")"
done

# Planning through GAS (axis_planning_on): submit_plan, ask_user and the
# permission tool wait for a person at GAS's approver, so a tool call may wait
# as long as the approver does.
if axis_planning_on; then
  export MCP_TOOL_TIMEOUT="${MCP_TOOL_TIMEOUT:-660000}"
fi

_CC_GATE=(
  "${AXIS_ISOLATION[@]}"
  ${AXIS_PERMISSION_PROMPT[@]+"${AXIS_PERMISSION_PROMPT[@]}"}
  ${_CC_APPEND[@]+"${_CC_APPEND[@]}"}
  ${_CC_CONVERSATION[@]+"${_CC_CONVERSATION[@]}"}
  --settings "$_CC_SETTINGS"
  --mcp-config "$MCP_JSON"
  --allowedTools "$AXIS_ALLOWED_TOOLS"
  --disallowedTools "$AXIS_DISALLOWED_TOOLS"
  --max-turns "$MAXTURNS"
  --output-format stream-json --verbose
)

# CLAUDE_HOOK=off (the default): no hook, and Claude Code runs exactly as it
# always has.
export CLAUDE_HOOK="${CLAUDE_HOOK:-off}"
if [ "$CLAUDE_HOOK" = off ]; then
  exec timeout "${CC_TIMEOUT:-900}" bash "$_WRAP" claude -p "$PROMPT" "${_CC_GATE[@]}"
fi

# --- CLAUDE_HOOK=log: the optional PreToolUse hook, which only logs ----------
# stack/claude_code_hook/ records each run call, with DefenseClaw's verdict, in
# the hook index; the connector still decides and writes the record. --bare
# skips every hook, so this path drops it and gets the rest of what --bare
# gives some other way (axis_isolation_flags): no settings files but ours, no
# MCP servers but ours, no built-in tools, and --bare's system prompt, whose
# identity line Claude Code adds itself. hook_eval/launch_modes.sh shows that
# the model sees the same prompt and tools either way and that nothing the
# repository plants runs.
_HOOK_DIR="$(cd "$_HERE/../../../stack/claude_code_hook" && pwd)"
_NODE="$(command -v node)" || { echo "claude_job: CLAUDE_HOOK=log needs node on PATH" >&2; exit 2; }

# The hook reports the connector's identity, so its events line up with the
# canonical ones; run_swebench_client.sh puts those values only in the MCP config.
for _k in AXIS_SESSION AXIS_USER AXIS_TENANT AXIS_DEVICE_ID AXIS_TRACE_STATE; do
  [ -n "${!_k:-}" ] && continue
  _v="$("$_NODE" -e 'const c = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
    process.stdout.write(String(c?.mcpServers?.axis?.env?.[process.argv[2]] ?? ""))' "$MCP_JSON" "$_k" 2>/dev/null)"
  [ -n "$_v" ] && export "$_k=$_v"
done
export CLAUDE_HOOK_SPOOL="${CLAUDE_HOOK_SPOOL:-${TMPDIR:-/tmp}/claude-hook-$$.jsonl}"
export CLAUDE_HOOK_CLIENT_VERSION="${CLAUDE_HOOK_CLIENT_VERSION:-$(claude --version 2>/dev/null | awk '{print $1}')}"
"$_NODE" "$_HOOK_DIR/check_config.mjs" || exit 2

# A config directory of its own unless one was chosen, so no account-wide
# Claude Code state (auto-memory, ~/.claude.json) reaches the run.
# axis_product_launch_prep already sealed CLAUDE_CONFIG_DIR when unset.
_CC_CONFIG_TMP="${AXIS_SEALED_CONFIG:-}"

"$_NODE" -e '
  const [settingsPath, node, hook] = process.argv.slice(1);
  const q = (s) => `"${s.replace(/(["\\$`])/g, "\\$1")}"`;
  const run = { type: "command", command: `${q(node)} ${q(hook)}`, async: true };
  const settings = { apiKeyHelper: "", hooks: { PreToolUse: [{ matcher: "mcp__axis__run", hooks: [run] }] } };
  require("fs").writeFileSync(settingsPath, JSON.stringify(settings));
' "$_CC_SETTINGS" "$_NODE" "$_HOOK_DIR/pretooluse.mjs"

timeout "${CC_TIMEOUT:-900}" bash "$_WRAP" claude -p "$PROMPT" "${_CC_GATE[@]}"
_rc=$?
"$_NODE" "$_HOOK_DIR/drain.mjs" || echo "claude_job: hook events are still waiting in $CLAUDE_HOOK_SPOOL" >&2
[ -n "$_CC_CONFIG_TMP" ] && rm -rf "$_CC_CONFIG_TMP"
exit "$_rc"
