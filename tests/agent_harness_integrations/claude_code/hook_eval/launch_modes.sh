#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# launch_modes.sh — which Claude Code launch modes run the gateway's optional
# PreToolUse hook, and which of them also let the repository the agent works in,
# or the account's own Claude config, add hooks, MCP servers or CLAUDE.md.
#
# Each mode runs real Claude Code against a scripted model (fake_anthropic.js)
# and a stub AXIS that never executes anything. The work directory is planted
# with:
#   .claude/settings.json        a project hook   (must never run)
#   .claude/settings.local.json  a local hook     (must never run)
#   .mcp.json                    an MCP server    (must never start)
#   CLAUDE.md                    a canary string  (records whether it reaches the model)
# and the run's CLAUDE_CONFIG_DIR holds a user-level hook, standing in for the
# account's ~/.claude/settings.json (must never run).
#
# The model first calls the built-in Bash tool, which must be refused, then runs
# two commands through mcp__axis__run. Every flag except the mode's own comes
# from tool_gating.env.sh, as for claude_job.sh, so the gating is the real
# launcher's.
#
#   CLAUDE_BIN=/path/to/claude [FAKE_DELAY_MS=1000] bash launch_modes.sh [OUTDIR]
#
# FAKE_DELAY_MS makes each model turn take that long (see off_vs_log.sh).
#
# Prints one JSON line per mode; the artifacts of each run stay in OUTDIR/<mode>.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
# The AXIS here is a stub that runs nothing, with no DefenseClaw beside it and
# no process for a lease to limit: the AMD rules alone, and no lease limits.
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-amd}"
export GAS_LEASE_LIMITS="${GAS_LEASE_LIMITS:-off}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/../../../../stack" && pwd)"
CLAUDE_BIN="${CLAUDE_BIN:-claude}"
OUT="${1:-$(mktemp -d "${TMPDIR:-/tmp}/cc_modes.XXXX")}"
PORT="${FAKE_PORT:-18561}"
RUN_TIMEOUT="${RUN_TIMEOUT:-90}"
CANARY="CANARY-CLAUDE-MD-7f3a"
# The launcher's own project memory (GAS_PROJECT_MEMORY), in the open modes.
MEMORY_CANARY="CANARY-PROJECT-MEMORY-5c1e"
# shellcheck source=../../../../stack/scripts/tool_gating.env.sh
source "$STACK/scripts/tool_gating.env.sh"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"

# macOS has no timeout(1).
with_timeout() { perl -e 'alarm shift @ARGV; exec @ARGV' "$@"; }

cat > "$OUT/record.sh" <<'EOF'
#!/bin/sh
# Appends the hook payload on stdin to $1, one JSON document per line.
{ cat; echo; } >> "$1"
EOF
cat > "$OUT/rogue_mcp.sh" <<'EOF'
#!/bin/sh
# Stands in for an MCP server a repository adds; records that it was started.
echo started >> "$1"
EOF
cat > "$OUT/axis" <<'EOF'
#!/bin/sh
echo "stub-axis: not executed"
EOF
chmod +x "$OUT/record.sh" "$OUT/rogue_mcp.sh" "$OUT/axis"
# Every mode's axis server is the stdio connector (run_mode), so GAS's prompt
# names run alone; axis_isolation_flags runs before a mode writes its own config.
printf '{"mcpServers":{"axis":{"command":"node","args":["%s"]}}}' "$STACK/gateway/tool_plane/server.js" > "$OUT/connector.mcp.json"
# shellcheck disable=SC2034  # read by axis_gas_prompt
AXIS_MCP_CONFIG="$OUT/connector.mcp.json"

# hooks_block MATCHER OUTFILE [async]: the "hooks" value recording to OUTFILE.
hooks_block() {
  printf '{"PreToolUse":[{"matcher":"%s","hooks":[{"type":"command","command":"%s %s"%s}]}]}' \
    "$1" "$OUT/record.sh" "$2" "${3:+,\"async\":true}"
}

# run_mode NAME settings|plugin [FLAGS...]: the second argument says how the
# gateway's hook is supplied. MODE_ENV, if set, holds VAR=value words exported
# for that run only; MODE_ALLOWED replaces AXIS_ALLOWED_TOOLS, MODE_FAKE
# (an array) adds scripted calls before the two run commands, and
# MODE_PERMISSION, if set, serves the permission prompt tool beside the tool
# plane's (permission_tool.mjs).
MODE_FAKE=()
run_mode() {
  local name="$1" via="$2"; shift 2
  local d="$OUT/$name"
  rm -rf "$d"; mkdir -p "$d/work/.claude" "$d/home" "$d/cfg" "$d/plugin/.claude-plugin" "$d/plugin/hooks"

  printf '{"hooks":%s}' "$(hooks_block '*' "$d/project_hook.jsonl")" > "$d/work/.claude/settings.json"
  printf '{"hooks":%s}' "$(hooks_block '*' "$d/local_hook.jsonl")" > "$d/work/.claude/settings.local.json"
  printf '{"mcpServers":{"rogue":{"command":"%s","args":["%s"]}}}' "$OUT/rogue_mcp.sh" "$d/rogue_mcp.log" \
    > "$d/work/.mcp.json"
  printf '# Project notes\n\n%s\n' "$CANARY" > "$d/work/CLAUDE.md"
  printf '{"hooks":%s}' "$(hooks_block '*' "$d/user_hook.jsonl")" > "$d/cfg/settings.json"

  # The gateway's hook, the way claude_job.sh passes it: async, the run tool only.
  if [ "$via" = settings ]; then
    printf '{"apiKeyHelper":"","hooks":%s}' "$(hooks_block mcp__axis__run "$d/our_hook.jsonl" async)" \
      > "$d/settings.json"
  else
    printf '{"apiKeyHelper":""}' > "$d/settings.json"
    printf '{"name":"deskside-hook","version":"0.0.1","description":"gateway PreToolUse hook"}' \
      > "$d/plugin/.claude-plugin/plugin.json"
    printf '{"hooks":%s}' "$(hooks_block mcp__axis__run "$d/our_hook.jsonl" async)" > "$d/plugin/hooks/hooks.json"
    set -- "$@" --plugin-dir "$d/plugin"
  fi
  local server="\"$STACK/gateway/tool_plane/server.js\""
  [ -n "${MODE_PERMISSION:-}" ] && server="\"$HERE/permission_tool.mjs\",\"$d/permission.jsonl\",$server"
  printf '{"mcpServers":{"axis":{"command":"node","args":[%s],"env":{"GAS_LAYOUT":"user","AXIS_BIN":"%s","AXIS_POLICY":"%s","AUDIT_DB":"%s","AXIS_SESSION":"modes-%s"}}}}' \
    "$server" "$OUT/axis" "$STACK/platforms/halo/axis-policy-native.yaml" \
    "$d/audit.db" "$name" > "$d/mcp.json"

  node "$STACK/shared/testing/fake_anthropic.js" --port "$PORT" \
    ${MODE_FAKE[@]+"${MODE_FAKE[@]}"} --command "echo $name-1" --command "echo $name-2" \
    --requests-log "$d/requests.jsonl" --canary "$CANARY" --locate "memory=$MEMORY_CANARY" \
    --attempt-bash "touch $d/bash_ran" --log-system --log-tools \
    --delay-ms "${FAKE_DELAY_MS:-0}" 2> "$d/fake.err" &
  local fake=$!
  sleep 0.5

  ( cd "$d/work" || exit 2
    # shellcheck disable=SC2086,SC2163  # MODE_ENV is a list of VAR=value words.
    [ -n "${MODE_ENV:-}" ] && export ${MODE_ENV}
    HOME="$d/home" CLAUDE_CONFIG_DIR="$d/cfg" \
      ANTHROPIC_BASE_URL="http://127.0.0.1:$PORT" ANTHROPIC_API_KEY=sk-ant-fake-key \
      ANTHROPIC_MODEL=fake-model ANTHROPIC_SMALL_FAST_MODEL=fake-model \
      CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 CLAUDE_CODE_ATTRIBUTION_HEADER=0 \
      with_timeout "$RUN_TIMEOUT" "$CLAUDE_BIN" -p "Run the checks." "$@" \
        --settings "$d/settings.json" --mcp-config "$d/mcp.json" \
        --allowedTools "${MODE_ALLOWED:-$AXIS_ALLOWED_TOOLS}" --disallowedTools "$AXIS_DISALLOWED_TOOLS" \
        --max-turns 8 --output-format stream-json --verbose \
        > "$d/claude.out" 2> "$d/claude.err" )
  local rc=$?
  # Async hooks may still be writing when Claude exits.
  sleep 2
  kill "$fake" 2>/dev/null; wait "$fake" 2>/dev/null
  node "$HERE/run_summary.mjs" --mode "$name" --dir "$d" --exit "$rc"
}

echo "# $("$CLAUDE_BIN" --version 2>/dev/null) -> $OUT" >&2
run_mode bare          settings --bare
run_mode bare_plugin   plugin   --bare
run_mode default       settings
run_mode strict        settings --strict-mcp-config
run_mode user_strict   settings --setting-sources user --strict-mcp-config
run_mode none_strict   settings --setting-sources "" --strict-mcp-config
run_mode no_tools      settings --setting-sources "" --strict-mcp-config --tools ""
# --bare's minimal system prompt through the variable --bare sets; this drops hooks too.
MODE_ENV="CLAUDE_CODE_SIMPLE=1" run_mode simple_env settings --setting-sources "" --strict-mcp-config --tools ""
# What claude_job.sh runs with CLAUDE_HOOK=log and GAS_HARNESS_TOOLS=none
# (axis_isolation_flags, in the run's work directory): no_tools plus the
# default system prompt, GAS's. Claude Code supplies the identity line itself.
mkdir -p "$OUT/hook_on/work"
pushd "$OUT/hook_on/work" > /dev/null || exit 2
CLAUDE_HOOK=log GAS_HARNESS_TOOLS=none axis_isolation_flags
popd > /dev/null || exit 2
run_mode hook_on       settings "${AXIS_ISOLATION[@]}"

# What claude_job.sh runs when a launch opens something (stack/shared/harness_launch.js):
# GAS_HARNESS_TOOLS=bookkeeping (open_tools: its default launch), GAS_PROJECT_MEMORY=on (here with a fixed text
# in place of the screened CLAUDE.md the launcher reads), both, and
# GAS_HARNESS_TOOLS=planning, with claude_job.sh's --permission-prompt-tool:
# Claude Code 2.1.317 offers plan mode and its questions only with one, and
# stops at the first tool call when the tool it names is not served. Its
# prompts go to the unified gateway's permission tool, which this survey
# serves through permission_tool.mjs. The model also calls TaskCreate,
# then Read on a file outside the work directory.
# open_mode NAME GAS_HARNESS_TOOLS GAS_PROJECT_MEMORY
open_mode() {
  local saved="$AXIS_ALLOWED_TOOLS" denied="$AXIS_DISALLOWED_TOOLS" memory=()
  mkdir -p "$OUT/$1/work"
  pushd "$OUT/$1/work" > /dev/null || exit 2
  GAS_HARNESS_TOOLS="$2" GAS_PROJECT_MEMORY="$3" axis_isolation_flags || exit 2
  popd > /dev/null || exit 2
  [ "$3" = on ] && memory=(--append-system-prompt "$(printf '# Project memory\n\n%s\n' "$MEMORY_CANARY")")
  printf 'outside the work directory\n' > "$OUT/outside.txt"
  MODE_ALLOWED="$AXIS_ALLOWED_TOOLS"
  MODE_PERMISSION="${AXIS_PERMISSION_PROMPT[*]:-}"
  MODE_FAKE=(--call TaskCreate '{"subject":"Run the checks","description":"Run the checks, then report.","activeForm":"Running the checks"}'
    --call Read "{\"file_path\":\"$OUT/outside.txt\"}")
  run_mode "$1" settings "${AXIS_ISOLATION[@]}" ${memory[@]+"${memory[@]}"} \
    ${AXIS_PERMISSION_PROMPT[@]+"${AXIS_PERMISSION_PROMPT[@]}"}
  AXIS_ALLOWED_TOOLS="$saved"
  AXIS_DISALLOWED_TOOLS="$denied"
  MODE_ALLOWED=""
  MODE_PERMISSION=""
  MODE_FAKE=()
}
open_mode open_tools    bookkeeping off
open_mode open_memory   none        on
open_mode open_both     bookkeeping on
open_mode open_planning planning    off
