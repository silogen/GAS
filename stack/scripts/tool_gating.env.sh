#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Shared Claude Code tool allow/deny lists and product-launch prep.
#
# Flags are an allowlist, not a missing route. Product launches call
# axis_product_launch_prep so CLAUDE_CONFIG_DIR is sealed and wrap-absent
# fails when AXIS_WRAP_REQUIRED is set. See stack/HARDWIRE.md.
#
# Source this from claude_job.sh, attest_tool_gating.sh, halo_claude_*.sh,
# and run_integration.sh so the probe uses the *same* lists as the real task.
#
# shellcheck disable=SC2034
_AXIS_SCRIPTS="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# shellcheck disable=SC2034
AXIS_ALLOWED_TOOLS="${AXIS_ALLOWED_TOOLS:-mcp__axis__run}"

# Disallow every built-in that can touch the machine or spawn a subagent that
# would bypass the connector. Keep in sync with claude_job.sh historically.
# shellcheck disable=SC2034
AXIS_DISALLOWED_TOOLS="${AXIS_DISALLOWED_TOOLS:-Task,Agent,Bash,BashOutput,KillShell,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,SendMessage,TaskCreate,TaskGet,TaskList,TaskUpdate}"

# Known-good Claude Code pin (warn only — pin is not proof of gating).
# shellcheck disable=SC2034
CLAUDE_KNOWN_GOOD="${CLAUDE_KNOWN_GOOD:-2.1.121}"

# Claude Code's own tools that GAS_HARNESS_TOOLS=bookkeeping offers besides the
# gateway's: the model's own notes and the user's answers, nothing that runs,
# writes or sends. HARNESS_BOOKKEEPING_TOOLS in shared/ingress.js is the same
# list, which the gateway's strict modes let through.
# shellcheck disable=SC2034
AXIS_HARNESS_BOOKKEEPING="TodoWrite,AskUserQuestion,ExitPlanMode"

# GAS_HARNESS_TOOLS (none, the default, or bookkeeping) sets AXIS_HARNESS_TOOLS
# and adds those tools to AXIS_ALLOWED_TOOLS. Any other value fails.
axis_harness_tools() {
  case "${GAS_HARNESS_TOOLS:-none}" in
    none) AXIS_HARNESS_TOOLS="" ;;
    bookkeeping) AXIS_HARNESS_TOOLS="$AXIS_HARNESS_BOOKKEEPING" ;;
    *)
      echo "[gating] FAIL: GAS_HARNESS_TOOLS must be none or bookkeeping, got ${GAS_HARNESS_TOOLS}" >&2
      return 2
      ;;
  esac
  local t
  for t in ${AXIS_HARNESS_TOOLS//,/ }; do
    case ",$AXIS_ALLOWED_TOOLS," in
      *",$t,"*) ;;
      *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,$t" ;;
    esac
  done
}

# How Claude Code is kept from settings, MCP servers and built-in tools the
# launcher did not choose; call it in the directory Claude Code runs in.
# --bare skips the PreToolUse hook and offers no built-in tool at all, so a
# launch that passes anything of its own (CLAUDE_HOOK=log, the bookkeeping
# tools, project memory) gets the same isolation flag by flag, with --bare's
# system prompt (see claude_job.sh). Fails on a GAS_HARNESS_TOOLS it does not know.
axis_isolation_flags() {
  axis_harness_tools || return 2
  if [ "${CLAUDE_HOOK:-off}" = log ] || [ -n "$AXIS_HARNESS_TOOLS" ] || [ "${GAS_PROJECT_MEMORY:-off}" = on ]; then
    # shellcheck disable=SC2034
    AXIS_ISOLATION=(--setting-sources "" --strict-mcp-config --tools "$AXIS_HARNESS_TOOLS"
      --system-prompt "$(printf 'CWD: %s\nDate: %s' "$(pwd -P)" "$(date +%F)")")
  else
    # shellcheck disable=SC2034
    AXIS_ISOLATION=(--bare)
  fi
}

# Never let ~/.claude/settings.json be the config dir. Product launches must
# call this; interactive `claude` without it is out of product.
axis_seal_config() {
  if [ -z "${CLAUDE_CONFIG_DIR:-}" ]; then
    # shellcheck disable=SC2034
    AXIS_SEALED_CONFIG="$(mktemp -d "${TMPDIR:-/tmp}/cc-config.XXXXXX")"
    export CLAUDE_CONFIG_DIR="$AXIS_SEALED_CONFIG"
  fi
}

# Wrap-absent must fail the launch when the product requires a wrap.
# CVE-shaped fail-open: empty/off wrap silently becoming "no containment."
axis_wrap_required_gate() {
  case "${AXIS_WRAP_REQUIRED:-}" in
    1 | true | on | yes) ;;
    *) return 0 ;;
  esac
  case "${AXIS_WRAP_AGENT:-}" in
    1 | true | on | yes) return 0 ;;
  esac
  echo "[gating] FAIL: wrap-absent (AXIS_WRAP_REQUIRED=1 but AXIS_WRAP_AGENT is off)" >&2
  return 2
}

# Product default is Stage 3. Explicit 0/false/off/no keeps the host-harness
# path (older Halo e2e). GATEWAY_CHANNEL follows unless already pinned off.
axis_product_stage3_defaults() {
  case "${HARNESS_IN_VM:-}" in
    0 | false | off | no) return 0 ;;
  esac
  export HARNESS_IN_VM="${HARNESS_IN_VM:-1}"
  case "${GATEWAY_CHANNEL:-}" in
    0 | false | off | no) ;;
    *) export GATEWAY_CHANNEL="${GATEWAY_CHANNEL:-1}" ;;
  esac
  export SANDBOX_PROFILE="${SANDBOX_PROFILE:-high_assurance}"
  export SANDBOX_PREWARM="${SANDBOX_PREWARM:-1}"
}

axis_product_launch_prep() {
  axis_product_stage3_defaults
  axis_seal_config
  axis_isolation_flags || return 2
  axis_wrap_required_gate || return 2
}

# HARNESS_ARGV for HARNESS_IN_VM=1: the claude on the read-only harness drive
# (pack_claude_harness_tree.sh), one prompt, the same tool lists as a host
# launch, MCP over HTTP to the gateway. The gateway refuses to start without
# a HARNESS_ARGV.
#   axis_guest_claude_argv "<prompt>"
axis_guest_claude_argv() {
  if [ -z "${1:-}" ]; then
    echo "[gating] FAIL: axis_guest_claude_argv needs the prompt the guest claude runs (-p)" >&2
    return 2
  fi
  # The guest claude starts --bare: what a host launch opens of it is not
  # honored here yet, so a launch asking for it stops instead of running without.
  if [ "${GAS_HARNESS_TOOLS:-none}" != none ] || [ "${GAS_PROJECT_MEMORY:-off}" != off ]; then
    echo "[gating] FAIL: GAS_HARNESS_TOOLS and GAS_PROJECT_MEMORY are host launches for now; the harness in the session VM starts with neither (HARNESS_IN_VM=0 keeps the harness on the host)" >&2
    return 2
  fi
  HARNESS_ARGV="$(python3 -c 'import json, sys
prompt, allowed, disallowed = sys.argv[1:4]
print(json.dumps(["/harness/bin/claude", "-p", prompt,
  "--bare", "--mcp-config", "/home/harness/.mcp.json",
  "--allowedTools", allowed, "--disallowedTools", disallowed,
  "--permission-mode", "acceptEdits"]))' "$1" "$AXIS_ALLOWED_TOOLS" "$AXIS_DISALLOWED_TOOLS")" || return 2
  export HARNESS_ARGV
}
