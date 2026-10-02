#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Shared Claude Code tool allow/deny lists for the deskside gateway.
#
# The security property is "Claude never gets Bash" — only these flags.
# Source this from claude_job.sh, attest_tool_gating.sh, and run_integration.sh
# so the probe uses the *same* lists as the real task.

# shellcheck disable=SC2034
AXIS_ALLOWED_TOOLS="${AXIS_ALLOWED_TOOLS:-mcp__axis__run}"

# Disallow every built-in that can touch the machine or spawn a subagent that
# would bypass the connector. Keep in sync with claude_job.sh historically.
# shellcheck disable=SC2034
AXIS_DISALLOWED_TOOLS="${AXIS_DISALLOWED_TOOLS:-Task,Agent,Bash,BashOutput,KillShell,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,SendMessage,TaskCreate,TaskGet,TaskList,TaskUpdate}"

# Known-good Claude Code pin (warn only — pin is not proof of gating).
# shellcheck disable=SC2034
CLAUDE_KNOWN_GOOD="${CLAUDE_KNOWN_GOOD:-2.1.121}"

# How Claude Code is kept from settings, MCP servers and built-in tools the
# launcher did not choose; call it in the directory Claude Code runs in. With
# CLAUDE_HOOK=log, --bare would also skip the PreToolUse hook, so the same
# isolation comes flag by flag, with --bare's system prompt (see claude_job.sh).
axis_isolation_flags() {
  if [ "${CLAUDE_HOOK:-off}" = log ]; then
    # shellcheck disable=SC2034
    AXIS_ISOLATION=(--setting-sources "" --strict-mcp-config --tools ""
      --system-prompt "$(printf 'CWD: %s\nDate: %s' "$(pwd -P)" "$(date +%F)")")
  else
    # shellcheck disable=SC2034
    AXIS_ISOLATION=(--bare)
  fi
}
