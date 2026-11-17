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
# GAS_DELEGATE=on: the gateway also serves delegate, its governed subagents
# (gateway/subagent.js); Task and Agent stay disallowed. platforms/windows/gas.ps1
# reads the default above from this file's text, so it stays a literal.
if [ "${GAS_DELEGATE:-off}" = on ]; then
  case ",$AXIS_ALLOWED_TOOLS," in
    *,mcp__axis__delegate,*) ;;
    *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,mcp__axis__delegate" ;;
  esac
fi
# The gateway serves web_fetch wherever a catalog row names sites
# (gateway/web_fetch.js); Claude Code's own WebFetch stays disallowed.
case ",$AXIS_ALLOWED_TOOLS," in
  *,mcp__axis__web_fetch,*) ;;
  *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,mcp__axis__web_fetch" ;;
esac

# Also the gateway's file tools, each a governed call like run
# (gateway/tool_plane/file_tools.js), unless GAS_FILE_TOOLS=off: the unified
# gateway serves them under the same setting. Claude Code's own Read, Write,
# Edit, Glob and Grep stay disallowed below.
# shellcheck disable=SC2034
AXIS_FILE_TOOLS="mcp__axis__read,mcp__axis__write,mcp__axis__edit,mcp__axis__glob,mcp__axis__grep"
if [ "${GAS_FILE_TOOLS:-on}" != off ]; then
  for _t in ${AXIS_FILE_TOOLS//,/ }; do
    case ",$AXIS_ALLOWED_TOOLS," in
      *",$_t,"*) ;;
      *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,$_t" ;;
    esac
  done
  unset _t
fi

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

# Never let ~/.claude/settings.json be the config dir. Product launches must
# call this; interactive `claude` without it is out of product. The sealed
# directory starts with the first-run theme and welcome answered, as
# shared/harness_config.js seeds one; nothing that grants trust is.
axis_seal_config() {
  if [ -z "${CLAUDE_CONFIG_DIR:-}" ]; then
    # shellcheck disable=SC2034
    AXIS_SEALED_CONFIG="$(mktemp -d "${TMPDIR:-/tmp}/cc-config.XXXXXX")"
    export CLAUDE_CONFIG_DIR="$AXIS_SEALED_CONFIG"
    (umask 077 && printf '{\n  "hasCompletedOnboarding": true,\n  "theme": "dark"\n}\n' > "$AXIS_SEALED_CONFIG/.claude.json")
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
  axis_isolation_flags
  axis_wrap_required_gate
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
  HARNESS_ARGV="$(python3 -c 'import json, sys
prompt, allowed, disallowed = sys.argv[1:4]
print(json.dumps(["/harness/bin/claude", "-p", prompt,
  "--bare", "--mcp-config", "/home/harness/.mcp.json",
  "--allowedTools", allowed, "--disallowedTools", disallowed,
  "--permission-mode", "acceptEdits"]))' "$1" "$AXIS_ALLOWED_TOOLS" "$AXIS_DISALLOWED_TOOLS")" || return 2
  export HARNESS_ARGV
}

# HARNESS_ARGV for HARNESS_IN_VM=1 with HARNESS_TTY=1: the same claude and
# tool lists without a prompt, so it starts Claude Code's own interface, in
# the permission mode the developer names (default: default), never
# bypassPermissions. --strict-mcp-config: the gateway's server, from
# --mcp-config, is its only one, and it does not take the .mcp.json the runner
# writes in its working directory for a project's, to approve.
# GAS_NATIVE_FILE_TOOLS=staged: Claude Code's own Read, Edit and Write work on
# its view, judged by the gateway, and its Bash calls are run by GAS for it
# (gateway/tool_plane/native_bash.js; the harness itself starts no process).
# --bare never offers Write, so the launch takes the flags that keep a
# project's hooks, settings, MCP servers and CLAUDE.md out as --bare does
# (native file tools Phase 0, batch C), offers those four tools and no other
# built-in one, and no longer disallows them. native_denied and native_bash
# only answer for a call GAS already decided or ran, so Claude Code asks
# nothing before them.
#   axis_guest_claude_tty_argv [<permission mode>]
axis_guest_claude_tty_argv() {
  local mode="${1:-default}"
  if [ "$mode" = "bypassPermissions" ]; then
    echo "[gating] FAIL: the harness's own interface never runs in bypassPermissions" >&2
    return 2
  fi
  HARNESS_ARGV="$(python3 -c 'import json, sys
mode, allowed, disallowed, native = sys.argv[1:5]
mcp = ["--mcp-config", "/home/harness/.mcp.json"]
if native == "staged":
    isolation = ["--setting-sources", "", "--strict-mcp-config", "--tools", "Read,Edit,Write,Bash", *mcp]
    disallowed = ",".join(t for t in disallowed.split(",") if t not in ("Read", "Edit", "Write", "Bash"))
    granted = allowed.split(",")
    allowed = ",".join(granted + [t for t in ("mcp__axis__native_denied", "mcp__axis__native_bash") if t not in granted])
else:
    isolation = ["--bare", *mcp, "--strict-mcp-config"]
print(json.dumps(["/harness/bin/claude", *isolation,
  "--allowedTools", allowed, "--disallowedTools", disallowed,
  "--permission-mode", mode]))' "$mode" "$AXIS_ALLOWED_TOOLS" "$AXIS_DISALLOWED_TOOLS" "${GAS_NATIVE_FILE_TOOLS:-off}")" || return 2
  export HARNESS_ARGV
}
