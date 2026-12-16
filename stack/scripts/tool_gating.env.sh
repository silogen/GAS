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
# runs this file in Git for Windows' bash for its lists.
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
# And open_pull_request wherever a catalog row grants repo.pull_request
# (gateway/pull_request.js); each one waits for the approver.
case ",$AXIS_ALLOWED_TOOLS," in
  *,mcp__axis__open_pull_request,*) ;;
  *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,mcp__axis__open_pull_request" ;;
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
_AXIS_GATING_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# GAS_WEBSEARCH_KEY_FILE set: the gateway serves web_search wherever a catalog
# row names a search provider (gateway/web_search.js); WebSearch stays disallowed.
if [ -n "${GAS_WEBSEARCH_KEY_FILE:-}" ]; then
  case ",$AXIS_ALLOWED_TOOLS," in
    *,mcp__axis__web_search,*) ;;
    *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,mcp__axis__web_search" ;;
  esac
fi

# GAS_TURN_STAGING (on unless it says off, as shared/turn_staging.js reads
# it): the gateway serves release, adopt and restore
# (gateway/staging_plane.js); without release a turn's changes never reach
# the head the developer pulls.
_staging="$(printf '%s' "${GAS_TURN_STAGING:-}" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
if [ "$_staging" != off ]; then
  for _t in mcp__axis__release mcp__axis__adopt mcp__axis__restore; do
    case ",$AXIS_ALLOWED_TOOLS," in
      *",$_t,"*) ;;
      *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,$_t" ;;
    esac
  done
  unset _t
fi
unset _staging

# Disallow every built-in that can touch the machine, reach outside or spawn a
# subagent that would bypass the connector, by its name and by each legacy name
# Claude Code maps to it (CLAUDE_CODE_LEGACY_TOOL_NAMES in shared/ingress.js),
# and the todo list, which a launch that opens it takes off (axis_harness_tools).
# Since 2.1.295 Claude Code holds a legacy name to this list and --tools as it
# holds the tool's own name; 2.1.121 ran KillShell, AgentOutputTool,
# BashOutputTool and Brief past both.
# shellcheck disable=SC2034
AXIS_DISALLOWED_TOOLS="${AXIS_DISALLOWED_TOOLS:-Task,Agent,Bash,BashOutput,BashOutputTool,AgentOutputTool,TaskOutput,KillShell,KillBash,TaskStop,Monitor,Read,Write,Edit,MultiEdit,NotebookEdit,NotebookRead,Glob,Grep,WebFetch,WebSearch,ToolSearch,Skill,Workflow,CronCreate,CronDelete,CronList,EnterWorktree,ExitWorktree,ScheduleWakeup,RemoteTrigger,SendMessage,SendUserMessage,Brief,ListAgents,ListPeers,ListMcpResources,ListMcpResourcesTool,ReadMcpResource,ReadMcpResourceTool,ReadMcpResourceDir,ReadMcpResourceDirTool,RefreshMcpTools,ReportFindings,PushNotification,ReadNotifications,SendFeedback,Artifact,Projects,ClaudeDesign,DesignSync,ProposeSkills,ProposeGoal,ShowOnboardingRolePicker,OfferChromeSetup,TaskCreate,TaskGet,TaskList,TaskUpdate}"

# Known-good Claude Code pin (warn only — pin is not proof of gating). The
# same release is pinned in stack/harness/releases.json, where the gateway
# places every model call by its release (shared/harness_release.js).
# shellcheck disable=SC2034
CLAUDE_KNOWN_GOOD="${CLAUDE_KNOWN_GOOD:-2.1.317}"

# What every launch sets in Claude Code's environment: no experimental betas,
# which keeps a request to what LLM gateways take (under stream-json, 2.1.317
# otherwise asks for thinking display "updates", which the Azure-hosted
# frontier refuses), and no tool search, so what a launch offers is listed up
# front instead of behind ToolSearch. A launch that opens the todo list also
# gets it whatever the model (axis_harness_tools); Claude Code offers it on
# some models only. The guest gets these in --settings (axis_guest_claude_argv).
# shellcheck disable=SC2034
AXIS_CLAUDE_ENV=(CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1 ENABLE_TOOL_SEARCH=false)

# No deferred tool loading, whatever the release. The gateway serves no tool
# search, so a release that holds tools back until one would hide run from the
# model: 2.1.316 does, and offers a stub for it (DeferredToolPlaceholder) that
# --tools does not close. With this set, 2.1.316 offers run up front and no
# stub, and 2.1.121 qualifies exactly as without it (Halo run 2). The harness
# in the session VM gets it in its --settings (axis_guest_claude_argv).
export ENABLE_TOOL_SEARCH=false

# Claude Code's own tools a launch may offer besides the gateway's, nothing
# that runs, writes or sends:
#   GAS_HARNESS_TOOLS=bookkeeping  the model's own notes (its todo list: TaskCreate,
#                                  TaskGet, TaskList, TaskUpdate); the default
#   GAS_HARNESS_TOOLS=none         none of them: the launch is --bare
#   GAS_HARNESS_TOOLS=planning     also its questions and plan mode, as a front
#                                  end to GAS's planning: the gateway's
#                                  permission tool takes Claude Code's prompts
#                                  (--permission-prompt-tool) to GAS's approver.
#                                  Needs the unified gateway with GAS_PLANNING=on.
# HARNESS_TODO_TOOLS and HARNESS_PLANNING_TOOLS in shared/ingress.js are the
# two lists, which the gateway's strict modes let through.
#
# Planning itself is the gateway's submit_plan and ask_user, the same for any
# harness. They are allowed whenever planning is on (GAS_PLANNING or
# GAS_PLAN_FIRST, the gateway's settings, or GAS_HARNESS_TOOLS=planning),
# whatever else the launch offers; without the front end it works the same.
# shellcheck disable=SC2034
AXIS_HARNESS_BOOKKEEPING="TaskCreate,TaskGet,TaskList,TaskUpdate"
# shellcheck disable=SC2034
AXIS_HARNESS_PLANNING="TaskCreate,TaskGet,TaskList,TaskUpdate,AskUserQuestion,EnterPlanMode,ExitPlanMode"
# shellcheck disable=SC2034
AXIS_PLANNING_GATEWAY_TOOLS="mcp__axis__submit_plan,mcp__axis__ask_user"
# The registry hop's tool (GAS_REGISTRY_HOP=on, the gateway's setting): the
# gateway installs packages; the harness only asks.
# shellcheck disable=SC2034
AXIS_REGISTRY_GATEWAY_TOOLS="mcp__axis__install_packages"
# Services (GAS_SERVICE_PORTS=on, the gateway's setting): the gateway starts
# and stops them; the harness only asks.
# shellcheck disable=SC2034
AXIS_SERVICE_GATEWAY_TOOLS="mcp__axis__open_service,mcp__axis__close_service"

# Whether this launch plans through GAS.
axis_planning_on() {
  [ "${GAS_PLANNING:-off}" = on ] || [ "${GAS_PLAN_FIRST:-off}" = on ] || [ "${GAS_HARNESS_TOOLS:-bookkeeping}" = planning ]
}

# Whether this launch looks for GAS's skill set (stack/shared/skills.js):
# GAS_SKILLS=on, or auto, the default, with a set named in GAS_SKILLS_DIR; or
# for the developer's own (stack/shared/developer_skills.js):
# GAS_DEVELOPER_SKILLS=on.
axis_skills_on() {
  [ "${GAS_SKILLS:-auto}" = on ] || { [ "${GAS_SKILLS:-auto}" = auto ] && [ -n "${GAS_SKILLS_DIR:-}" ]; } ||
    [ "${GAS_DEVELOPER_SKILLS:-off}" = on ]
}

# GAS_HARNESS_TOOLS (bookkeeping, the default, none or planning) sets
# AXIS_HARNESS_TOOLS, adds those tools (and, when planning is on, the
# gateway's planning tools) to AXIS_ALLOWED_TOOLS and takes them off
# AXIS_DISALLOWED_TOOLS, and sets AXIS_HARNESS_ENV (the todo list on any
# model) and AXIS_PERMISSION_PROMPT, the flag claude_job.sh adds for
# planning's front end. Any other value fails.
axis_harness_tools() {
  AXIS_PERMISSION_PROMPT=()
  # shellcheck disable=SC2034
  AXIS_HARNESS_ENV=()
  local add
  case "${GAS_HARNESS_TOOLS:-bookkeeping}" in
    none) AXIS_HARNESS_TOOLS="" ;;
    bookkeeping) AXIS_HARNESS_TOOLS="$AXIS_HARNESS_BOOKKEEPING" ;;
    planning)
      AXIS_HARNESS_TOOLS="$AXIS_HARNESS_PLANNING"
      # shellcheck disable=SC2034
      AXIS_PERMISSION_PROMPT=(--permission-prompt-tool mcp__axis__permission)
      ;;
    *)
      echo "[gating] FAIL: GAS_HARNESS_TOOLS must be none, bookkeeping or planning, got ${GAS_HARNESS_TOOLS}" >&2
      return 2
      ;;
  esac
  if [ -n "$AXIS_HARNESS_TOOLS" ]; then
    # shellcheck disable=SC2034
    AXIS_HARNESS_ENV=(CLAUDE_CODE_ENABLE_TODO_TOOLS=1)
    local kept="" d
    for d in ${AXIS_DISALLOWED_TOOLS//,/ }; do
      case ",$AXIS_HARNESS_TOOLS," in
        *",$d,"*) ;;
        *) kept="${kept:+$kept,}$d" ;;
      esac
    done
    AXIS_DISALLOWED_TOOLS="$kept"
  fi
  add="$AXIS_HARNESS_TOOLS"
  axis_planning_on && add="$add,$AXIS_PLANNING_GATEWAY_TOOLS"
  [ "${GAS_REGISTRY_HOP:-off}" = on ] && add="$add,$AXIS_REGISTRY_GATEWAY_TOOLS"
  [ "${GAS_SERVICE_PORTS:-off}" = on ] && add="$add,$AXIS_SERVICE_GATEWAY_TOOLS"
  local t
  for t in ${add//,/ }; do
    case ",$AXIS_ALLOWED_TOOLS," in
      *",$t,"*) ;;
      *) AXIS_ALLOWED_TOOLS="$AXIS_ALLOWED_TOOLS,$t" ;;
    esac
  done
}

# GAS_HARNESS_PROMPT (gas, the default, minimal or native) sets
# AXIS_HARNESS_PROMPT: the system prompt Claude Code gets
# (stack/shared/harness_prompt.js). Any other value fails.
axis_harness_prompt() {
  case "${GAS_HARNESS_PROMPT:-gas}" in
    minimal | native | gas) AXIS_HARNESS_PROMPT="${GAS_HARNESS_PROMPT:-gas}" ;;
    *)
      echo "[gating] FAIL: GAS_HARNESS_PROMPT must be minimal, native or gas, got ${GAS_HARNESS_PROMPT}" >&2
      return 2
      ;;
  esac
}

# GAS's prompt for a launch here: the planned file (GAS_SYSTEM_PROMPT_FILE), or
# the same text from harness_launch.mjs for a probe that has no plan. A launch
# through an MCP config sets AXIS_MCP_CONFIG to it, so the prompt names the
# tools that server serves (the stdio connector: run alone).
axis_gas_prompt() {
  if [ -n "${GAS_SYSTEM_PROMPT_FILE:-}" ]; then
    cat "$GAS_SYSTEM_PROMPT_FILE"
  else
    node "$_AXIS_GATING_DIR/harness_launch.mjs" prompt --cwd "$(pwd -P)" ${AXIS_MCP_CONFIG:+--mcp-config "$AXIS_MCP_CONFIG"}
  fi
}

# How Claude Code is kept from settings, MCP servers and built-in tools the
# launcher did not choose, with the environment every launch sets
# (AXIS_CLAUDE_ENV, AXIS_HARNESS_ENV) exported; call it in the directory
# Claude Code runs in.
# --bare skips the PreToolUse hook, offers no built-in tool at all and has its
# own minimal system prompt, so a launch that passes anything of its own
# (CLAUDE_HOOK=log, the bookkeeping tools, which the default launch offers,
# project memory, GAS's skills, a system prompt other than the minimal one)
# gets the same isolation flag by flag, with the prompt GAS_HARNESS_PROMPT
# names: minimal, --bare's (see claude_job.sh); native, Claude Code's own; gas,
# GAS's. GAS_HARNESS_TOOLS=none with nothing else is --bare. Fails on a
# GAS_HARNESS_TOOLS or GAS_HARNESS_PROMPT it does not know.
axis_isolation_flags() {
  axis_harness_tools || return 2
  axis_harness_prompt || return 2
  export "${AXIS_CLAUDE_ENV[@]}" ${AXIS_HARNESS_ENV[@]+"${AXIS_HARNESS_ENV[@]}"}
  if [ "${CLAUDE_HOOK:-off}" = log ] || [ -n "$AXIS_HARNESS_TOOLS" ] || [ "${GAS_PROJECT_MEMORY:-off}" = on ] ||
    axis_skills_on || [ "$AXIS_HARNESS_PROMPT" != minimal ]; then
    # shellcheck disable=SC2034
    AXIS_ISOLATION=(--setting-sources "" --strict-mcp-config --tools "$AXIS_HARNESS_TOOLS")
    case "$AXIS_HARNESS_PROMPT" in
      minimal) AXIS_ISOLATION+=(--system-prompt "$(printf 'CWD: %s\nDate: %s' "$(pwd -P)" "$(date +%F)")") ;;
      gas)
        local text
        text="$(axis_gas_prompt)" && [ -n "$text" ] || {
          echo "[gating] FAIL: GAS_HARNESS_PROMPT=gas, and GAS's prompt cannot be read" >&2
          return 2
        }
        AXIS_ISOLATION+=(--system-prompt "$text")
        ;;
    esac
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
  axis_isolation_flags || return 2
  axis_wrap_required_gate || return 2
}

# What a launch appends to Claude Code's system prompt, as claude_job.sh does
# for a host launch: the project memory, then GAS's skills list, then the
# developer's skills list, with a blank line between.
#   axis_append_text MEMORY_FILE SKILLS_FILE DEVELOPER_SKILLS_FILE
axis_append_text() {
  local text="" f
  for f in "$@"; do
    [ -n "$f" ] && text="${text:+$text$'\n\n'}$(cat "$f")"
  done
  printf '%s' "$text"
}

# HARNESS_ARGV for HARNESS_IN_VM=1: the claude on the read-only harness drive
# (pack_claude_harness_tree.sh), one prompt, the same tool lists as a host
# launch, MCP over HTTP to the gateway. The gateway refuses to start without
# a HARNESS_ARGV.
#
# What the launch opens of Claude Code is a host launch's, in the guest's own
# directory (HARNESS_CWD): GAS_HARNESS_TOOLS flag by flag instead of --bare,
# planning's permission tool, and GAS_PROJECT_MEMORY, which harness_launch.mjs
# reads and screens here, on the host, from the work's checkout (WORKDIR, else
# this directory), and which goes into the argv the harness receipt covers.
# GAS_HARNESS_PROMPT=gas passes GAS's prompt, planned here for the guest's
# directory, and native none, so the guest runs Claude Code's own. GAS's skill
# set is planned here too, for /skills, the helper's read-only drive: the
# launcher asks the helper at SANDBOX_SOCKET what its drive holds, and a set
# that misses its pin asks a person through APPROVER_GATEWAY_SOCKET before the
# launch goes on without it. The list follows the memory in the one
# --append-system-prompt (axis_append_text).
# Memory plans the guest's conversation (work_conversation.mjs, unless
# GAS_CONVERSATION=off): its directory beside the ledger keeps the work's pin,
# and the guest runs under its id. Its transcript stays in the VM, so each
# launch starts the conversation afresh and the pin goes on with the work.
# The guest's environment is the gateway's, so what a launch sets in Claude
# Code's environment (AXIS_CLAUDE_ENV, AXIS_HARNESS_ENV, and planning's MCP
# tool timeout) comes in Claude Code's own --settings. So does the model the
# launch names (MODEL, as claude_job.sh, else ANTHROPIC_MODEL), with --model:
# Claude Code shapes a request for the model it is told, and the gateway only
# renames it (2.1.317 left on its default sends a system role Sonnet 4.6
# refuses). HARNESS_ARGV reaches the gateway as one environment string, which
# Linux caps, as it caps each argument, at 128 KiB: a launch past that stops.
# Exports GAS_HARNESS_LAUNCH and GAS_HARNESS_CONVERSATION_ID for the gateway
# started after it.
#   axis_guest_claude_argv "<prompt>"
axis_guest_claude_argv() {
  if [ -z "${1:-}" ]; then
    echo "[gating] FAIL: axis_guest_claude_argv needs the prompt the guest claude runs (-p)" >&2
    return 2
  fi
  axis_guest_launch || return 2
  # The prompt and the appended text come on stdin, so their size is checked
  # here instead of failing python's own start.
  HARNESS_ARGV="$(printf '%s\0%s' "$1" "$AXIS_GUEST_APPEND" | python3 -c 'import json, sys
allowed, disallowed, session, timeout, model = sys.argv[1:6]
env = dict(kv.split("=", 1) for kv in sys.argv[6].split(",") if kv)
prompt, append = sys.stdin.buffer.read().decode("utf-8", "surrogateescape").split("\0", 1)
argv = ["/harness/bin/claude", "-p", prompt, *sys.argv[7:]]
if model:
    argv += ["--model", model]
    env.update({k: model for k in ("ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
                                   "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL")})
if append:
    argv += ["--append-system-prompt", append]
if session:
    argv += ["--session-id", session]
if timeout:
    env["MCP_TOOL_TIMEOUT"] = timeout
argv += ["--settings", json.dumps({"env": env}),
  "--mcp-config", "/home/harness/.mcp.json",
  "--allowedTools", allowed, "--disallowedTools", disallowed,
  "--permission-mode", "acceptEdits"]
out = json.dumps(argv, ensure_ascii=False)
# Linux caps one argument, and one environment string, at 128 KiB with its NUL.
limit = 128 * 1024 - 1
longest = max(len(a.encode("utf-8", "surrogateescape")) for a in argv)
whole = len(("HARNESS_ARGV=" + out).encode("utf-8", "surrogateescape"))
if max(longest, whole) > limit:
    sys.exit(f"[gating] FAIL: the guest launch is {whole} bytes as HARNESS_ARGV, its longest argument {longest}: "
        f"past the {limit + 1} bytes Linux allows one argument or environment string. "
        "Shorten the prompt, the project memory or the skill set")
print(out)' "$AXIS_ALLOWED_TOOLS" "$AXIS_DISALLOWED_TOOLS" "$AXIS_GUEST_SESSION" "$AXIS_GUEST_TIMEOUT" \
    "${MODEL:-${ANTHROPIC_MODEL:-}}" \
    "$(IFS=,; printf '%s' "${AXIS_CLAUDE_ENV[*]}${AXIS_HARNESS_ENV[*]:+,${AXIS_HARNESS_ENV[*]}}")" \
    "${AXIS_GUEST_ISOLATION[@]}" ${AXIS_PERMISSION_PROMPT[@]+"${AXIS_PERMISSION_PROMPT[@]}"})" || return 2
  export HARNESS_ARGV
}

# What a guest launch opens, for axis_guest_claude_argv and
# axis_guest_claude_tty_argv alike: sets AXIS_GUEST_ISOLATION, AXIS_GUEST_APPEND
# (project memory and the skills list), AXIS_GUEST_SESSION and
# AXIS_GUEST_TIMEOUT, and exports GAS_HARNESS_LAUNCH and
# GAS_HARNESS_CONVERSATION_ID as the plan gives them.
axis_guest_launch() {
  axis_harness_tools || return 2
  axis_harness_prompt || return 2
  local plan conv_dir="" launch text="" f cwd="${HARNESS_CWD:-/home/harness}"
  AXIS_GUEST_APPEND="" AXIS_GUEST_SESSION="" AXIS_GUEST_TIMEOUT=""
  AXIS_GUEST_ISOLATION=(--bare)
  if [ -n "$AXIS_HARNESS_TOOLS" ] || [ "${GAS_PROJECT_MEMORY:-off}" != off ] || [ "$AXIS_HARNESS_PROMPT" != minimal ] || axis_skills_on; then
    # Memory and project skills alike pin the work's commit in its conversation.
    if { [ "${GAS_PROJECT_MEMORY:-off}" = on ] || [ "${GAS_DEVELOPER_SKILLS:-off}" = on ]; } && [ "${GAS_CONVERSATION:-on}" != off ]; then
      plan="$(node "$_AXIS_SCRIPTS/work_conversation.mjs" plan)" || {
        echo "[gating] FAIL: cannot plan the guest's conversation (GAS_CONVERSATION=off skips it)" >&2
        return 2
      }
      conv_dir="$(eval "$plan"; printf '%s' "$CLAUDE_CONFIG_DIR")"
      AXIS_GUEST_SESSION="$(eval "$plan"; printf '%s' "$GAS_HARNESS_CONVERSATION_ID")"
      export GAS_HARNESS_CONVERSATION_ID="$AXIS_GUEST_SESSION"
    fi
    launch="$(CLAUDE_CONFIG_DIR="$conv_dir" GAS_HARNESS_CONVERSATION_ID="$AXIS_GUEST_SESSION" HARNESS_IN_VM=1 \
      node "$_AXIS_SCRIPTS/harness_launch.mjs" plan --workdir "${WORKDIR:-$(pwd -P)}" --prompt-cwd "$cwd")" || {
      echo "[gating] FAIL: cannot plan what the guest launch opens (GAS_HARNESS_TOOLS, GAS_PROJECT_MEMORY, GAS_HARNESS_PROMPT, GAS_SKILLS)" >&2
      return 2
    }
    GAS_PROJECT_MEMORY_FILE=""
    GAS_SKILLS_FILE=""
    GAS_DEVELOPER_SKILLS_FILE=""
    GAS_SYSTEM_PROMPT_FILE=""
    eval "$launch"
    AXIS_GUEST_APPEND="$(axis_append_text "$GAS_PROJECT_MEMORY_FILE" "$GAS_SKILLS_FILE" "$GAS_DEVELOPER_SKILLS_FILE")"
    [ -n "$GAS_SYSTEM_PROMPT_FILE" ] && text="$(cat "$GAS_SYSTEM_PROMPT_FILE")"
    for f in "$GAS_PROJECT_MEMORY_FILE" "$GAS_SKILLS_FILE" "$GAS_DEVELOPER_SKILLS_FILE" "$GAS_SYSTEM_PROMPT_FILE"; do
      [ -n "$f" ] && rm -rf "$(dirname "$f")"
    done
  fi
  # A host launch's isolation, flag by flag, with the prompt GAS_HARNESS_PROMPT
  # names, in the guest's directory: native passes none, so Claude Code's own.
  if [ -n "$AXIS_HARNESS_TOOLS" ] || [ "${GAS_PROJECT_MEMORY:-off}" = on ] || [ "$AXIS_HARNESS_PROMPT" != minimal ] || axis_skills_on; then
    AXIS_GUEST_ISOLATION=(--setting-sources "" --strict-mcp-config --tools "$AXIS_HARNESS_TOOLS")
    case "$AXIS_HARNESS_PROMPT" in
      minimal) AXIS_GUEST_ISOLATION+=(--system-prompt "$(printf 'CWD: %s\nDate: %s' "$cwd" "$(date +%F)")") ;;
      gas)
        [ -n "$text" ] || {
          echo "[gating] FAIL: GAS_HARNESS_PROMPT=gas, and the plan gave no prompt for the guest" >&2
          return 2
        }
        AXIS_GUEST_ISOLATION+=(--system-prompt "$text")
        ;;
    esac
  fi
  if axis_planning_on; then AXIS_GUEST_TIMEOUT="${MCP_TOOL_TIMEOUT:-660000}"; fi
}

# HARNESS_ARGV for HARNESS_IN_VM=1 with HARNESS_TTY=1: the same claude, launch
# and tool lists as axis_guest_claude_argv without a prompt, so it starts
# Claude Code's own interface, in the permission mode the developer names
# (default: default), never bypassPermissions. --strict-mcp-config: the
# gateway's server, from --mcp-config, is its only one, and it does not take
# the .mcp.json the runner writes in its working directory for a project's, to
# approve. Exports GAS_HARNESS_LAUNCH and GAS_HARNESS_CONVERSATION_ID as
# axis_guest_claude_argv does.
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
  axis_guest_launch || return 2
  # Staged replaces whatever the launch opened with the four tools on the view.
  # The project's prompt, memory and skill list stay out, as --bare kept them out.
  if [ "${GAS_NATIVE_FILE_TOOLS:-off}" = staged ]; then
    AXIS_GUEST_ISOLATION=(--setting-sources "" --strict-mcp-config --tools "Read,Edit,Write,Bash")
    AXIS_GUEST_APPEND=""
  fi
  HARNESS_ARGV="$(printf '%s' "$AXIS_GUEST_APPEND" | python3 -c 'import json, sys
mode, allowed, disallowed, session, timeout, model, native = sys.argv[1:8]
env = dict(kv.split("=", 1) for kv in sys.argv[8].split(",") if kv)
append = sys.stdin.buffer.read().decode("utf-8", "surrogateescape")
argv = ["/harness/bin/claude", *sys.argv[9:]]
if model:
    argv += ["--model", model]
    env.update({k: model for k in ("ANTHROPIC_MODEL", "ANTHROPIC_SMALL_FAST_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL",
                                   "ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL")})
if append:
    argv += ["--append-system-prompt", append]
if session:
    argv += ["--session-id", session]
if timeout:
    env["MCP_TOOL_TIMEOUT"] = timeout
argv += ["--settings", json.dumps({"env": env}), "--mcp-config", "/home/harness/.mcp.json"]
if "--strict-mcp-config" not in argv:
    argv += ["--strict-mcp-config"]
if native == "staged":
    disallowed = ",".join(t for t in disallowed.split(",") if t not in ("Read", "Edit", "Write", "Bash"))
    granted = allowed.split(",")
    allowed = ",".join(granted + [t for t in ("mcp__axis__native_denied", "mcp__axis__native_bash") if t not in granted])
argv += ["--allowedTools", allowed, "--disallowedTools", disallowed, "--permission-mode", mode]
out = json.dumps(argv, ensure_ascii=False)
limit = 128 * 1024 - 1
longest = max(len(a.encode("utf-8", "surrogateescape")) for a in argv)
whole = len(("HARNESS_ARGV=" + out).encode("utf-8", "surrogateescape"))
if max(longest, whole) > limit:
    sys.exit(f"[gating] FAIL: the guest launch is {whole} bytes as HARNESS_ARGV, its longest argument {longest}: "
        f"past the {limit + 1} bytes Linux allows one argument or environment string. "
        "Shorten the project memory or the skill set")
print(out)' "$mode" "$AXIS_ALLOWED_TOOLS" "$AXIS_DISALLOWED_TOOLS" "$AXIS_GUEST_SESSION" "$AXIS_GUEST_TIMEOUT" \
    "${MODEL:-${ANTHROPIC_MODEL:-}}" "${GAS_NATIVE_FILE_TOOLS:-off}" \
    "$(IFS=,; printf '%s' "${AXIS_CLAUDE_ENV[*]}${AXIS_HARNESS_ENV[*]:+,${AXIS_HARNESS_ENV[*]}}")" \
    "${AXIS_GUEST_ISOLATION[@]}" ${AXIS_PERMISSION_PROMPT[@]+"${AXIS_PERMISSION_PROMPT[@]}"})" || return 2
  export HARNESS_ARGV
}
