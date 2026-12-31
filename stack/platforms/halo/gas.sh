#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# gas: the installed services' commands for the people at the desk, as
# platforms/windows/gas.cmd is on Windows. install_service_accounts.sh puts it
# in /opt/gas/bin and links /usr/local/bin/gas to it.
#
#   gas claude [--new-work | --resume LEASE] [--ceiling ROW,...|none] [--project DIR]
#                                               start your session at the door, or get it
#                                               again, and put this terminal on Claude Code
#                                               in the session microVM; --ceiling names the
#                                               catalog rows the work may reach, as the
#                                               catalog's session block lets you choose;
#                                               --project brings the
#                                               checkout DIR into new work, and writes the
#                                               agent's edits into it while you are attached
#   gas status                                  the services, your session as the door shows it,
#                                               and your work you can resume
#   gas work                                    your work you can resume, the last active first:
#                                               gas claude --resume takes one of these
#   gas ask [list | show ID | answer ID TEXT | approve ID [DIGEST] | deny ID | watch]
#                                               answer your agent's questions and decide what
#                                               your session may decide itself: its plans, and
#                                               turns and pull requests on approver: self rows
#   gas approve [list | approve ID | deny ID | stop SESSION]
#                                               decide held turns and commands (gas-approvers)
#   gas log [SESSION | --last] [--all] [--json] what your sessions did, turn by turn: each command
#                                               and how it ended, what was refused or held, the
#                                               approvals and who answered, what still waits
#   gas help                                    these commands, in a sentence each
#
# gas log reads the ledger snapshot in /var/lib/gas-audit (group gas-audit),
# which the broker refreshes after its checkpoints: its last line says when.
#
# Ctrl-Space detaches from Claude Code, which goes on; gas claude attaches again.
# With --resume, --project only brings edits out, into the checkout that
# started the work; the door refuses any other. Detached, no edits land: gas
# claude --project DIR again brings them, or, in a terminal of its own and not
# while attached, session_door.mjs project watch --project DIR (SETUP.md).
# GAS_DETACH_KEY=ctrl-], say, names another key; Claude Code has a use for
# Ctrl and most letters. A held turn that is yours to approve is asked in the
# gas claude terminal itself, y or n, as gas ask approve would send it;
# GAS_ASK_IN_TERMINAL=off leaves that to gas ask.
# The door reads who you are from the kernel: the session is your account's,
# and only you can attach to it.
set -euo pipefail

OPT="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.." && pwd)"
NODE="$OPT/bin/node"
STACK="$OPT/stack"
DOOR="${GATEWAY_SESSION_DOOR:-/run/gas-session/door.sock}"
die(){ echo "[gas] $*" >&2; exit 2; }

usage(){
  echo "usage: gas claude [--new-work | --resume LEASE] [--ceiling ROW,...|none] [--project DIR] | gas status | gas work | gas approve [list | approve ID | deny ID | stop SESSION] | gas ask [list | show ID | answer ID TEXT | approve ID [DIGEST] | deny ID | watch] | gas log [SESSION | --last] [--all] [--json] | gas help" >&2
  exit 2
}

help(){
  cat <<'EOF'
gas: Claude Code under GAS, on this desk.

  gas claude              start your session and put this terminal on Claude Code in the
                          session microVM (Ctrl-Space detaches; gas claude attaches again)
  gas claude --project DIR
                          bring the checkout DIR into new work; the agent's edits come
                          back into it while you are attached
  gas claude --resume LEASE
                          carry on with earlier work (gas work lists it)
  gas status              the services, your session, and your work you can resume
  gas ask                 your agent's questions and plans, and what you may approve
  gas ask watch           stay open and ring for each new question, plan or held turn
  gas log                 your sessions; gas log SESSION tells one turn by turn
  gas approve             for approvers: decide held turns and commands

Every command the agent runs goes through GAS: sandboxed, checked, and
recorded in the ledger. A turn that needs more than it was given waits for an
approval; gas log shows what is waiting and what to type.
EOF
}

in_group(){ id -nG | tr ' ' '\n' | grep -qx "$1"; }

# The services install_service_accounts.sh made here, each with its state.
units(){
  local u
  for u in gas-broker gas-sandbox gas-policy gas-cred gas-gateway gas-approver; do
    [ -f "/etc/systemd/system/$u.service" ] || continue
    printf '  %-13s %s\n' "$u" "$(systemctl is-active "$u.service" 2>/dev/null || true)"
  done
}

check_desk_access(){
  if [ ! -x "$NODE" ] || [ ! -d "$STACK" ]; then
    die "no GAS in $OPT: install it with install_service_accounts.sh"
  fi
  if ! in_group gas-session; then
    if getent group gas-session | cut -d: -f4 | tr ',' '\n' | grep -qx "$(id -un)"; then
      die "$(id -un) joined gas-session at the install: log in again, then run this"
    fi
    die "$(id -un) is not the desk user (group gas-session): the session door is the desk user's"
  fi
}

door_ready(){
  check_desk_access
  # A gateway whose harness exited is replaced by a new one, which has no door for a few seconds.
  local i state
  for i in $(seq 1 60); do
    [ -S "$DOOR" ] && return
    state="$(systemctl is-active gas-gateway.service 2>/dev/null || true)"
    case "$state" in activating | active) ;; *) break ;; esac
    [ "$i" -gt 1 ] || echo "gas: gas-gateway is starting a new session: waiting for its door" >&2
    sleep 0.5
  done
  die "no session door at $DOOR: gas-gateway is $(systemctl is-active gas-gateway.service 2>/dev/null || echo "not installed") (journalctl -u gas-gateway)"
}

cmd="${1:-}"
[ $# -eq 0 ] || shift
case "$cmd" in
  claude)
    # --new-work or --resume LEASE, --ceiling ROWS and --project DIR, each at
    # most once: anything else is refused, not passed on.
    opts="(--new-work or --resume LEASE, --ceiling ROWS, and --project DIR)"
    args=(start --interactive --quiet --door "$DOOR") work="" ceiling="" project="" after=""
    while [ $# -gt 0 ]; do
      case "$1" in
        --new-work|--resume)
          [ -z "$work" ] || die "gas claude: one of --new-work or --resume LEASE ($1 is extra)"
          work="$1"
          if [ "$1" = --new-work ]; then
            args+=(--new-work) after="--new-work takes no argument"
            shift
          else
            if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#-}" != "$2" ]; then die "gas claude: --resume needs a LEASE"; fi
            args+=(--resume "$2") after="--resume takes one LEASE"
            shift 2
          fi
          ;;
        --ceiling)
          [ -z "$ceiling" ] || die "gas claude: one --ceiling ROWS (--ceiling is extra)"
          if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#-}" != "$2" ]; then die "gas claude: --ceiling needs ROW,ROW,... or none"; fi
          ceiling="$2"
          args+=(--ceiling "$2") after="--ceiling takes one list of ROWS"
          shift 2
          ;;
        --project)
          [ -z "$project" ] || die "gas claude: one --project DIR (--project is extra)"
          if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#-}" != "$2" ]; then die "gas claude: --project needs a DIR"; fi
          [ -d "$2" ] || die "gas claude: --project $2: not a directory"
          project="$2"
          args+=(--project "$2") after="--project takes one DIR"
          shift 2
          ;;
        --*) die "gas claude: unknown option $1 $opts" ;;
        *)
          [ -z "$after" ] || die "gas claude: $after ($1 is extra)"
          die "gas claude: $1 is not an option $opts"
          ;;
      esac
    done
    if [ ! -t 0 ] || [ ! -t 1 ]; then die "gas claude needs a terminal"; fi
    check_desk_access
    # One wait in the client covers both the old door draining and the new one appearing.
    exec "$NODE" "$STACK/scripts/session_door.mjs" "${args[@]}"
    ;;
  status)
    [ $# -eq 0 ] || usage
    echo "services:"
    units
    if in_group gas-session && [ -S "$DOOR" ]; then
      echo "session:"
      "$NODE" "$STACK/scripts/session_door.mjs" show --door "$DOOR" || true
      echo "work:"
      "$NODE" "$STACK/scripts/session_door.mjs" work --top 5 --door "$DOOR" 2>&1 | sed 's/^/  /' || true
    fi
    ;;
  work)
    [ $# -eq 0 ] || usage
    door_ready
    exec "$NODE" "$STACK/scripts/session_door.mjs" work --door "$DOOR"
    ;;
  approve)
    APPROVER_ADMIN_SOCKET="${APPROVER_ADMIN_SOCKET:-/run/gas-approver/admin.sock}"
    [ -S "$APPROVER_ADMIN_SOCKET" ] || die "no approver at $APPROVER_ADMIN_SOCKET: the install has no --approver"
    in_group gas-approvers || die "$(id -un) is not an approver (group gas-approvers; log in again after the install adds you)"
    export APPROVER_ADMIN_SOCKET
    exec "$NODE" "$STACK/approver/gas-approve.mjs" "${@:-list}"
    ;;
  ask)
    APPROVER_REQUESTER_SOCKET="${APPROVER_REQUESTER_SOCKET:-/run/gas-approver/requester.sock}"
    [ -S "$APPROVER_REQUESTER_SOCKET" ] || die "no approver for developers at $APPROVER_REQUESTER_SOCKET: the install has no --approver"
    in_group gas-session || die "$(id -un) is not the desk user (group gas-session): gas ask answers for the desk user's session"
    # The hints gas-ask prints name this command, as the developer can run it.
    self="$OPT/bin/gas"
    if [ "$(readlink -f "$(command -v gas 2>/dev/null || true)" 2>/dev/null || true)" = "$(readlink -f "$self")" ]; then
      GAS_ASK_COMMAND="gas ask"
    else
      GAS_ASK_COMMAND="$self ask"
    fi
    export APPROVER_REQUESTER_SOCKET GAS_ASK_COMMAND
    exec "$NODE" "$STACK/approver/gas-ask.mjs" "${@:-list}"
    ;;
  log)
    [ -x "$NODE" ] && [ -d "$STACK" ] || die "no GAS in $OPT: install it with install_service_accounts.sh"
    SNAPSHOT="${GAS_AUDIT_SNAPSHOT:-/var/lib/gas-audit/audit.db}"
    in_group gas-audit || die "$(id -un) cannot read the ledger snapshot (group gas-audit; log in again after the install adds you)"
    if [ -e "$SNAPSHOT" ] && [ ! -r "$SNAPSHOT" ]; then
      die "$(id -un) cannot read the ledger snapshot at $SNAPSHOT, though it is there: group gas-audit should be able to read it (ls -l $SNAPSHOT)"
    fi
    [ -r "$SNAPSHOT" ] || die "no ledger snapshot at $SNAPSHOT yet: it appears after the broker's first checkpoint"
    # Your own sessions unless --all or --user NAME says otherwise.
    mine=(--user "$(id -un)")
    for a in "$@"; do case "$a" in --all | --user) mine=() ;; esac; done
    GAS_COMMAND=gas exec "$NODE" "$STACK/scripts/gas_log.mjs" --db "$SNAPSHOT" "${mine[@]}" "$@"
    ;;
  help | --help | -h)
    [ $# -eq 0 ] || usage
    help
    ;;
  *) usage ;;
esac
