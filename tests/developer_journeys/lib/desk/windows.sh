# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash

# The desk driver for native Windows (stack/platforms/windows/README.md): a
# clone where `gas.cmd install` and `gas.cmd start` ran, as the account that
# runs this suite, from Git Bash. Everything is that account's: its GAS home,
# its pipes, its ledger, and `gas.cmd approve`. README.md, "Desk drivers",
# lists what every driver defines.
#
# No journey runs here yet: `gas.cmd start` starts its work in GAS home, not
# on a project, and this suite has no way to type into the session VM's
# terminal. --check still checks the desk.
# shellcheck disable=SC2034  # read by run.sh
DESK_NO_JOURNEYS="gas.cmd starts work in GAS home, not on a project, and the suite cannot type into the session VM's terminal"

[[ "$(uname -s)" == MINGW* ]] && command -v cygpath > /dev/null \
  || die "the windows driver runs in Git Bash on Windows (uname -s: $(uname -s))"
: "${GAS_E2E_STACK:=$(cd "$E2E_HOME/../../stack" && pwd)}"
DESK_GAS="$GAS_E2E_STACK/platforms/windows/gas.cmd"
DESK_HOME="$(cygpath -u "${GAS_HOME:-$USERPROFILE\\.gas}")"
DESK_SESSION="$DESK_HOME/run/session.json"
DESK_LOCK="$DESK_HOME/run/gas-e2e.lock"

desk_unsupported() { echo "the windows driver cannot $1 yet" >&2; return 1; }

# A field of a JSON file gas.ps1 wrote, as UTF-8 bytes ending in LF: Windows
# Python's print() writes CRLF in the console's code page, and the shell
# would keep the CR.
desk_json_field() { # FILE KEY [SUBKEY]
  python3 -c 'import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8-sig"))
for k in sys.argv[2:]:
    if not isinstance(d, dict) or k not in d:
        sys.exit(f"{sys.argv[1]} has no {k}")
    d = d[k]
sys.stdout.buffer.write(("" if d is None else str(d)).encode() + b"\n")' "$@"
}
# A field of the running session's session.json (gas.ps1 writes it at start).
desk_session_field() { # KEY [SUBKEY]
  desk_json_field "$DESK_SESSION" "$@" || { echo "the gateway may have been started by an older gas.ps1: gas.cmd stop, then start" >&2; return 1; }
}

# The desk user and the approver are this account: a Windows desk has no other.
desk_as_dev() { "$@"; }
desk_as_approver() { "$@"; }
desk_dev_home() { echo "$HOME"; }

desk_tmux() { desk_unsupported "drive a terminal"; }
desk_terminal() { desk_unsupported "open a terminal"; }
desk_harness_command() { desk_unsupported "start the harness on a project"; }

desk_approve_wrapper() { # FILE
  printf '#!/bin/sh\nexec %q approve "$@"\n' "$DESK_GAS" > "$1"
  chmod 0755 "$1"
}

# This account's, or "-": every pipe and the ledger are per account.
desk_session_owner() {
  [[ "$("$DESK_GAS" status 2> /dev/null)" =~ gateway\ +running ]] && echo "$USERNAME" || echo -
}
desk_gateway_restart() { desk_unsupported "restart the gateway: gas.cmd start takes the model and catalog the desk was started with"; }
desk_session_idle() { desk_unsupported "tell a session that has not started"; }

desk_ledger() { # ledger.py ARGS, with the ledger path last
  python3 "$E2E_LIB/ledger.py" "$@" "$GAS_E2E_LEDGER"
}
# The catalog the gateway loaded at start: a file changed since then is not
# what it enforces (it grants only what both allow), so that is refused.
desk_catalog() {
  local f want
  f="$(desk_session_field catalog)" && [ -n "$f" ] || { echo "session.json names no catalog" >&2; return 1; }
  want="$(desk_session_field catalog_sha256)" || return 1
  python3 -c 'import hashlib, sys
data = open(sys.argv[1], "rb").read()
if hashlib.sha256(data).hexdigest() != sys.argv[2]:
    sys.exit(f"{sys.argv[1]} changed after gas.cmd start, so the gateway does not enforce it: gas.cmd stop, then start")
sys.stdout.buffer.write(data)' "$f" "$want"
}
# The routing gas.ps1 recorded at start; any other key is not recorded.
desk_gateway_value() { # KEY
  desk_session_field routing "$1"
}
desk_gateway_set() { desk_unsupported "change a gateway setting"; }

desk_preflight() {
  local c status data admin
  for c in python3 git tar sha256sum powershell.exe; do
    command -v "$c" > /dev/null || die "$c is not on Git Bash's PATH"
  done
  [ -f "$DESK_GAS" ] || die "no $DESK_GAS: set GAS_E2E_STACK to the stack of the clone gas.cmd was installed from"
  # The token's groups, as gas.ps1's Test-Elevated reads them.
  admin="$(powershell.exe -NoProfile -NonInteractive -Command \
    '([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)' \
    2> /dev/null | tr -d '\r')" || admin=""
  case "$admin" in
  False) ;;
  True) die "this shell runs as administrator: gas.cmd refuses that, so run run.sh from one that does not" ;;
  *) die "cannot tell whether this shell runs as administrator (powershell.exe printed: ${admin:-nothing})" ;;
  esac
  [ "$GAS_E2E_DESK_USER" = "$USERNAME" ] \
    || die "GAS_E2E_DESK_USER=$GAS_E2E_DESK_USER, but a Windows desk is the account that runs it ($USERNAME)"
  [ -z "${GAS_E2E_APPROVER:-}" ] || [ "$GAS_E2E_APPROVER" = "$USERNAME" ] \
    || die "GAS_E2E_APPROVER=$GAS_E2E_APPROVER, but a Windows desk's approver is its own account ($USERNAME)"
  status="$("$DESK_GAS" status 2>&1)" || die "'gas.cmd status' fails: $status"
  [[ "$status" =~ gateway\ +running ]] || die "the gateway is not running: gas.cmd start first"
  [ -f "$DESK_SESSION" ] || die "no $DESK_SESSION: gas.cmd stop, then start"
  desk_session_field catalog > /dev/null || die "the running gateway's session.json does not name its catalog: gas.cmd stop, then start"
  desk_session_field catalog_sha256 > /dev/null \
    || die "the running gateway's session.json does not record its catalog's digest: gas.cmd stop, then start"
  if [ -z "${GAS_E2E_LEDGER:-}" ]; then
    data="$(desk_session_field data)" || die "the running gateway's session.json does not name its data directory"
    GAS_E2E_LEDGER="$(cygpath -u "$data")/audit.db"
  fi
  export GAS_E2E_LEDGER
  if [ -n "${GAS_E2E_APPROVER:-}" ]; then
    "$DESK_GAS" approve list > /dev/null 2>&1 || die "'gas.cmd approve list' fails: is the approver running?"
  fi
}

# One suite at a time on this account's desk. Git Bash has no flock: the lock
# is a directory made at once, with the pid of the run.sh that holds it.
# Removed when run.sh exits; one left by a run.sh that was killed is removed
# by hand, since no check here can tell it from one whose pid is not written yet.
desk_lock() {
  local pid
  mkdir -p "$DESK_HOME/run"
  if ! mkdir "$DESK_LOCK" 2> /dev/null; then
    pid="$(cat "$DESK_LOCK/pid" 2> /dev/null)" || true
    if [ -n "$pid" ] && ! kill -0 "$pid" 2> /dev/null; then
      echo "$DESK_LOCK is left by run.sh pid $pid, which is gone: remove it if no suite runs on this desk" >&2
    else
      echo "$DESK_LOCK is held by run.sh pid ${pid:-unknown}; wait for it to end" >&2
    fi
    return 1
  fi
  echo "$$" > "$DESK_LOCK/pid"
  trap 'rm -rf "$DESK_LOCK"' EXIT
}

desk_describe() {
  echo "package=$(git -C "$GAS_E2E_STACK" rev-parse --short HEAD 2> /dev/null || echo unknown), $(desk_json_field "$DESK_HOME/vmm/installed.json" tag 2> /dev/null || echo "release unknown")"
  echo "host=$(cmd //c ver | tr -d '\r' | sed '/^$/d'), $(nproc) cpu"
}

desk_end_suite() {
  if [ -z "${GAS_E2E_KEEP:-}" ]; then
    rm -rf "$HOME/gas-e2e/$E2E_SUITE" || true
  fi
}
