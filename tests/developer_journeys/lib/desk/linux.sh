# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash

# The desk driver for a Linux desk installed as stack/SETUP.md says
# (install_service_accounts.sh): gas-* systemd units, the desk user's `gas`,
# the approver's `gas approve`, and an operator account with sudo, which the
# journeys run as. README.md, "Desk drivers", lists what every driver defines.

: "${GAS_E2E_LEDGER:=/var/lib/gas-broker/audit.db}" "${GAS_E2E_STACK:=/opt/gas/stack}"
DESK_GATEWAY_ENV=/etc/gas/gateway.env
# In /run, where only root makes files, so no account can make it first and
# keep the others out.
DESK_LOCK=/run/gas-e2e.lock

# The desk user's and the approver's commands, as their login shells run them.
desk_as_dev() { sudo -n -iu "$GAS_E2E_DESK_USER" "$@"; }
desk_as_approver() { sudo -n -iu "$GAS_E2E_APPROVER" "$@"; }
desk_dev_home() { getent passwd "$GAS_E2E_DESK_USER" | cut -d: -f6; }

# The desk user's tmux server, on a socket of this suite. A session started
# from their login shell, so `gas` is on its PATH.
desk_tmux() { sudo -n -u "$GAS_E2E_DESK_USER" tmux -L "$E2E_TMUX" "$@"; }
desk_terminal() { # SESSION CMD
  sudo -n -iu "$GAS_E2E_DESK_USER" tmux -L "$E2E_TMUX" new-session -d -s "$1" -x 170 -y 50 "$2"
}

# The desk user's command that starts new work on PROJECT with the harness.
# `gas claude` is the only launch an installed desk has (platforms/halo/gas.sh).
desk_harness_command() { # PROJECT
  case "$HARNESS_ID" in
  claude-code) printf "gas claude --new-work --project '%s'" "$1" ;;
  *) echo "an installed Linux desk starts no $HARNESS_ID: gas has no command for it" >&2; return 1 ;;
  esac
}

# A script that runs `gas approve ARGS` as the approver, for auto-approve.sh.
desk_approve_wrapper() { # FILE
  printf '#!/bin/sh\nexec sudo -n -iu %q gas approve "$@"\n' "${GAS_E2E_APPROVER:-nobody}" > "$1"
  chmod 0755 "$1"
}

# `gas status` as the desk user: whose session is live (session_owner.py).
desk_session_owner() {
  sudo -n -iu "$GAS_E2E_DESK_USER" gas status 2> /dev/null | python3 "$E2E_LIB/session_owner.py"
}
desk_gateway_restart() { sudo -n systemctl restart gas-gateway; }
desk_session_idle() { [[ "$(desk_as_dev gas status 2> /dev/null)" == *'"started": false'* ]]; }

# The ledger, the catalog and the gateway's settings are the operator's: only
# the reads need root.
desk_ledger() { # ledger.py ARGS, with the ledger path last
  sudo -n python3 "$E2E_LIB/ledger.py" "$@" "$GAS_E2E_LEDGER"
}
desk_catalog() { sudo -n cat /etc/gas/catalog.json; }
desk_gateway_value() { # KEY: empty when unset; fails when the settings cannot be read
  local lines
  lines="$(sudo -n cat "$DESK_GATEWAY_ENV")" || { echo "cannot read $DESK_GATEWAY_ENV" >&2; return 2; }
  printf '%s\n' "$lines" | grep -E "^$1=" | tail -1 | cut -d= -f2- || true
}

# Sets KEY=VALUE in gateway.env for this run and puts back what was there at
# cleanup. Values are never printed.
desk_gateway_set() { # KEY VALUE
  local f="$DESK_GATEWAY_ENV" old
  old="$(sudo -n grep -E "^$1=" "$f" | tail -1)" || true
  # Cleanup runs last first: the restart is added first so it follows the put-back.
  # Both are added before the edit, so a failed edit is put back too.
  e2e_on_cleanup "restart the gateway on the restored $f" sudo -n systemctl restart gas-gateway
  if [ -n "$old" ]; then
    e2e_on_cleanup "put back $1 in $f" bash -c "sudo -n sed -i '/^$1=/d' $f && printf '%s\n' \"\$1\" | sudo -n tee -a $f > /dev/null" _ "$old"
  else
    e2e_on_cleanup "remove $1 from $f" sudo -n sed -i "/^$1=/d" "$f"
  fi
  sudo -n sed -i "/^$1=/d" "$f" && printf '%s=%s\n' "$1" "$2" | sudo -n tee -a "$f" > /dev/null
}

# The desk matches what this driver needs, or nothing runs.
desk_preflight() {
  local c status owner
  for c in python3 tmux git tar setsid sha256sum flock; do
    command -v "$c" > /dev/null || die "$c is not installed"
  done
  sudo -n true 2> /dev/null || die "the journeys restart the gateway and read the ledger with sudo: run 'sudo -v' first, or use an operator account with passwordless sudo"
  id "$GAS_E2E_DESK_USER" > /dev/null 2>&1 || die "no account $GAS_E2E_DESK_USER (GAS_E2E_DESK_USER)"
  # Output is captured before matching: grep -q under pipefail would fail the pipe.
  status="$(sudo -n -iu "$GAS_E2E_DESK_USER" gas status 2> /dev/null)" \
    || die "'gas status' fails as $GAS_E2E_DESK_USER: is the desk installed with --desk-user $GAS_E2E_DESK_USER?"
  owner="$(printf '%s\n' "$status" | python3 "$E2E_LIB/session_owner.py")" \
    || die "'gas status' as $GAS_E2E_DESK_USER shows no session: is $GAS_E2E_DESK_USER in gas-session?"
  case "$owner" in
  - | "$GAS_E2E_DESK_USER") ;;
  *) die "another account's session is live on this desk; the journeys restart the gateway and would end it" ;;
  esac
  if [ -n "${GAS_E2E_APPROVER:-}" ]; then
    sudo -n -iu "$GAS_E2E_APPROVER" gas approve list > /dev/null 2>&1 || die "'gas approve list' fails as $GAS_E2E_APPROVER (GAS_E2E_APPROVER): is it in the gas-approvers group?"
  fi
}

# One suite at a time on a desk, whoever runs it: a second one would restart
# the gateway under the first. Held by run.sh until it exits, on the file
# descriptor in E2E_LOCK_FD, which run.sh closes in each journey's subshell so
# that a process left behind does not keep the lock.
desk_lock() {
  command -v flock > /dev/null || { echo "flock is not installed" >&2; return 1; }
  sudo -n sh -c "umask 022; set -C; : > $DESK_LOCK" 2> /dev/null || true
  exec {E2E_LOCK_FD}< "$DESK_LOCK" || { echo "cannot open $DESK_LOCK, which root creates: run 'sudo -v' first" >&2; return 1; }
  flock -n "$E2E_LOCK_FD" || { echo "$DESK_LOCK is held, by another run.sh on this desk or what 'fuser -v $DESK_LOCK' shows; wait for it to end" >&2; return 1; }
}

# What was tested, for build.txt.
desk_describe() {
  echo "package=$(cat "$GAS_E2E_STACK/../.gas-ref" 2> /dev/null || echo unknown)"
  echo "host=$(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), $(nproc) cpu"
}

# After the suite: its terminals, and the desk user's checkouts unless kept.
desk_end_suite() {
  desk_tmux kill-server 2> /dev/null || true
  if [ -z "${GAS_E2E_KEEP:-}" ]; then
    desk_as_dev bash -c "rm -rf ~/gas-e2e/$E2E_SUITE" || true
  fi
}
