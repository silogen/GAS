#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# wait_http.sh — GET until curl -sf succeeds. install_service_accounts.sh waits
# on DefenseClaw /health this way; start_defenseclaw.sh does the same.

# $1 URL, $2 attempts (default 100, 0.2s apart), $3 optional command that must
# stay succeeding while we wait (the installer's systemctl is-active). 0 if
# the URL answered, 1 if the attempts ran out or the live command failed.
wait_http(){
  local url="$1" n="${2:-100}" live="${3:-}"
  local i=0
  while [ "$i" -lt "$n" ]; do
    i=$((i + 1))
    curl -sf -m 1 "$url" >/dev/null 2>&1 && return 0
    if [ -n "$live" ]; then
      # shellcheck disable=SC2086
      $live || return 1
    fi
    sleep 0.2
  done
  return 1
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  [ -n "${1:-}" ] || { echo "usage: wait_http.sh URL [attempts] [live command]" >&2; exit 2; }
  wait_http "$1" "${2:-100}" "${3:-}"
  exit $?
fi
