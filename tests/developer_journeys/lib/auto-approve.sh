#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# auto-approve.sh DELAY_S GAS_APPROVE_WRAPPER LOG
# Approves each new pending approval DELAY_S seconds after it first appears in `gas-approve list`. A plan, a
# pull request or a held release is approved by the digest of all it says, so each approval is read with
# `gas-approve show` first and the digest on its "approve this plan with:", "approve this pull request with:" or
# "approve this release with:" line, if any, goes with the approve; the text may quote other digests. A question is not approved; answer it by hand.
# GAS_APPROVE_WRAPPER runs gas-approve as an approver account, for example:
#   exec sudo -n -u approver1 env APPROVER_ADMIN_SOCKET=/path/admin.sock node /path/gas-approve.mjs "$@"
# Run it in its own tmux session; stop it with td_stop when the run ends.
set -u
DELAY=${1:?delay seconds}; GA=${2:?gas-approve wrapper}; LOG=${3:?log file}
declare -A seen
while true; do
  out=$("$GA" list 2>&1)
  for id in $(printf '%s\n' "$out" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | sort -u); do
    [ -n "${seen[$id]:-}" ] && continue
    seen[$id]=1
    { echo "=== $(date -u +%T) pending $id"; printf '%s\n' "$out"; } >> "$LOG"
    (
      sleep "$DELAY"
      whole=$("$GA" show "$id" 2>&1)
      digest=$(printf '%s\n' "$whole" | grep -E "approve this (plan|pull request|release) with: gas-approve approve $id " | grep -oE 'sha256:[0-9a-f]{64}$' | tail -1)
      { echo "=== $(date -u +%T) approve $id${digest:+ $digest}"; printf '%s\n' "$whole"; } >> "$LOG"
      "$GA" approve "$id" ${digest:+"$digest"} >> "$LOG" 2>&1 || echo "=== $(date -u +%T) approve $id failed" >> "$LOG"
    ) &
  done
  sleep 1
done
