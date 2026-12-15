#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# diff-flags.sh [BASE]: the added lines of BASE...HEAD (default origin/main)
# that can weaken a check or hide a failure - `|| true`, `continue-on-error`,
# `set +e`, a new `if:`, skipped or focused tests, a lowered threshold - and
# any deleted test file. Each needs a reason; most have one. Run in a worktree.
set -euo pipefail
base="${1:-origin/main}"
echo "## added lines that can weaken a check ($base...HEAD)"
git diff -U0 "$base"...HEAD | awk '
  /^\+\+\+ / { file = substr($0, 7); next }
  /^@@/ { split($3, a, ","); line = substr(a[1], 2); next }
  /^\+/ {
    if ($0 ~ /\|\| *true|continue-on-error|set \+e|^\+[[:space:]]*if:|\.skip\(|skip: *true|test\.only|it\.only|describe\.only|#\[ignore\]|t\.Skip|threshold|--no-verify/)
      printf "%s:%s: %s\n", file, line, substr($0, 2)
    line++
  }' | cut -c1-200
echo "## test files deleted or renamed away"
git diff --name-status "$base"...HEAD | awk '($1 == "D" || $1 ~ /^R/) && $2 ~ /(test|spec)/ { print }'
