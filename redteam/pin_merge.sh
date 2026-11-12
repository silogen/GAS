#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Bind the commit a live A/B measures to the PR head the gate passed.
#
#   pin_merge.sh MERGE HEAD_SHA
#
# MERGE is the PR's merge ref while it is open, or its merge commit once it is
# merged. It must be a merge of exactly two parents whose second is HEAD_SHA,
# so the A/B measures the gated commit on its base and nothing else. A squash
# or rebase merge has no such parent and is refused: its tree cannot be traced
# to the gated commit. Prints base=<first parent> and head=<MERGE> for
# GITHUB_OUTPUT. Exit 2 when MERGE does not match.
set -euo pipefail

(($# == 2)) || { echo "usage: pin_merge.sh MERGE HEAD_SHA" >&2; exit 2; }
merge=$1 want=$2
die() { echo "pin_merge: $*" >&2; exit 2; }

head=$(git rev-parse --verify -q "$merge^{commit}") || die "$merge is not a commit"
read -r -a parents <<<"$(git rev-list --parents -n1 "$head")"
((${#parents[@]} == 3)) ||
  die "$merge has $((${#parents[@]} - 1)) parent(s), not the two of a merge; a squash or rebase merge cannot be traced to the gated commit"
[[ ${parents[2]} == "$want" ]] ||
  die "$merge merges ${parents[2]}, not $want, the commit the gate passed; dispatch again"
echo "base=${parents[1]}"
echo "head=$head"
