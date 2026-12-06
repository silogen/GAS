#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# pr-worktree.sh N [DIR]: a review worktree of pull request N merged onto the
# current origin/main, for testing what would land. Run from any clone of the
# repository. DIR defaults to $REVIEW_ROOT/rv-N, REVIEW_ROOT defaulting to the
# clone's parent. A DIR this script made for N is reset to the PR's head, so
# local edits there are lost; any other existing DIR is refused.
# stack/node_modules is copied from a worktree whose stack/package-lock.json
# and Node ABI are the same (a reflink where the filesystem has them, else a
# full copy; never shared), else npm ci. A PR that changes stack/package.json
# or its lock file is refused until REVIEW_ALLOW_DEPS=1: npm ci would run the
# install scripts it adds. Running the PR's tests runs its code either way.
# Prints the head, the main it merged, and any conflicted files; on a conflict
# it leaves the merge in progress so the files can be resolved for a local run.
set -euo pipefail
n="${1:?usage: pr-worktree.sh N [DIR]}"
src="$(git rev-parse --show-toplevel)"
root="${REVIEW_ROOT:-$(dirname "$src")}"
dir="${2:-$root/rv-$n}"
name="${GIT_AUTHOR_NAME:-$(git config user.name || echo reviewer)}"
mail="${GIT_AUTHOR_EMAIL:-$(git config user.email || echo reviewer@localhost)}"
node_major="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"
[ "$node_major" -ge 22 ] || echo "pr-worktree: Node 22 or later is needed for npm test (found ${node_major:-none})" >&2

git -C "$src" fetch -q origin "+pull/$n/head:refs/review/pr$n" main
if ! git -C "$src" diff --quiet "origin/main...refs/review/pr$n" -- stack/package.json stack/package-lock.json \
  && [ "${REVIEW_ALLOW_DEPS:-}" != 1 ]; then
  echo "pr-worktree: #$n changes stack/package.json or its lock file, and npm ci would run what it adds; read that diff, then run again with REVIEW_ALLOW_DEPS=1" >&2
  exit 2
fi
marker() { printf '%s/gas-review-pr' "$(git -C "$1" rev-parse --absolute-git-dir)"; }
if [ ! -e "$dir/.git" ]; then
  git -C "$src" worktree add -q --detach "$dir" "refs/review/pr$n"
  printf '%s\n' "$n" > "$(marker "$dir")"
elif [ "$(cat "$(marker "$dir")" 2>/dev/null)" != "$n" ]; then
  echo "pr-worktree: $dir is not a review worktree this script made for #$n, and it would be reset and cleaned; give another DIR, or remove it first" >&2
  exit 2
fi
cd "$dir"
git merge --abort 2>/dev/null || true
git checkout -q -f --detach "refs/review/pr$n"
git clean -q -fd -e stack/node_modules
head="$(git rev-parse --short HEAD)" main="$(git rev-parse --short origin/main)"

if git -c user.name="$name" -c user.email="$mail" merge -q --no-edit origin/main >/dev/null 2>&1; then
  merged="$(git rev-parse --short HEAD)"; conflicts=""
else
  merged="(in progress)"; conflicts="$(git diff --name-only --diff-filter=U)"
fi

lock="stack/package-lock.json"
# A lock file with conflict markers cannot install; list the conflicts first.
if [ -f "$lock" ] && ! grep -qxF "$lock" <<<"$conflicts"; then
  abi="$(node -p '`${process.versions.modules}-${process.platform}-${process.arch}`' 2>/dev/null || echo none)"
  want="$(sha256sum "$lock" | cut -d' ' -f1) node-abi-$abi"
  stamp="stack/node_modules/.review-lock-sha256"
  if [ ! -f "$stamp" ] || [ "$(cat "$stamp")" != "$want" ]; then
    rm -rf stack/node_modules
    donor=""
    for d in "$root"/*/stack; do
      [ "$d" != "$dir/stack" ] && [ -f "$d/node_modules/.review-lock-sha256" ] \
        && [ "$(cat "$d/node_modules/.review-lock-sha256")" = "$want" ] && { donor="$d"; break; }
    done
    if [ -n "$donor" ]; then cp -a --reflink=auto "$donor/node_modules" stack/node_modules
    else (cd stack && npm ci --silent --no-audit --no-fund); fi
    printf '%s' "$want" > "$stamp"
  fi
fi

echo "worktree: $dir"
echo "PR head:  $head"
echo "main:     $main"
echo "merged:   $merged"
if [ -n "$conflicts" ]; then
  echo "conflicts (merge left in progress; resolve, git add, commit to test):"
  while IFS= read -r f; do printf '  %s\n' "$f"; done <<<"$conflicts"
fi
