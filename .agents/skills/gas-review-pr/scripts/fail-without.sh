#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
# fail-without.sh BASE -- COMMAND...: show the PR's tests catch what it fixes.
# Puts every non-test file the PR modified (BASE..HEAD, e.g. origin/main on a
# review worktree) back to BASE, keeps the PR's tests, runs COMMAND, then
# restores the files and checks the tree is as it was. Run from the worktree
# root. Tests and their data (vectors, fixtures, testdata, snapshots, selector
# eval cases) stay, as do files the PR added (removing them would fail on
# imports, not on behavior). Read the list it prints: a data file it did not
# recognize, if reverted, hides the failure; --only PATH... names the files to
# revert.
#   fail-without.sh origin/main -- bash -c 'cd stack && node --test shared/x.test.js'
set -euo pipefail
base="${1:?usage: fail-without.sh BASE [--only PATH...] -- COMMAND...}"; shift
files=()
if [ "${1:-}" = --only ]; then
  shift
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do files+=("$1"); shift; done
fi
[ "${1:-}" = -- ] || { echo "fail-without: missing -- COMMAND" >&2; exit 2; }
shift
[ "$#" -gt 0 ] || { echo "fail-without: missing COMMAND" >&2; exit 2; }
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "fail-without: the tree has changes; commit or stash them first" >&2; exit 2; }

if [ "${#files[@]}" -eq 0 ]; then
  while IFS= read -r f; do
    case "$f" in
      *.test.*|*_test.*|test_*|*/test_*|conftest.py|*/conftest.py|test/*|*/test/*|tests/*|*/tests/*) ;;
      *.md|*vectors*|*/fixtures/*|*/testdata/*|*.snap|*selector_eval_*) ;;
      *) files+=("$f") ;;
    esac
  done < <(git diff --name-only --diff-filter=M "$base"...HEAD)
fi
[ "${#files[@]}" -gt 0 ] || { echo "fail-without: no modified non-test files against $base" >&2; exit 2; }

restore() { git checkout -q HEAD -- "${files[@]}"; }
trap restore EXIT
echo "reverted to $base:"; printf '  %s\n' "${files[@]}"
git checkout -q "$base" -- "${files[@]}"
set +e; "$@"; rc=$?; set -e
restore; trap - EXIT
[ -z "$(git status --porcelain --untracked-files=no)" ] || echo "fail-without: WARNING the tree differs after restore" >&2
echo "COMMAND exit with the change reverted: $rc (non-zero is what a covering test gives)"
