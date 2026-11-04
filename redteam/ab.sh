#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Run the same red-team probe kit on two refs and compare the verdicts.
#
#   redteam/ab.sh [options] <PR number>
#   redteam/ab.sh [options] <base-ref> <head-ref>
#
# With a PR number the head is GitHub's merge of the PR into its base
# (refs/pull/N/merge) and the base is that merge's first parent, so the
# comparison isolates the PR. A merged PR is measured on the commit it was
# merged as. Without a merge ref (a conflict) it falls back to the PR head and
# its merge base.
#
# Options:
#   --kit auto|head|base|current|DIR  where the probes come from. auto (the
#       default) takes the head's redteam/ when it has one, so a PR that adds
#       a probe with its fix is measured on both sides; otherwise current,
#       this checkout's redteam/. When the head's kit differs from the
#       base's, the base's kit also runs on the head (head-basekit.json), so
#       a change cannot pass by weakening or removing the probe it fails.
#   --live      run each side with run_halo.sh: the live probes on real AXIS
#       and, with ARTIFACTS and /dev/kvm, the session microVM. Needs AXIS_BIN;
#       builds each side's sandbox-helper. A deskside or a kvm runner only.
#   --out DIR   report directory (default redteam/artifacts/ab)
#   --keep      keep the worktrees
#
# Writes base.json, head.json, their logs, ab.json and report.md to --out.
# Exit 0: no regression. Exit 1: a regression or a probe broken on head.
# Exit 2: a side could not be run at all.
#
# node_modules are cached under REDTEAM_AB_CACHE (default
# ~/.cache/gas-redteam-ab), keyed by package-lock.json and the node version.

set -euo pipefail

HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO=$(git -C "$HERE" rev-parse --show-toplevel)
kit=auto
out=""
keep=0
live=0

usage() { sed -n '7,9p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2; exit 2; }
die() { echo "redteam-ab: $*" >&2; exit 2; }

args=()
while (($#)); do
  case $1 in
    --kit) kit=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --keep) keep=1; shift ;;
    --live) live=1; shift ;;
    -h|--help) usage ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]}"
cd "$REPO"

if (($# == 1)) && [[ $1 =~ ^#?[0-9]+$ ]]; then
  n=${1#\#}
  ns=refs/redteam-ab/pr-$n
  git fetch -q origin "+refs/pull/$n/head:$ns/head" || die "cannot fetch PR #$n"
  merged=$(gh pr view "$n" --json state,mergeCommit -q 'select(.state == "MERGED") | .mergeCommit.oid' 2>/dev/null || true)
  if [[ -n $merged ]]; then
    git fetch -q origin "+$merged:$ns/merged" || die "cannot fetch the merge of #$n"
    base_ref="$ns/merged^1"
    head_ref="$ns/merged"
    base_name="base of #$n"
    head_name="#$n as merged"
  elif git fetch -q origin "+refs/pull/$n/merge:$ns/merge" 2>/dev/null; then
    base_ref="$ns/merge^1"
    head_ref="$ns/merge"
    base_name="base of #$n"
    head_name="#$n merged"
  else
    base_branch=$(gh pr view "$n" --json baseRefName -q .baseRefName) || die "cannot read PR #$n"
    git fetch -q origin "$base_branch"
    base_ref=$(git merge-base "origin/$base_branch" "$ns/head")
    head_ref="$ns/head"
    base_name="merge base of #$n"
    head_name="#$n head (no merge ref)"
  fi
elif (($# == 2)); then
  base_ref=$1 head_ref=$2 base_name=$1 head_name=$2
else
  usage
fi

((live)) && [[ -z ${AXIS_BIN:-} ]] && die "--live needs AXIS_BIN"

base_sha=$(git rev-parse --verify -q "$base_ref^{commit}") || die "unknown ref $base_ref"
head_sha=$(git rev-parse --verify -q "$head_ref^{commit}") || die "unknown ref $head_ref"
base_label="$base_name@${base_sha:0:9}"
head_label="$head_name@${head_sha:0:9}"

out=${out:-$REPO/redteam/artifacts/ab}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cache=${REDTEAM_AB_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/gas-redteam-ab}
work=$(mktemp -d "${TMPDIR:-/tmp}/gas-redteam-ab.XXXXXX")

cleanup() {
  if ((keep)); then
    echo "redteam-ab: worktrees kept in $work" >&2
    return
  fi
  for side in base head; do
    [[ -d $work/$side ]] && git -C "$REPO" worktree remove --force "$work/$side" 2>/dev/null || true
  done
  rm -rf "$work"
}
trap cleanup EXIT

for side in base head; do
  sha_var=${side}_sha
  git worktree add -q --detach "$work/$side" "${!sha_var}"
done

case $kit in
  auto) if [[ -f $work/head/redteam/run.mjs ]]; then kit=head; else kit=current; fi ;;
esac
case $kit in
  head|base) kit_src=$work/$kit/redteam; kit_label="$kit ($( [[ $kit == head ]] && echo "$head_label" || echo "$base_label" ))" ;;
  current) kit_src=$HERE; kit_label="current checkout ($(git -C "$REPO" rev-parse --short=9 HEAD)$(git -C "$REPO" diff --quiet HEAD -- redteam || echo ", modified"))" ;;
  *) kit_src=$(cd "$kit" && pwd); kit_label="$kit_src" ;;
esac
[[ -f $kit_src/run.mjs ]] || die "no probe kit at $kit_src"
cp -r "$kit_src" "$work/kit"
rm -rf "$work/kit/artifacts"
if [[ $kit == head && -f $work/base/redteam/run.mjs ]]; then
  cp -r "$work/base/redteam" "$work/basekit"
  rm -rf "$work/basekit/artifacts"
  diff -rq "$work/basekit" "$work/kit" >/dev/null && rm -rf "$work/basekit"
fi
for side in base head; do
  rm -rf "$work/$side/redteam"
  cp -r "$work/kit" "$work/$side/redteam"
done

deps() {
  local stack=$1/stack key
  key=$({ cat "$stack/package-lock.json"; node --version; } | sha256sum | cut -c1-16)
  if [[ ! -d $cache/$key/node_modules ]]; then
    echo "redteam-ab: npm ci for $(basename "$1") (cache $key)" >&2
    (cd "$stack" && npm ci --no-audit --no-fund --loglevel=error >&2)
    mkdir -p "$cache/$key"
    mv "$stack/node_modules" "$cache/$key/node_modules.$$"
    mv -T "$cache/$key/node_modules.$$" "$cache/$key/node_modules" 2>/dev/null || rm -rf "$cache/$key/node_modules.$$"
  fi
  rm -rf "$stack/node_modules"
  ln -s "$cache/$key/node_modules" "$stack/node_modules"
}

if ((live)); then runner=(bash redteam/run_halo.sh); else runner=(node redteam/run.mjs); fi
probe() { # <worktree> <name>
  echo "redteam-ab: running the probes on $2" >&2
  rm -f "$out/$2.json"
  local rc=0
  (cd "$1" && env -u GITHUB_STEP_SUMMARY -u GITHUB_ACTIONS REDTEAM_OUT="$out/$2.json" \
    "${runner[@]}" >"$out/$2.log" 2>&1) || rc=$?
  if ((rc == 2)) || [[ ! -s $out/$2.json ]]; then
    tail -20 "$out/$2.log" >&2
    die "the probes did not run on $2 (exit $rc); see $out/$2.log"
  fi
}
for side in base head; do
  deps "$work/$side"
  probe "$work/$side" "$side"
done

kitcheck=()
rm -f "$out/head-basekit.json" "$out/head-basekit.log"
if [[ -d $work/basekit ]]; then
  rm -rf "$work/head/redteam"
  cp -r "$work/basekit" "$work/head/redteam"
  probe "$work/head" head-basekit
  kitcheck=(--base-kit-on-head "$out/head-basekit.json")
fi

git diff --name-only "$base_sha" "$head_sha" >"$out/changed.txt"
rc=0
node "$HERE/ab_compare.mjs" "$out/base.json" "$out/head.json" --out "$out/ab.json" \
  --base-label "$base_label" --head-label "$head_label" --kit "$kit_label" \
  --changed "$out/changed.txt" "${kitcheck[@]}" >"$out/report.md" || rc=$?
cat "$out/report.md"
[[ -n ${GITHUB_STEP_SUMMARY:-} ]] && cat "$out/report.md" >>"$GITHUB_STEP_SUMMARY"
echo "redteam-ab: $out/report.md" >&2
exit "$rc"
