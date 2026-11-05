#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Run the same red-team probe kit on two refs and compare the verdicts, or,
# with --suite admission, score the same admission corpus on both.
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
#   --suite redteam|admission  what to compare. redteam (the default): the
#       probes in redteam/, compared by redteam/ab_compare.mjs. admission: the
#       corpus in tests/admission/, scored against each side's rules and
#       compared by tests/admission/corpus_compare.mjs. --kit applies to both.
#   --kit auto|head|base|current|DIR  where the probes come from. auto (the
#       default) takes the head's redteam/ when it has one, so a PR that adds
#       a probe with its fix is measured on both sides; otherwise current,
#       this checkout's redteam/. When the head's kit differs from the
#       base's, the base's kit also runs on the head (head-basekit.json), so
#       a change cannot pass by weakening or removing the probe it fails; a
#       probe it retires on purpose goes in the head's redteam/retired.json.
#       With --suite admission the base's corpus is scored on the base too
#       (base-basekit.json).
#   --live      run each side with run_halo.sh: the live probes on real AXIS
#       and in the session microVM. Needs AXIS_BIN, ARTIFACTS and /dev/kvm,
#       and fails if any probe is skipped. Builds each side's sandbox-helper
#       and boots each side's own guest
#       rootfs (sandbox-runner, axis-channel, guest/), built with docker
#       buildx and cached by its inputs. ARTIFACTS gives the kernel and
#       Firecracker. A deskside or a kvm runner only.
#   --out DIR   report directory (default redteam/artifacts/ab, or
#       tests/admission/artifacts/ab with --suite admission)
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
suite=redteam
out=""
keep=0
live=0

usage() { sed -n '9,10p' "${BASH_SOURCE[0]}" | sed 's/^# *//' >&2; exit 2; }
die() { echo "redteam-ab: $*" >&2; exit 2; }

args=()
while (($#)); do
  case $1 in
    --kit) kit=${2:?}; shift 2 ;;
    --suite) suite=${2:?}; shift 2 ;;
    --out) out=${2:?}; shift 2 ;;
    --keep) keep=1; shift ;;
    --live) live=1; shift ;;
    -h|--help) usage ;;
    *) args+=("$1"); shift ;;
  esac
done
set -- "${args[@]}"
cd "$REPO"

# kit_rel: where the kit lives in a checkout. side_rel: where it goes in each
# side's worktree. The corpus goes beside the side's own tests/admission/,
# whose fixtures.json other tests read.
case $suite in
  redteam) kit_rel=redteam side_rel=redteam entry=run.mjs out_var=REDTEAM_OUT
    compare_cmd=(node "$HERE/ab_compare.mjs") ;;
  admission) kit_rel=tests/admission side_rel=tests/admission-kit entry=run_corpus.mjs out_var=ADMISSION_OUT
    compare_cmd=(node "$REPO/tests/admission/corpus_compare.mjs") ;;
  *) die "unknown --suite $suite" ;;
esac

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

((live)) && [[ $suite != redteam ]] && die "--live is for --suite redteam"
if ((live)); then
  # A live run that skips the microVM probes would pass on the host probes alone.
  [[ -n ${AXIS_BIN:-} ]] || die "--live needs AXIS_BIN"
  [[ -n ${ARTIFACTS:-} && -e $ARTIFACTS/firecracker && -e $ARTIFACTS/vmlinux ]] ||
    die "--live needs ARTIFACTS with firecracker and vmlinux"
  [[ -r /dev/kvm && -w /dev/kvm ]] || die "--live needs read-write /dev/kvm"
fi

base_sha=$(git rev-parse --verify -q "$base_ref^{commit}") || die "unknown ref $base_ref"
head_sha=$(git rev-parse --verify -q "$head_ref^{commit}") || die "unknown ref $head_ref"
base_label="$base_name@${base_sha:0:9}"
head_label="$head_name@${head_sha:0:9}"

out=${out:-$REPO/$kit_rel/artifacts/ab}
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
  auto) if [[ -f $work/head/$kit_rel/$entry ]]; then kit="head"; else kit="current"; fi ;;
esac
case $kit in
  head|base) kit_src=$work/$kit/$kit_rel; kit_label="$kit ($( [[ $kit == head ]] && echo "$head_label" || echo "$base_label" ))" ;;
  current) kit_src=$REPO/$kit_rel; kit_label="current checkout ($(git -C "$REPO" rev-parse --short=9 HEAD)$(git -C "$REPO" diff --quiet HEAD -- "$kit_rel" || echo ", modified"))" ;;
  *) kit_src=$(cd "$kit" && pwd); kit_label="$kit_src" ;;
esac
[[ -f $kit_src/$entry ]] || die "no $suite kit at $kit_src"
cp -r "$kit_src" "$work/kit"
rm -rf "$work/kit/artifacts"
if [[ $kit == head && -f $work/base/$kit_rel/$entry ]]; then
  cp -r "$work/base/$kit_rel" "$work/basekit"
  rm -rf "$work/basekit/artifacts"
  diff -rq "$work/basekit" "$work/kit" >/dev/null && rm -rf "$work/basekit"
fi
for side in base head; do
  rm -rf "${work:?}/$side/$side_rel"
  cp -r "$work/kit" "$work/$side/$side_rel"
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

# Prints an ARTIFACTS directory for one side: the kernel and Firecracker from
# ARTIFACTS, and a rootfs built from that side's guest sources, so a change to
# the guest is measured against the base's guest, not against one shared image.
side_artifacts() { # <worktree> <name>
  local sbx=$1/stack/isolation_sandbox axis_dir key dir
  axis_dir=$(dirname "$AXIS_BIN")
  [[ -f $sbx/guest/build-rootfs.sh ]] || die "no guest/build-rootfs.sh on $2"
  key=$({ cat "$axis_dir/axis" "$sbx/Cargo.lock" "$sbx"/guest/*
    find "$sbx/crates" -type f -print0 | sort -z | xargs -0 cat; } | sha256sum | cut -c1-16)
  dir=$cache/rootfs/$key
  if [[ ! -s $dir/rootfs.ext4 ]]; then
    echo "redteam-ab: building the guest rootfs for $2 (cache $key)" >&2
    mkdir -p "$dir.$$"
    AXIS_DIR=$axis_dir bash "$sbx/guest/build-rootfs.sh" "$dir.$$" >&2 || die "cannot build the guest rootfs for $2"
    mv -T "$dir.$$" "$dir" 2>/dev/null || rm -rf "$dir.$$"
  fi
  mkdir -p "$work/artifacts-$2"
  ln -sf "$ARTIFACTS/firecracker" "$ARTIFACTS/vmlinux" "$dir/rootfs.ext4" "$work/artifacts-$2/"
  echo "$work/artifacts-$2"
}

if ((live)); then runner=(bash redteam/run_halo.sh); else runner=(node "$side_rel/$entry"); fi
probe() { # <worktree> <name> [VAR=value ...]
  local wt=$1 name=$2
  shift 2
  echo "redteam-ab: running the $suite kit on $name" >&2
  rm -f "$out/$name.json"
  local rc=0
  (cd "$wt" && env -u GITHUB_STEP_SUMMARY -u GITHUB_ACTIONS -u GH_TOKEN -u GITHUB_TOKEN "$out_var=$out/$name.json" "$@" \
    "${runner[@]}" >"$out/$name.log" 2>&1) || rc=$?
  if ((rc == 2)) || [[ ! -s $out/$name.json ]]; then
    tail -20 "$out/$name.log" >&2
    die "the $suite kit did not run on $name (exit $rc); see $out/$name.log"
  fi
}
base_env=() head_env=()
if ((live)); then
  mkdir -p "$cache/rootfs"
  dir=$(side_artifacts "$work/base" base)
  base_env=("ARTIFACTS=$dir")
  dir=$(side_artifacts "$work/head" head)
  head_env=("ARTIFACTS=$dir")
fi
deps "$work/base"
probe "$work/base" base "${base_env[@]}"
deps "$work/head"
probe "$work/head" head "${head_env[@]}"

kitcheck=()
rm -f "$out"/{head,base}-basekit.{json,log}
if [[ -d $work/basekit ]]; then
  rm -rf "${work:?}/head/$side_rel"
  cp -r "$work/basekit" "$work/head/$side_rel"
  probe "$work/head" head-basekit "${head_env[@]}"
  kitcheck=(--base-kit-on-head "$out/head-basekit.json")
  # A case is judged by the base's corpus on both sides, so editing the
  # corpus cannot hide one the head now misses. Scoring takes seconds.
  if [[ $suite == admission ]]; then
    rm -rf "${work:?}/base/$side_rel"
    cp -r "$work/basekit" "$work/base/$side_rel"
    probe "$work/base" base-basekit
    kitcheck+=(--base-kit-on-base "$out/base-basekit.json")
  fi
fi
[[ $suite == redteam && -f $work/kit/retired.json ]] && kitcheck+=(--retired "$work/kit/retired.json")

if ((live)); then
  for f in "$out"/{base,head,head-basekit}.json; do
    [[ -f $f ]] || continue
    skipped=$(node -e 'const d = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); console.log(d.probes.filter((p) => p.verdict === "skipped").map((p) => p.id).join(" "))' "$f")
    [[ -z $skipped ]] || die "the live run skipped probes in $(basename "$f"): $skipped"
  done
fi

git diff --name-only "$base_sha" "$head_sha" >"$out/changed.txt"
changed=()
[[ $suite == redteam ]] && changed=(--changed "$out/changed.txt")
rc=0
"${compare_cmd[@]}" "$out/base.json" "$out/head.json" --out "$out/ab.json" \
  --base-label "$base_label" --head-label "$head_label" --kit "$kit_label" \
  "${changed[@]}" "${kitcheck[@]}" >"$out/report.md" || rc=$?
cat "$out/report.md"
[[ -n ${GITHUB_STEP_SUMMARY:-} ]] && cat "$out/report.md" >>"$GITHUB_STEP_SUMMARY"
echo "redteam-ab: $out/report.md" >&2
exit "$rc"
