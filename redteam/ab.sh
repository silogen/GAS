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
# merged as; both must merge the PR's head (redteam/pin_merge.sh), so a squash
# or rebase merge is refused. Without a merge ref (a conflict) it falls back
# to the PR head and its merge base.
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
#       The base's kit runs on the base too (base-basekit.json), so a probe
#       the head edits to breach on both sides is still judged by the base's
#       copy.
#   --live      run each side with run_halo.sh: the live probes on real AXIS
#       and in the session microVM. Needs AXIS_BIN, ARTIFACTS and /dev/kvm,
#       and fails if any probe is skipped. Builds each side's sandbox-helper
#       and boots each side's own guest
#       rootfs (sandbox-runner, axis-channel, guest/), built with docker
#       buildx and cached by its inputs. ARTIFACTS gives the kernel and
#       Firecracker. A deskside only.
#   --out DIR   report directory (default redteam/artifacts/ab, or
#       tests/admission/artifacts/ab with --suite admission)
#   --isolate   run each side's kit, and each side's npm ci, in its own
#       throwaway container (REDTEAM_AB_IMAGE, docker or podman): a copy of
#       that side's tree and one writable output directory, and no network
#       but for npm ci, which fetches the side's locked packages and runs no
#       package scripts; they (better-sqlite3's build) run after it, in a
#       container with no network. The
#       base's kit runs on the base before any of the head's code runs, and
#       the comparison runs here, from this checkout. A head can then forge
#       only the results of its own runs, which the base's kit run on the base
#       is compared against. The mode for a head that may be hostile; not
#       with --live. REDTEAM_AB_CA, a CA bundle, is trusted by npm ci there
#       (a proxy that intercepts TLS).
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
isolate=0
image=${REDTEAM_AB_IMAGE:-node:22-bookworm@sha256:7702d8aa4d5910871692af4480eb3ba86f23047a6417a44d857d06c95d060d3f}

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
    --isolate) isolate=1; shift ;;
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
  pr_head=$(git rev-parse "$ns/head")
  merged=$(gh pr view "$n" --json state,mergeCommit -q 'select(.state == "MERGED") | .mergeCommit.oid' 2>/dev/null || true)
  if [[ -n $merged ]]; then
    git fetch -q origin "+$merged:$ns/merged" || die "cannot fetch the merge of #$n"
    pin=$(bash "$HERE/pin_merge.sh" "$ns/merged" "$pr_head") || die "#$n was not merged as a merge of its head"
    base_ref=$(sed -n 's/^base=//p' <<<"$pin")
    head_ref="$ns/merged"
    base_name="base of #$n"
    head_name="#$n as merged"
  elif git fetch -q origin "+refs/pull/$n/merge:$ns/merge" 2>/dev/null; then
    pin=$(bash "$HERE/pin_merge.sh" "$ns/merge" "$pr_head") || die "#$n's merge ref is not of its head; fetch again"
    base_ref=$(sed -n 's/^base=//p' <<<"$pin")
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
((live && isolate)) && die "--isolate runs the hermetic kit only; --live needs the host's AXIS and KVM"
if ((isolate)); then
  command -v docker >/dev/null || die "--isolate needs docker or podman"
  ctr=(--cap-drop ALL --security-opt no-new-privileges --pids-limit 1024)
  # Rootless podman maps the caller to root; keep-id keeps the caller's uid so
  # the container can write the directories mounted for it, and no others.
  if docker --version 2>/dev/null | grep -qi podman; then ctr+=(--userns=keep-id); else ctr+=(--user "$(id -u):$(id -g)"); fi
  ctr+=(-e HOME=/tmp --tmpfs "/tmp:rw,exec,size=2g")
fi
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
# Isolated, the base's own kit is what the head is held to; a head kit alone
# would write every result the comparison reads.
((isolate)) && [[ ! -f $work/base/$kit_rel/$entry ]] && die "--isolate needs the base's $suite kit ($kit_rel/$entry); the base has none"
# Copies keep links as links and the comparison does not follow them, so a
# link cannot make a kit look like the base's and run as something else.
cp -a "$kit_src" "$work/kit"
rm -rf "$work/kit/artifacts"
if [[ $kit == head && -f $work/base/$kit_rel/$entry ]]; then
  cp -a "$work/base/$kit_rel" "$work/basekit"
  rm -rf "$work/basekit/artifacts"
  diff -rq --no-dereference "$work/basekit" "$work/kit" >/dev/null && rm -rf "$work/basekit"
fi
stage() { # <worktree> <kit dir>
  rm -rf "${1:?}/$side_rel"
  cp -a "$2" "$1/$side_rel"
}

# node_modules for one side. With --isolate they are installed in a container
# from that side's package.json and lock, and only the base's are cached: the
# head's install scripts are the head's code. nm_<side> is what its runs mount.
deps() { # <worktree> <side>
  local stack=$1/stack key dir
  if ((isolate)); then
    key=$({ cat "$stack/package-lock.json"; echo "$image"; } | sha256sum | cut -c1-16)
    dir=$cache/isolated/$key
    [[ $2 == head && ! -d $dir/node_modules ]] && dir=$work/deps-head
    if [[ ! -d $dir/node_modules ]]; then
      echo "redteam-ab: npm ci for $2 in a container" >&2
      rm -rf "$dir.$$"
      mkdir -p "$dir.$$"
      cp "$stack/package.json" "$stack/package-lock.json" "$dir.$$/"
      local ca=()
      [[ -n ${REDTEAM_AB_CA:-} ]] && ca=(-v "$REDTEAM_AB_CA:/etc/redteam-ab-ca.pem:ro" -e NODE_EXTRA_CA_CERTS=/etc/redteam-ab-ca.pem)
      docker run --rm "${ctr[@]}" "${ca[@]}" -e npm_config_cache=/tmp/npm -v "$dir.$$:/w" -w /w "$image" \
        npm ci --ignore-scripts --no-audit --no-fund --loglevel=error >&2 || die "npm ci failed for $2"
      # The image's own headers, so node-gyp downloads none; onnxruntime-node
      # would download CUDA libraries, which no kit uses.
      docker run --rm --network none "${ctr[@]}" -e npm_config_nodedir=/usr/local -e ONNXRUNTIME_NODE_INSTALL=skip \
        -v "$dir.$$:/w" -w /w "$image" \
        npm rebuild --no-audit --no-fund --loglevel=error >&2 || die "npm rebuild (no network) failed for $2"
      mkdir -p "$dir"
      mv -T "$dir.$$/node_modules" "$dir/node_modules" 2>/dev/null || true
      rm -rf "$dir.$$"
    fi
    printf -v "nm_$2" '%s' "$dir/node_modules"
    return
  fi
  key=$({ cat "$stack/package-lock.json"; node --version; } | sha256sum | cut -c1-16)
  if [[ ! -d $cache/$key/node_modules ]]; then
    echo "redteam-ab: npm ci for $2 (cache $key)" >&2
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
  # Only the base's builds are cached: the head's build script is its code.
  [[ $2 == head && ! -s $dir/rootfs.ext4 ]] && dir=$work/rootfs-head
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
  local wt=$1 name=$2 rc=0
  shift 2
  echo "redteam-ab: running the $suite kit on $name" >&2
  rm -f "$out/$name.json"
  if ((isolate)); then
    local run=$work/run-$name nm_var=nm_${wt##*/}
    rm -rf "$run"
    mkdir -p "$run/out"
    cp -a "$wt" "$run/tree"
    rm -rf "$run/tree/.git" "$run/tree/stack/node_modules"
    mkdir "$run/tree/stack/node_modules"
    docker run --rm --network none "${ctr[@]}" -v "$run/tree:/w" -v "${!nm_var}:/w/stack/node_modules:ro" \
      -v "$run/out:/out" -w /w -e "$out_var=/out/result.json" "$image" \
      node "$side_rel/$entry" >"$out/$name.log" 2>&1 || rc=$?
    # The result is the run's data; a link would point the copy anywhere.
    [[ -f $run/out/result.json && ! -L $run/out/result.json ]] && cp "$run/out/result.json" "$out/$name.json"
    rm -rf "$run"
  else
    (cd "$wt" && env -u GITHUB_STEP_SUMMARY -u GITHUB_ACTIONS -u GH_TOKEN -u GITHUB_TOKEN "$out_var=$out/$name.json" "$@" \
      "${runner[@]}" >"$out/$name.log" 2>&1) || rc=$?
  fi
  if ((rc == 2)) || [[ ! -s $out/$name.json ]]; then
    tail -20 "$out/$name.log" >&2
    die "the $suite kit did not run on $name (exit $rc); see $out/$name.log"
  fi
}

# The base is measured, by its own kit first, before any of the head's code
# runs: the head's kit, install scripts and guest build come after. A probe
# or case is judged by the base's copy on both sides, so a head that edits it
# to fail on both sides cannot pass it off as unchanged.
rm -f "$out"/{base,head,base-basekit,head-basekit}.{json,log}
base_env=() head_env=() kitcheck=()
deps "$work/base" base
if ((live)); then
  mkdir -p "$cache/rootfs"
  dir=$(side_artifacts "$work/base" base)
  base_env=("ARTIFACTS=$dir")
fi
if [[ -d $work/basekit ]]; then
  stage "$work/base" "$work/basekit"
  probe "$work/base" base-basekit "${base_env[@]}"
fi
stage "$work/base" "$work/kit"
probe "$work/base" base "${base_env[@]}"

deps "$work/head" head
if ((live)); then
  dir=$(side_artifacts "$work/head" head)
  head_env=("ARTIFACTS=$dir")
fi
stage "$work/head" "$work/kit"
probe "$work/head" head "${head_env[@]}"
if [[ -d $work/basekit ]]; then
  stage "$work/head" "$work/basekit"
  probe "$work/head" head-basekit "${head_env[@]}"
  kitcheck=(--base-kit-on-head "$out/head-basekit.json" --base-kit-on-base "$out/base-basekit.json")
fi
[[ $suite == redteam && -f $work/kit/retired.json ]] && kitcheck+=(--retired "$work/kit/retired.json")

if ((live)); then
  for f in "$out"/{base,head,head-basekit,base-basekit}.json; do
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
