#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Check out AXIS_REF from AXIS_REPO under $HALO_TOOLS/repos/axis and build it
# into $HALO_TOOLS/bin, recording the repo and commit in bin/.axis-ref.
# Sourced by setup.sh; axis_build.test.js runs it alone.
#
#   AXIS_REPO=... AXIS_REF=... HALO_TOOLS=... bash -c '. axis_build.sh && axis_build'

axis_build() {
  local src="$HALO_TOOLS/repos/axis" commit
  if [ ! -d "$src/.git" ]; then
    echo "[axis] cloning $AXIS_REPO"
    git clone -q --filter=blob:none "$AXIS_REPO" "$src" || return 1
  fi
  # .axis-ref names a commit, so the sources built must be that commit and
  # nothing else: a modified or added file would be compiled and attested as
  # the clean commit.
  if [ -n "$(git -C "$src" status --porcelain --untracked-files=all)" ]; then
    echo "FAIL: $src has local changes; commit, stash or remove them, or delete the checkout:" >&2
    git -C "$src" status --short --untracked-files=all | head -20 >&2
    return 1
  fi
  git -C "$src" remote set-url origin "$AXIS_REPO" || return 1
  # A commit id already present (full or abbreviated) needs no fetch; anything
  # else (a branch such as main, a tag) is fetched, so reruns pick up new
  # commits. --tags keeps new release tags resolvable for install.sh --check.
  if [[ "$AXIS_REF" =~ ^[0-9a-f]{7,40}$ ]] && commit="$(git -C "$src" rev-parse -q --verify "${AXIS_REF}^{commit}" 2>/dev/null)"; then
    git -C "$src" checkout -q --detach "$commit" || return 1
  else
    git -C "$src" fetch -q --filter=blob:none --tags origin "$AXIS_REF" && git -C "$src" checkout -q --detach FETCH_HEAD || return 1
  fi
  commit="$(git -C "$src" rev-parse HEAD)"
  echo "[axis] $AXIS_REF -> ${commit:0:12}"
  if [ -x "$HALO_TOOLS/bin/axis" ] && [ "$(cat "$HALO_TOOLS/bin/.axis-ref" 2>/dev/null)" = "$AXIS_REPO $commit" ]; then
    echo "[axis] present ($("$HALO_TOOLS/bin/axis" --version 2>/dev/null))"
    return 0
  fi
  echo "[axis] building (cargo build --release; a few minutes)"
  (cd "$src" && cargo build --release -p axis-cli -p axis-daemon -p axis-sandbox --bins) || return 1
  if [ -n "$(git -C "$src" status --porcelain --untracked-files=all)" ]; then
    echo "FAIL: building AXIS changed its sources; not installing it" >&2
    return 1
  fi
  mkdir -p "$HALO_TOOLS/bin"
  rm -f "$HALO_TOOLS/bin/.axis-ref"
  cp "$src/target/release/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper} "$HALO_TOOLS/bin/" || return 1
  chmod 755 "$HALO_TOOLS/bin/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper}
  echo "$AXIS_REPO $commit" > "$HALO_TOOLS/bin/.axis-ref"
}
