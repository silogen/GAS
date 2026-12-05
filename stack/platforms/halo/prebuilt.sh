#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A release's prebuilt files (pack_release.sh). Sourced by pack_release.sh,
# build_release.sh, setup.sh, install_microvm.sh, run_vm_gateway.sh and
# install_service_accounts.sh; prebuilt.test.js runs it alone.
#
#   . prebuilt.sh && microvm_inputs <axis binary> <stack/isolation_sandbox>
#   . prebuilt.sh && prebuilt_verify <prebuilt dir>
#   . prebuilt.sh && rootfs_reusable <microvm artifacts dir> <prebuilt dir>
#   . prebuilt.sh && pack_preflight <version> <repo>

# What pack_release.sh refuses before it packs, so build_release.sh refuses it
# before it builds. Prints why and returns 2. Reads AXIS_REF (versions.env).
pack_preflight() {
  local version="$1" repo="$2"
  [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ || "$version" =~ ^nightly-[0-9a-f]{40}$ ]] \
    || { echo "version $version is not vX.Y.Z or nightly-<commit>"; return 2; }
  # A nightly is named for the commit it packs.
  [[ ! "$version" =~ ^nightly- ]] || [ "${version#nightly-}" = "$(git -C "$repo" rev-parse HEAD)" ] \
    || { echo "$version is not this tree's commit"; return 2; }
  [[ "$AXIS_REF" =~ ^[0-9a-f]{40}$ ]] || { echo "AXIS_REF $AXIS_REF is not a commit: a release pins AXIS by commit"; return 2; }
  # The archive is the commit; the sandbox sources are also what microvm_inputs
  # hashes, so an untracked file there would make every install refuse.
  [ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ] || { echo "the tree has uncommitted changes"; return 2; }
  [ -z "$(git -C "$repo" status --porcelain --untracked-files=all -- stack/isolation_sandbox/crates stack/isolation_sandbox/guest)" ] \
    || { echo "untracked files under stack/isolation_sandbox/crates or guest"; return 2; }
}

# What the session microVM's rootfs, sandbox-helper and axis-channel are built
# from: the axis binary the rootfs carries, and the sandbox sources.
# install_microvm.sh rebuilds when it changes; a release records it, so
# install_microvm.sh can tell the release's binaries belong to its sources.
# The C locale keeps the order, so the value, the same on every host.
microvm_inputs() {
  local axis="$1" sbx="$2" LC_ALL=C
  cat "$axis" "$sbx/Cargo.lock" "$sbx"/guest/* | sha256sum | cut -d' ' -f1
  find "$sbx/crates" -type f -print0 | LC_ALL=C sort -z | xargs -0 cat | sha256sum | cut -d' ' -f1
}

# An installed rootfs is kept only when its own bytes are the release's
# (<prebuilt>/microvm/rootfs.ext4.sha256, which prebuilt_verify checked).
rootfs_reusable() {
  local out="$1" pre="$2"
  [ -s "$out/rootfs.ext4" ] && [ "$(sha256sum "$out/rootfs.ext4" | cut -d' ' -f1)" = "$(cut -d' ' -f1 "$pre/microvm/rootfs.ext4.sha256")" ]
}

# Every file prebuilt/SHA256SUMS names is the one packed, before any is used.
prebuilt_verify() {
  local pre="$1"
  ( cd "$pre/.." && sha256sum -c --quiet --strict prebuilt/SHA256SUMS ) && return 0
  echo "FATAL: the release's prebuilt files are not the ones it was packed with ($pre/SHA256SUMS)" >&2
  return 1
}
