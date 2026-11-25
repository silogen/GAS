#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A release's prebuilt files (pack_release.sh). Sourced by pack_release.sh,
# setup.sh and install_microvm.sh; prebuilt.test.js runs it alone.
#
#   . prebuilt.sh && microvm_inputs <axis binary> <stack/isolation_sandbox>
#   . prebuilt.sh && prebuilt_verify <prebuilt dir>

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

# Every file prebuilt/SHA256SUMS names is the one packed, before any is used.
prebuilt_verify() {
  local pre="$1"
  ( cd "$pre/.." && sha256sum -c --quiet --strict prebuilt/SHA256SUMS ) && return 0
  echo "FATAL: the release's prebuilt files are not the ones it was packed with ($pre/SHA256SUMS)" >&2
  return 1
}
