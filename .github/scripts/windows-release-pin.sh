#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Native Windows runs a prebuilt helper and guest image, pinned per commit by
# stack/platforms/windows/artifacts.json. A change to what they are built
# from (the sandbox protocol, the runner, axis-channel's guest-proxy, the
# guest, the Go helper) leaves the pinned release speaking the old protocol,
# so it must come with a new pin.
# sandbox-protocol's control.rs is not one of them: it is the Linux
# sandbox-helper's control socket, which the guest runner does not use and
# the Go helper implements on its own. Nor is guest/fetch-firecracker.sh: it
# fetches Firecracker for a Linux host, and its CI kernel is never the image
# (pack_release.sh packs build-kernel.sh's). Nor is axis-channel's build.rs:
# it builds libaxis_channel.so for the Linux host's gateway, which the guest
# image does not carry (it copies only the axis-channel binary). A build.rs
# change that does change that binary needs artifacts.json updated by hand.
#
#   windows-release-pin.sh <base-ref>     # e.g. origin/main
#
# Exit 1 when such a change does not update artifacts.json.

set -euo pipefail

base="${1:?base ref, e.g. origin/main}"
pin=stack/platforms/windows/artifacts.json
changed="$(git diff --name-only "$(git merge-base "$base" HEAD)" HEAD)"

built_from="$(printf '%s\n' "$changed" | grep -E \
  -e '^stack/isolation_sandbox/crates/(sandbox-protocol|sandbox-runner|axis-channel)/' \
  -e '^stack/isolation_sandbox/guest/' \
  -e '^experiments/windows_native/ovmm/.*\.(go|mod|sum)$' \
  | grep -vE -e '_test\.go$' \
    -e '^stack/isolation_sandbox/crates/sandbox-protocol/src/control\.rs$' \
    -e '^stack/isolation_sandbox/guest/fetch-firecracker\.sh$' \
    -e '^stack/isolation_sandbox/crates/axis-channel/build\.rs$' || true)"

if [ -z "$built_from" ]; then
  echo "no change to what the Windows release is built from"
  exit 0
fi
if printf '%s\n' "$changed" | grep -qx "$pin"; then
  echo "Windows release inputs changed and $pin is updated"
  exit 0
fi
echo "::error file=$pin::these change what the Windows release is built from, but $pin still pins $(sed -n 's/.*"tag": *"\([^"]*\)".*/\1/p' "$pin" | head -1):"
printf '%s\n' "$built_from" | sed 's/^/  /'
echo "Pack a new release (stack/platforms/windows/pack_release.sh) and commit its artifacts.json in this PR."
exit 1
