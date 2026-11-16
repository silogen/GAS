#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# fetch-firecracker.sh — download the Firecracker release binary and a
# Firecracker CI guest kernel, and print their sha256 for helper.json.
#
#   bash guest/fetch-firecracker.sh [out_dir]
#
# The CI kernel boots but has no Landlock, so AXIS cannot enforce and the
# runner's probe refuses the sandbox (fail closed). Overwrite vmlinux with
# guest/build-kernel.sh for a kernel AXIS can enforce on.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$(cd "$HERE/.." && pwd)/artifacts}"
FC_VERSION="${FC_VERSION:-v1.17.0}"
# Firecracker's CI publishes no kernels under v1.17.
CI_VERSION="${CI_VERSION:-v1.13}"
KERNEL_SERIES="${KERNEL_SERIES:-6.1}"
ARCH="$(uname -m)"
mkdir -p "$OUT"

curl -fsSL "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${ARCH}.tgz" \
  | tar -xz -C "$OUT"
cp "$OUT/release-${FC_VERSION}-${ARCH}/firecracker-${FC_VERSION}-${ARCH}" "$OUT/firecracker"
chmod 0755 "$OUT/firecracker"

key="$(curl -fsSL "https://s3.amazonaws.com/spec.ccfc.min/?prefix=firecracker-ci/${CI_VERSION}/${ARCH}/vmlinux-${KERNEL_SERIES}&list-type=2" \
  | grep -oP "(?<=<Key>)firecracker-ci/${CI_VERSION}/${ARCH}/vmlinux-${KERNEL_SERIES//./\\.}\.[0-9]{1,3}(?=</Key>)" \
  | sort -V | tail -1)"
[ -n "$key" ] || { echo "no vmlinux-${KERNEL_SERIES} found for ${CI_VERSION}/${ARCH}" >&2; exit 1; }
curl -fsSL -o "$OUT/vmlinux" "https://s3.amazonaws.com/spec.ccfc.min/${key}"

echo "firecracker:   $OUT/firecracker ($("$OUT/firecracker" --version | head -1))"
echo "kernel:        $OUT/vmlinux (${key##*/})"
echo "kernel_sha256: $(sha256sum "$OUT/vmlinux" | cut -d' ' -f1)"
