#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# fetch-firecracker.sh — download the Firecracker release binary, checked
# against the sha256 pinned here, and a Firecracker CI guest kernel, and print
# the kernel's sha256 for helper.json.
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
# The release tarball's sha256, checked before anything in it is unpacked or
# run. A version or architecture with none here is refused unless FC_SHA256
# names it; add the new pair when FC_VERSION moves.
declare -A FC_TGZ_SHA256=(
  [v1.17.0-x86_64]=06094a1108ae9e82aa4c23a775aa92758f53f1175d422270d9d6162cb9ade558
)
want="${FC_SHA256:-${FC_TGZ_SHA256[$FC_VERSION-$ARCH]:-}}"
[ -n "$want" ] || { echo "no pinned sha256 for firecracker ${FC_VERSION} ${ARCH}: add it to FC_TGZ_SHA256 or set FC_SHA256" >&2; exit 1; }
mkdir -p "$OUT"

tgz="$OUT/firecracker-${FC_VERSION}-${ARCH}.tgz"
curl -fsSL -o "$tgz" "https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}/firecracker-${FC_VERSION}-${ARCH}.tgz"
echo "$want  $tgz" | sha256sum -c --quiet - || { rm -f "$tgz"; echo "firecracker ${FC_VERSION} ${ARCH}: the download is not the pinned sha256 $want" >&2; exit 1; }
tar -xzf "$tgz" -C "$OUT"
rm -f "$tgz"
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
