#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# build-kernel.sh — build the session guest kernel in a container, the same
# way Firecracker builds its CI kernels (resources/rebuild.sh): amazonlinux
# microvm-kernel source, the Firecracker CI config, then
# guest/kernel-config.fragment on top. The Firecracker CI kernels ship without
# Landlock, so AXIS cannot enforce filesystem rules on them and the runner's
# probe refuses the sandbox. Upstream kernel.org sources do not boot under
# Firecracker's ACPI tables, hence the amazonlinux tree. 6.1 only has Landlock
# ABI 2 and AXIS needs >= 3, hence 6.18 (the Firecracker config for it first
# ships in v1.17.0; the resulting kernel boots on Firecracker v1.13.1).
#
#   bash guest/build-kernel.sh [out_dir]
#
# Writes <out_dir>/vmlinux and <out_dir>/vmlinux.config; nothing is installed
# on the host.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$(cd "$HERE/.." && pwd)/artifacts}"
SERIES="${SERIES:-6.18}"
FC_VERSION="${FC_VERSION:-v1.17.0}"
ARCH="$(uname -m)"
JOBS="${JOBS:-$(nproc)}"
mkdir -p "$OUT"

docker run --rm \
  -v "$HERE/kernel-config.fragment:/in/fragment:ro" \
  -v "$OUT:/out" \
  -e SERIES="$SERIES" -e FC_VERSION="$FC_VERSION" -e ARCH="$ARCH" -e JOBS="$JOBS" \
  -e KERNEL_TAG="${KERNEL_TAG:-}" \
  docker.io/library/ubuntu:24.04 bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends build-essential flex bison bc \
      libelf-dev libssl-dev curl git ca-certificates python3 >/dev/null
    repo=https://github.com/amazonlinux/linux
    tag="${KERNEL_TAG:-$(git ls-remote --tags --refs "$repo" "microvm-kernel-${SERIES}.*.amzn2023" \
      | sed "s|.*refs/tags/||" | sort -V | tail -1)}"
    [ -n "$tag" ] || { echo "no microvm-kernel-${SERIES} tag found" >&2; exit 1; }
    echo "source: $repo $tag"
    cd /tmp
    curl -fsSL "$repo/archive/refs/tags/${tag}.tar.gz" | tar -xz
    cd "linux-${tag}"
    fc=https://raw.githubusercontent.com/firecracker-microvm/firecracker/${FC_VERSION}/resources/guest_configs
    curl -fsSL -o base.config "$fc/microvm-kernel-ci-${ARCH}-${SERIES}.config"
    curl -fsSL -o ci.config "$fc/ci.config"
    scripts/kconfig/merge_config.sh -m base.config ci.config /in/fragment >/dev/null
    make olddefconfig >/dev/null
    for opt in SECURITY_LANDLOCK SECCOMP_FILTER USER_NS NET_NS VIRTIO_VSOCKETS VIRTIO_BLK EXT4_FS VMGENID \
               CGROUPS MEMCG CGROUP_PIDS CFS_BANDWIDTH; do
      grep -qx "CONFIG_${opt}=y" .config || { echo "CONFIG_${opt} did not survive olddefconfig" >&2; exit 1; }
    done
    make -j"$JOBS" vmlinux >/dev/null
    cp vmlinux /out/vmlinux
    cp .config /out/vmlinux.config
    echo "$tag" > /out/vmlinux.tag
  '

echo "kernel:        $OUT/vmlinux ($(cat "$OUT/vmlinux.tag") + kernel-config.fragment)"
echo "kernel_sha256: $(sha256sum "$OUT/vmlinux" | cut -d' ' -f1)"
