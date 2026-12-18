#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# build-rootfs.sh — build the session microVM rootfs (ext4) and print its sha256.
#
#   AXIS_DIR=<dir with axis, axis-seccomp-launcher, axis-netns-helper> \
#     bash guest/build-rootfs.sh [out_dir]
#
# AXIS_DIR's LICENSE and THIRD_PARTY_NOTICES.md, which AXIS's release archive
# has and a source build may not, go in /usr/share/doc/axis/.
# Needs docker with buildx (no root, no loop mounts). Put the printed digest in
# helper.json as backend.rootfs_sha256 so the helper refuses any other image.
# Rebuild to pick up guest-proxy, uid 10000, /harness, and axis-channel
# messages-probe / connect-probe. Claude is not in this image.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
OUT="${1:-$ROOT/artifacts}"
AXIS_DIR="${AXIS_DIR:?set AXIS_DIR to a directory with axis, axis-seccomp-launcher, axis-netns-helper}"
ROOTFS_MIB="${ROOTFS_MIB:-1536}"

for f in axis axis-seccomp-launcher axis-netns-helper; do
  [ -x "$AXIS_DIR/$f" ] || { echo "missing executable $AXIS_DIR/$f" >&2; exit 1; }
done
mkdir -p "$OUT"

docker buildx build \
  --file "$HERE/Containerfile" \
  --build-context "axis=$AXIS_DIR" \
  --build-arg "ROOTFS_MIB=$ROOTFS_MIB" \
  --target export \
  --output "type=local,dest=$OUT" \
  "$ROOT"

digest="$(sha256sum "$OUT/rootfs.ext4" | cut -d' ' -f1)"
echo "$digest  rootfs.ext4" > "$OUT/rootfs.ext4.sha256"
echo "rootfs:        $OUT/rootfs.ext4"
echo "rootfs_sha256: $digest"
echo "axis_sha256:   $(sha256sum "$AXIS_DIR/axis" | cut -d' ' -f1)"
for f in LICENSE THIRD_PARTY_NOTICES.md; do
  if [ -f "$AXIS_DIR/$f" ]; then echo "axis_doc:      /usr/share/doc/axis/$f"; else echo "axis_doc:      no $f in $AXIS_DIR"; fi
done
