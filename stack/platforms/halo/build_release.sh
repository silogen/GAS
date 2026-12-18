#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Build the Linux release from this clone as release.yml does, and pack it.
#
#   build_release.sh <version> <out-dir>   then get-gas.sh --from <out-dir> --version <version>
#   build_release.sh --microvm             AXIS, Firecracker, the guest kernel and the rootfs only
#   build_release.sh --kernel-key          the key CI caches the guest kernel under
#
# Under BUILD_DIR (default ~/.cache/gas-release): axis-linux-x86_64/, AXIS's
# nightly release of AXIS_REF, checked by sha256, with its LICENSE and
# THIRD_PARTY_NOTICES.md; kernel/, build-kernel.sh's
# output; microvm/, Firecracker with that kernel over its own and the rootfs
# build-rootfs.sh makes with that AXIS (ci.yml's ARTIFACTS). A pack then builds
# sandbox-helper and axis-channel and runs pack_release.sh twice, which must
# give the same bytes. AXIS, Firecracker and the rootfs are new on every run.
# kernel/ is kept while it is GUEST_KERNEL_TAG's, has Landlock and, when it
# records one, has this --kernel-key: CI restores it from its cache on a pull
# request, and a tag builds it on a fresh runner. Needs curl and docker or
# podman, and cargo, jq and debugfs for a pack. get-gas.sh --from checks a pack against its
# SHA256SUMS only: it has no provenance.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
sbx="$repo/stack/isolation_sandbox"
source "$here/versions.env"
source "$here/prebuilt.sh"
die(){ echo "build_release.sh: $*" >&2; exit 2; }
say(){ printf '\n\033[1;36m[build_release]\033[0m %s\n' "$*"; }
usage(){ { echo usage:; sed -n '8,10p' "$0" | sed 's/^#//'; } >&2; exit 2; }

kernel_key() {
  local key
  key="$({ grep -E 'GUEST_KERNEL_' "$here/versions.env"
           cat "$sbx/guest/build-kernel.sh" "$sbx/guest/kernel-config.fragment"; } | sha256sum | cut -c1-16)"
  echo "guest-kernel-$key"
}

pack=0
case "${1:-}" in
  --kernel-key) [ $# -eq 1 ] || usage; kernel_key; exit 0 ;;
  --microvm) [ $# -eq 1 ] || usage ;;
  ""|-*) usage ;;
  *) [ $# -eq 2 ] || usage; version="$1"; out="$2"; pack=1
     why="$(pack_preflight "$version" "$repo")" || die "$why" ;;
esac

build="${BUILD_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/gas-release}"
axis="$build/axis-linux-x86_64" kernel="$build/kernel" vm="$build/microvm"
mkdir -p "$build"
rm -rf "$axis" "$vm" "$build/axis-linux-x86_64.tar.gz" "$build/axis-linux-x86_64.tar.gz.sha256"
mkdir -p "$vm"

say "AXIS: the nightly release of $AXIS_REF"
base="https://github.com/ROCm/axis/releases/download/nightly-$AXIS_REF"
(cd "$build" && curl -fsSL -O "$base/axis-linux-x86_64.tar.gz" -O "$base/axis-linux-x86_64.tar.gz.sha256" \
  && sha256sum -c --strict axis-linux-x86_64.tar.gz.sha256 \
  && echo "$AXIS_NIGHTLY_SHA256  axis-linux-x86_64.tar.gz" | sha256sum -c --strict - && tar -xzf axis-linux-x86_64.tar.gz) \
  || { echo "build_release.sh: no AXIS nightly of $AXIS_REF that matches its sha256 and versions.env's AXIS_NIGHTLY_SHA256" >&2; exit 1; }
for f in LICENSE THIRD_PARTY_NOTICES.md; do
  [ -s "$axis/$f" ] || { echo "build_release.sh: AXIS's nightly of $AXIS_REF has no $f, which the release and its rootfs carry" >&2; exit 1; }
done
"$axis/axis" --version

say "Firecracker $FC_VERSION"
bash "$sbx/guest/fetch-firecracker.sh" "$vm"

key="$(kernel_key)"
if [ -s "$kernel/vmlinux" ] && [ "$(cat "$kernel/vmlinux.tag" 2>/dev/null)" = "$GUEST_KERNEL_TAG" ] \
   && grep -qx 'CONFIG_SECURITY_LANDLOCK=y' "$kernel/vmlinux.config" 2>/dev/null \
   && { [ ! -e "$kernel/.key" ] || [ "$(cat "$kernel/.key")" = "$key" ]; }; then
  say "guest kernel $GUEST_KERNEL_TAG present in $kernel"
else
  say "guest kernel $GUEST_KERNEL_TAG with Landlock (build-kernel.sh, 10-30 min)"
  rm -rf "$kernel"
  SERIES="$GUEST_KERNEL_SERIES" KERNEL_TAG="$GUEST_KERNEL_TAG" FC_VERSION="$GUEST_KERNEL_FC_CONFIG" \
    bash "$sbx/guest/build-kernel.sh" "$kernel"
  echo "$key" > "$kernel/.key"
fi
# Over the kernel fetch-firecracker.sh writes, which has no Landlock.
cp "$kernel/vmlinux" "$kernel/vmlinux.config" "$kernel/vmlinux.tag" "$vm/"

say "rootfs with $("$axis/axis" --version 2>/dev/null) (build-rootfs.sh)"
AXIS_DIR="$axis" bash "$sbx/guest/build-rootfs.sh" "$vm"

if [ "$pack" = 0 ]; then
  say "AXIS in $axis; Firecracker, kernel and rootfs in $vm"
  exit 0
fi

say "sandbox-helper and axis-channel"
cargo build --release --locked --manifest-path "$sbx/Cargo.toml" --target-dir "$sbx/target" --bin sandbox-helper --bin axis-channel

say "pack (pack_release.sh), twice, to the same bytes"
tgz="gas-$version-linux-x86_64.tar.gz"
rm -rf "$build/again"
bash "$here/pack_release.sh" "$version" "$axis" "$vm" "$out"
bash "$here/pack_release.sh" "$version" "$axis" "$vm" "$build/again"
grep "  $tgz\$" "$out/SHA256SUMS" | cmp -s - "$build/again/SHA256SUMS" || {
  echo "build_release.sh: two packs of one commit differ" >&2
  diff <(grep "  $tgz\$" "$out/SHA256SUMS") "$build/again/SHA256SUMS" >&2 || true
  exit 1
}
say "$out/$tgz. Install it with: bash $here/get-gas.sh --from $out --version $version"
