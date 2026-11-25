#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Pack the Linux release: this commit's sources, with what install.sh would
# otherwise build on the user's machine, so a release compiles none of it.
#
#   pack_release.sh <version> <axis-dir> <microvm-dir> <out-dir>
#
# <axis-dir> holds axis, axisd, axis-seccomp-launcher and axis-netns-helper
# built from versions.env's AXIS_REF (AXIS's own release of that commit), and
# may hold its LICENSE. <microvm-dir> holds firecracker, vmlinux,
# vmlinux.config, vmlinux.tag, rootfs.ext4 and rootfs.ext4.sha256, the rootfs
# built with that axis (build-kernel.sh, build-rootfs.sh). sandbox-helper,
# axis-channel and libaxis_channel.so come from stack/isolation_sandbox/
# target/release (cargo build --release --bin sandbox-helper --bin axis-channel).
#
# Writes <out-dir>/gas-<version>-linux-x86_64.tar.gz and adds its line to
# <out-dir>/SHA256SUMS. In it, gas-<version>/ is the commit (git archive), its
# id in .gas-ref, the built files under prebuilt/ and target/release, and
# prebuilt/SHA256SUMS over those, which setup.sh and install_microvm.sh check.
set -euo pipefail
version="${1:?version, e.g. v0.1.0}"; axis="${2:?axis dir}"; vm="${3:?microvm dir}"; out="${4:?out dir}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
sbx="$repo/stack/isolation_sandbox"
source "$here/versions.env"
source "$here/prebuilt.sh"
die(){ echo "pack_release.sh: $*" >&2; exit 2; }

[[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "version $version is not vX.Y.Z"
[[ "$AXIS_REF" =~ ^[0-9a-f]{40}$ ]] || die "AXIS_REF $AXIS_REF is not a commit: a release pins AXIS by commit"
# The archive is the commit; the sandbox sources are also what microvm_inputs
# hashes, so an untracked file there would make every install refuse.
[ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ] || die "the tree has uncommitted changes"
[ -z "$(git -C "$repo" status --porcelain --untracked-files=all -- stack/isolation_sandbox/crates stack/isolation_sandbox/guest)" ] \
  || die "untracked files under stack/isolation_sandbox/crates or guest"
for f in axis axisd axis-seccomp-launcher axis-netns-helper; do [ -x "$axis/$f" ] || die "missing $axis/$f"; done
for f in firecracker vmlinux vmlinux.config vmlinux.tag rootfs.ext4 rootfs.ext4.sha256; do [ -s "$vm/$f" ] || die "missing $vm/$f"; done
for f in sandbox-helper axis-channel libaxis_channel.so; do [ -s "$sbx/target/release/$f" ] || die "missing $sbx/target/release/$f"; done
[ "$(cat "$vm/vmlinux.tag")" = "$GUEST_KERNEL_TAG" ] || die "the kernel is $(cat "$vm/vmlinux.tag"), versions.env pins $GUEST_KERNEL_TAG"
grep -qx 'CONFIG_SECURITY_LANDLOCK=y' "$vm/vmlinux.config" || die "the kernel has no Landlock, so AXIS cannot enforce in the guest"
[ "$("$vm/firecracker" --version | head -1 | awk '{print $2}')" = "$FC_VERSION" ] || die "firecracker is not $FC_VERSION"
[ "$(cut -d' ' -f1 "$vm/rootfs.ext4.sha256")" = "$(sha256sum "$vm/rootfs.ext4" | cut -d' ' -f1)" ] || die "rootfs.ext4 is not rootfs.ext4.sha256's"

name="gas-$version"; tgz="$name-linux-x86_64.tar.gz"
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
root="$stage/$name"; mkdir -p "$root"
git -C "$repo" archive HEAD | tar -x -C "$root"
git -C "$repo" rev-parse --short=12 HEAD > "$root/.gas-ref"

mkdir -p "$root/prebuilt/axis" "$root/prebuilt/microvm" "$root/stack/isolation_sandbox/target/release"
install -m 0755 "$axis/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper} "$root/prebuilt/axis/"
[ ! -f "$axis/LICENSE" ] || install -m 0644 "$axis/LICENSE" "$root/prebuilt/axis/LICENSE"
echo "$AXIS_REPO $AXIS_REF" > "$root/prebuilt/axis/.axis-ref"
install -m 0755 "$vm/firecracker" "$root/prebuilt/microvm/"
install -m 0644 "$vm/"{vmlinux,vmlinux.config,vmlinux.tag,rootfs.ext4.sha256} "$root/prebuilt/microvm/"
cp --sparse=always "$vm/rootfs.ext4" "$root/prebuilt/microvm/rootfs.ext4"
microvm_inputs "$axis/axis" "$root/stack/isolation_sandbox" > "$root/prebuilt/microvm/rootfs.inputs"
install -m 0755 "$sbx/target/release/"{sandbox-helper,axis-channel,libaxis_channel.so} "$root/stack/isolation_sandbox/target/release/"

( cd "$root" && find prebuilt stack/isolation_sandbox/target -type f ! -path prebuilt/SHA256SUMS -print0 \
    | LC_ALL=C sort -z | xargs -0 sha256sum > "$stage/SHA256SUMS" ) && mv "$stage/SHA256SUMS" "$root/prebuilt/SHA256SUMS"

mkdir -p "$out"
mtime="@$(git -C "$repo" log -1 --format=%ct HEAD)"
tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mtime="$mtime" --sparse -cf - "$name" | gzip -n > "$out/$tgz"
touch "$out/SHA256SUMS"
{ grep -v "  $tgz\$" "$out/SHA256SUMS" || true; (cd "$out" && sha256sum "$tgz"); } | LC_ALL=C sort -k2 > "$out/SHA256SUMS.new"
mv "$out/SHA256SUMS.new" "$out/SHA256SUMS"
echo "$out/$tgz"
grep "  $tgz\$" "$out/SHA256SUMS"
