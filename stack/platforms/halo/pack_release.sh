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
# its LICENSE and THIRD_PARTY_NOTICES.md, which the archive must carry.
# <microvm-dir> holds firecracker, vmlinux, vmlinux.config, vmlinux.tag,
# rootfs.ext4 and rootfs.ext4.sha256, the rootfs built with that axis
# (build-kernel.sh, build-rootfs.sh), which must carry the same two files in
# /usr/share/doc/axis/, and
# release-<FC_VERSION>-x86_64/, the Firecracker release fetch-firecracker.sh
# unpacked, whose LICENSE, NOTICE and THIRD-PARTY go beside firecracker.
# sandbox-helper, axis-channel and libaxis_channel.so come from
# stack/isolation_sandbox/target/release (cargo build --release --bin
# sandbox-helper --bin axis-channel).
#
# Writes <out-dir>/gas-<version>-linux-x86_64.tar.gz and adds its line to
# <out-dir>/SHA256SUMS. In it, gas-<version>/ is the commit (git archive), its
# id in .gas-ref, the built files under prebuilt/ and target/release, and
# prebuilt/SHA256SUMS over those, which setup.sh and install_microvm.sh check.
# The legal files are under prebuilt/ too: microvm/rootfs-packages/, the
# rootfs's Ubuntu packages and their copyright files (rootfs_packages),
# microvm/SOURCES, where the source of the kernel and of those packages is
# (guest_sources), and crates/, the licence texts of the Rust crates in
# sandbox-helper, axis-channel and sandbox-runner (crate_licenses.sh).
set -euo pipefail
version="${1:?version, e.g. v0.1.0}"; axis="${2:?axis dir}"; vm="${3:?microvm dir}"; out="${4:?out dir}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../../.." && pwd)"
sbx="$repo/stack/isolation_sandbox"
source "$here/versions.env"
source "$here/prebuilt.sh"
die(){ echo "pack_release.sh: $*" >&2; exit 2; }

why="$(pack_preflight "$version" "$repo")" || die "$why"
for f in axis axisd axis-seccomp-launcher axis-netns-helper; do [ -x "$axis/$f" ] || die "missing $axis/$f"; done
for f in firecracker vmlinux vmlinux.config vmlinux.tag rootfs.ext4 rootfs.ext4.sha256; do [ -s "$vm/$f" ] || die "missing $vm/$f"; done
for f in sandbox-helper axis-channel libaxis_channel.so; do [ -s "$sbx/target/release/$f" ] || die "missing $sbx/target/release/$f"; done
[ "$(cat "$vm/vmlinux.tag")" = "$GUEST_KERNEL_TAG" ] || die "the kernel is $(cat "$vm/vmlinux.tag"), versions.env pins $GUEST_KERNEL_TAG"
grep -qx 'CONFIG_SECURITY_LANDLOCK=y' "$vm/vmlinux.config" || die "the kernel has no Landlock, so AXIS cannot enforce in the guest"
[ "$("$vm/firecracker" --version | head -1 | awk '{print $2}')" = "$FC_VERSION" ] || die "firecracker is not $FC_VERSION"
fc="$vm/release-$FC_VERSION-x86_64"
fc_is(){ local want; want="$(awk -v f="./$2" '$2 == f { print $1 }' "$fc/SHA256SUMS" 2>/dev/null)"
         [ -n "$want" ] && [ -s "$1" ] && [ "$want" = "$(sha256sum < "$1" | cut -d' ' -f1)" ]; }
fc_is "$vm/firecracker" "firecracker-$FC_VERSION-x86_64" || die "firecracker is not the one in $fc, the release its LICENSE and NOTICE come from"
for f in LICENSE NOTICE THIRD-PARTY; do fc_is "$fc/$f" "$f" || die "$fc/$f is not the one Firecracker $FC_VERSION's SHA256SUMS names"; done
[ "$(cut -d' ' -f1 "$vm/rootfs.ext4.sha256")" = "$(sha256sum "$vm/rootfs.ext4" | cut -d' ' -f1)" ] || die "rootfs.ext4 is not rootfs.ext4.sha256's"
for f in LICENSE THIRD_PARTY_NOTICES.md; do
  [ -s "$axis/$f" ] || die "missing $axis/$f: the archive carries AXIS's licence and third-party notices"
  debugfs -R "cat /usr/share/doc/axis/$f" "$vm/rootfs.ext4" 2>/dev/null | cmp -s - "$axis/$f" \
    || die "rootfs.ext4 does not carry $axis/$f as /usr/share/doc/axis/$f"
done

name="gas-$version"; tgz="$name-linux-x86_64.tar.gz"
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
root="$stage/$name"; mkdir -p "$root"
git -C "$repo" archive HEAD | tar -x -C "$root"
git -C "$repo" rev-parse --short=12 HEAD > "$root/.gas-ref"

mkdir -p "$root/prebuilt/axis" "$root/prebuilt/microvm" "$root/stack/isolation_sandbox/target/release"
install -m 0755 "$axis/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper} "$root/prebuilt/axis/"
install -m 0644 "$axis/"{LICENSE,THIRD_PARTY_NOTICES.md} "$root/prebuilt/axis/"
echo "$AXIS_REPO $AXIS_REF" > "$root/prebuilt/axis/.axis-ref"
install -m 0755 "$vm/firecracker" "$root/prebuilt/microvm/"
for f in LICENSE NOTICE THIRD-PARTY; do install -m 0644 "$fc/$f" "$root/prebuilt/microvm/firecracker.$f"; done
install -m 0644 "$vm/"{vmlinux,vmlinux.config,vmlinux.tag,rootfs.ext4.sha256} "$root/prebuilt/microvm/"
cp --sparse=always "$vm/rootfs.ext4" "$root/prebuilt/microvm/rootfs.ext4"
why="$(rootfs_packages "$vm/rootfs.ext4" "$root/prebuilt/microvm/rootfs-packages")" || die "$why"
guest_sources "$root/prebuilt/microvm/rootfs-packages" > "$root/prebuilt/microvm/SOURCES"
bash "$here/crate_licenses.sh" "$root/prebuilt/crates" >/dev/null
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
