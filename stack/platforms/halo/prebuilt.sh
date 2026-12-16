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
#   . prebuilt.sh && rootfs_packages <rootfs.ext4> <dir>
#   . prebuilt.sh && kernel_source_fetch <dir>
#   . prebuilt.sh && guest_sources <rootfs-packages dir>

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
  command -v debugfs >/dev/null || { echo "no debugfs (e2fsprogs): the pack reads the rootfs's packages with it"; return 2; }
  command -v jq >/dev/null || { echo "no jq: the pack reads the crates' licences with it"; return 2; }
}

# The Ubuntu packages in a rootfs image, read with debugfs (no mount, no root),
# into <dir>: dpkg's status file at var/lib/dpkg/status, each package's
# copyright file at usr/share/doc/<package>/copyright and etc/os-release, where
# Syft's dpkg cataloger finds them (sbom.sh), and packages.tsv, each package
# with its version and its source package's. A symlinked doc directory or copyright file is followed
# inside the image, where Debian points one package's to another of its source
# (policy 12.5); the copy is a regular file. Every package whose files are
# unpacked must have one: prints those that do not, and returns 2.
#
#   . prebuilt.sh && rootfs_packages <rootfs.ext4> <dir>
rootfs_packages() {
  local img="$1" dir="$2" LC_ALL=C pkg path missing=()
  mkdir -p "$dir/var/lib/dpkg" "$dir/usr/share/doc"
  debugfs -R 'cat /var/lib/dpkg/status' "$img" 2>/dev/null > "$dir/var/lib/dpkg/status"
  grep -q '^Package: ' "$dir/var/lib/dpkg/status" || { echo "$img has no /var/lib/dpkg/status"; return 2; }
  chmod 0644 "$dir/var/lib/dpkg/status"
  path="$(image_regular_file "$img" /etc/os-release)" || { echo "$img has no /etc/os-release"; return 2; }
  mkdir -p "$dir/etc"
  debugfs -R "dump \"$path\" \"$dir/etc/os-release\"" "$img" 2>/dev/null
  [ -s "$dir/etc/os-release" ] || { echo "could not read /etc/os-release from $img"; return 2; }
  chmod 0644 "$dir/etc/os-release"
  { printf 'package\tversion\tarchitecture\tsource\tsource_version\n'
    awk 'BEGIN { RS = ""; FS = "\n"; OFS = "\t" }
      { p = v = a = s = st = ""
        for (i = 1; i <= NF; i++) {
          if ($i ~ /^Package: /) p = substr($i, 10)
          else if ($i ~ /^Version: /) v = substr($i, 10)
          else if ($i ~ /^Architecture: /) a = substr($i, 15)
          else if ($i ~ /^Source: /) s = substr($i, 9)
          else if ($i ~ /^Status: /) st = $i
        }
        if (st ~ / (not-installed|config-files)$/) next
        sv = v
        if (match(s, / \(.*\)$/)) { sv = substr(s, RSTART + 2, RLENGTH - 3); s = substr(s, 1, RSTART - 1) }
        print p, v, a, (s == "" ? p : s), sv }' "$dir/var/lib/dpkg/status" | sort
  } > "$dir/packages.tsv"
  chmod 0644 "$dir/packages.tsv"
  for pkg in $(tail -n +2 "$dir/packages.tsv" | cut -f1 | sort -u); do
    [[ "$pkg" =~ ^[a-z0-9][a-z0-9+.-]+$ ]] || { echo "$img lists a package named $pkg"; return 2; }
    if path="$(image_regular_file "$img" "/usr/share/doc/$pkg/copyright")"; then
      mkdir -p "$dir/usr/share/doc/$pkg"
      debugfs -R "dump \"$path\" \"$dir/usr/share/doc/$pkg/copyright\"" "$img" 2>/dev/null
    fi
    if [ -s "$dir/usr/share/doc/$pkg/copyright" ]; then chmod 0644 "$dir/usr/share/doc/$pkg/copyright"; else missing+=("$pkg"); fi
  done
  [ "${#missing[@]}" = 0 ] || { echo "$img has no copyright file for ${missing[*]}"; return 2; }
}

# The regular file a path names in an ext4 image, symlinks followed there, not
# on the host: debugfs follows a symlinked directory but not the last name.
image_regular_file() {
  local img="$1" path="$2" stat link
  for _ in 1 2 3 4 5 6 7 8; do
    stat="$(debugfs -R "stat \"$path\"" "$img" 2>/dev/null)"
    case "$(sed -n '1s/.*Type: \([a-z]*\).*/\1/p' <<<"$stat")" in
      regular) printf '%s\n' "$path"; return 0 ;;
      symlink)
        link="$(sed -n 's/^Fast link dest: "\(.*\)"$/\1/p' <<<"$stat")"
        [ -n "$link" ] || link="$(debugfs -R "cat \"$path\"" "$img" 2>/dev/null)"
        case "$link" in /*) path="$link" ;; *) path="${path%/*}/$link" ;; esac ;;
      *) return 1 ;;
    esac
  done
  return 1
}

# The amazonlinux/linux source of GUEST_KERNEL_TAG (versions.env), the
# corresponding source of the guest kernel both releases ship. Fetched from
# GitHub's archive of the tag and checked against GUEST_KERNEL_SOURCE_SHA256
# before it is kept.
#
#   . prebuilt.sh && kernel_source_fetch <dir>    writes <dir>/$(kernel_source_name)
kernel_source_name() { echo "linux-$GUEST_KERNEL_TAG.tar.gz"; }
kernel_source_fetch() {
  local dir="$1" name; name="$(kernel_source_name)"
  mkdir -p "$dir"
  curl -fsSL --proto '=https' -o "$dir/$name.part" "https://github.com/amazonlinux/linux/archive/refs/tags/$GUEST_KERNEL_TAG.tar.gz"
  echo "$GUEST_KERNEL_SOURCE_SHA256  $dir/$name.part" | sha256sum -c --quiet --strict - \
    || { rm -f "$dir/$name.part"; echo "the source of $GUEST_KERNEL_TAG is not versions.env's GUEST_KERNEL_SOURCE_SHA256" >&2; return 1; }
  mv "$dir/$name.part" "$dir/$name"
}

# The SOURCES file of a guest image: where the corresponding source of its GPL
# and LGPL software is, from rootfs_packages's packages.tsv in <dir>.
#
#   . prebuilt.sh && guest_sources <rootfs-packages dir> > SOURCES
guest_sources() {
  local dir="$1"
  cat <<EOF
Source code of the session microVM's guest kernel and root filesystem

The guest kernel (vmlinux) is licensed under GPL-2.0-only. Many of the Ubuntu
packages in the root filesystem (rootfs.ext4) are licensed under the GNU GPL
or LGPL; each package's copyright and license are in
rootfs-packages/usr/share/doc/<package>/copyright beside this file. This file
says where the complete corresponding source code of each is.

Linux kernel
  Tag:     $GUEST_KERNEL_TAG of https://github.com/amazonlinux/linux
  Source:  $(kernel_source_name), an asset of the same
           GitHub release as this archive
  sha256:  $GUEST_KERNEL_SOURCE_SHA256
  Config:  vmlinux.config beside this file, the complete configuration it was
           built with
  Build:   stack/isolation_sandbox/guest/build-kernel.sh and
           kernel-config.fragment in GAS's source at this release's tag

Ubuntu 24.04 packages
  Each line is an Ubuntu source package, its version, where Launchpad keeps
  it, and the binary packages in the root filesystem built from it.
  "apt-get source <source>=<version>" on Ubuntu 24.04 also fetches it.

EOF
  tail -n +2 "$dir/packages.tsv" | awk -F '\t' '
    { k = $4 "\t" $5; bins[k] = bins[k] (bins[k] == "" ? "" : " ") $1 }
    END { for (k in bins) { split(k, f, "\t"); printf "  %s %s https://launchpad.net/ubuntu/+source/%s/%s\n    %s\n", f[1], f[2], f[1], f[2], bins[k] } }' \
    | paste - - | LC_ALL=C sort | tr '\t' '\n'
  cat <<EOF

Written offer
  For at least three years after this release was published, Advanced Micro
  Devices, Inc. will give anyone who asks a complete machine-readable copy of
  the corresponding source code of the GPL- and LGPL-licensed software above,
  for no more than the cost of providing it. Ask in an issue at
  https://github.com/silogen/GAS/issues and name this release.
EOF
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
