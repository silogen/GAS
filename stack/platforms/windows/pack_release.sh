#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Build the native Windows release: the host tools and the guest image that
# gas.ps1 install downloads, plus artifacts.json with their sha256. Runs on
# Linux (Go cross-compiles the helper).
#
#   pack_release.sh <tag> <openvmm.exe> <guest-dir> <out-dir>
#
# <guest-dir> holds vmlinux-6.18 and rootfs.ext4, the guest image install.sh
# builds for Linux (the same bytes boot under Firecracker and OpenVMM), the
# kernel's vmlinux.config and vmlinux.tag, which must be versions.env's
# GUEST_KERNEL_TAG, and axis/, the LICENSE (and THIRD_PARTY_NOTICES.md, when
# it has one) of the AXIS in the rootfs. The workspace template is made here,
# as sandbox-helper makes each workspace (backend.rs): WORKSPACE_MIB (default
# 2048, its workspace_size_mib), no journal, owned by the tool user. Windows
# has no mkfs, so gas.ps1 install builds the harness drive on a copy of it
# too. Both archives carry the repository's LICENSE and THIRD_PARTY_NOTICES.md;
# the pack fails without them. The guest archive also carries the legal files
# of what is in the image, as the Linux release does (halo/pack_release.sh):
# rootfs-packages/, SOURCES and crates/. Writes
# <out-dir>/gas-windows-host-<tag>.tar.gz, <out-dir>/gas-guest-<tag>.tar.gz,
# with the guest the kernel's source (prebuilt.sh's kernel_source_fetch),
# SHA256SUMS, and updates artifacts.json beside this script. A <guest-dir> of
# "-" packs the host tools only and keeps the guest entry already in
# artifacts.json.
set -euo pipefail
tag="${1:?tag}"; openvmm="${2:?openvmm.exe}"; guest="${3:?guest dir}"; out="${4:?out dir}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
ovmm="$root/experiments/windows_native/ovmm"
halo="$root/stack/platforms/halo"
legal=(LICENSE THIRD_PARTY_NOTICES.md)
for f in "${legal[@]}"; do
  [ -s "$root/$f" ] || { echo "missing $root/$f: both archives carry it" >&2; exit 2; }
done
repo="${GAS_RELEASE_REPO:-silogen/GAS}"
workspace_mib="${WORKSPACE_MIB:-2048}"

if [ "$guest" != - ]; then
  source "$halo/versions.env"
  source "$halo/prebuilt.sh"
  for f in vmlinux-6.18 rootfs.ext4 vmlinux.config vmlinux.tag axis/LICENSE; do
    [ -f "$guest/$f" ] || { echo "missing $guest/$f" >&2; exit 2; }
  done
  [ "$(cat "$guest/vmlinux.tag")" = "$GUEST_KERNEL_TAG" ] \
    || { echo "the kernel is $(cat "$guest/vmlinux.tag"), versions.env pins $GUEST_KERNEL_TAG, whose source the release publishes" >&2; exit 2; }
  command -v mkfs.ext4 >/dev/null || { echo "mkfs.ext4 (e2fsprogs) is needed for the workspace template" >&2; exit 2; }
  command -v debugfs >/dev/null || { echo "debugfs (e2fsprogs) is needed to read the rootfs's packages" >&2; exit 2; }
fi
mkdir -p "$out"
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/host" "$stage/guest"

for c in ovmm-helper console-interrupt; do
  (cd "$ovmm" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags=-buildid= -o "$stage/host/$c.exe" "./cmd/$c")
done
cp "$openvmm" "$stage/host/openvmm.exe"
chmod 0755 "$stage/host/"*.exe
for f in "${legal[@]}"; do install -m 0644 "$root/$f" "$stage/host/$f"; done
host="gas-windows-host-$tag.tar.gz"; img="gas-guest-$tag.tar.gz"
tar -C "$stage/host" --owner=0 --group=0 --sort=name --mtime=@0 -cf - . | gzip -n > "$out/$host"
if [ "$guest" = - ]; then
  (cd "$out" && sha256sum "$host" > SHA256SUMS)
else
  cp --sparse=always "$guest/vmlinux-6.18" "$guest/rootfs.ext4" "$stage/guest/"
  for f in "${legal[@]}"; do install -m 0644 "$root/$f" "$stage/guest/$f"; done
  install -m 0644 "$guest/vmlinux.config" "$stage/guest/vmlinux.config"
  mkdir "$stage/guest/axis"
  for f in LICENSE THIRD_PARTY_NOTICES.md; do
    [ ! -f "$guest/axis/$f" ] || install -m 0644 "$guest/axis/$f" "$stage/guest/axis/$f"
  done
  why="$(rootfs_packages "$guest/rootfs.ext4" "$stage/guest/rootfs-packages")" || { echo "$why" >&2; exit 2; }
  guest_sources "$stage/guest/rootfs-packages" > "$stage/guest/SOURCES"
  bash "$halo/crate_licenses.sh" "$stage/guest/crates" >/dev/null
  truncate -s "${workspace_mib}M" "$stage/guest/workspace.ext4"
  mkfs.ext4 -q -F -L workspace -O ^has_journal -E root_owner=10001:10001,nodiscard "$stage/guest/workspace.ext4"
  tar -C "$stage/guest" --owner=0 --group=0 --sort=name --mtime=@0 --sparse -cf - . | gzip -n > "$out/$img"
  kernel_source_fetch "$out"
  (cd "$out" && sha256sum "$host" "$img" "$(kernel_source_name)" > SHA256SUMS)
fi

node - "$here/artifacts.json" "$tag" "$repo" "$out" "$host" "$img" "$stage" <<'EOF'
const fs = require("fs"), path = require("path"), { execFileSync } = require("child_process");
const [file, tag, repo, out, host, img, stage] = process.argv.slice(2);
// sha256sum escapes a path with a backslash (any Windows path) and starts its line with "\".
const sha = (p) => execFileSync("sha256sum", [p], { encoding: "utf8" }).split(" ")[0].replace(/^\\/, "");
// The files gas.ps1 installs and checks; the legal directories ride in the archive only.
const files = (dir) => Object.fromEntries(fs.readdirSync(dir, { withFileTypes: true }).filter((e) => e.isFile())
  .map((e) => e.name).sort().map((n) => [n, sha(path.join(dir, n))]));
const hostEntry = { name: host, sha256: sha(path.join(out, host)), files: files(path.join(stage, "host")) };
const imgEntry = fs.existsSync(path.join(out, img))
  ? { name: img, sha256: sha(path.join(out, img)), files: files(path.join(stage, "guest")) }
  : JSON.parse(fs.readFileSync(file, "utf8")).archives.find((a) => a.name === img);
if (!imgEntry) throw new Error(`artifacts.json has no ${img} to keep`);
const doc = { tag, base_url: `https://github.com/${repo}/releases/download/${tag}`, archives: [hostEntry, imgEntry] };
fs.writeFileSync(file, JSON.stringify(doc, null, 2) + "\n");
EOF
cat "$out/SHA256SUMS"
