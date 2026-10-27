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
# <guest-dir> holds vmlinux-6.18, rootfs.ext4 and workspace.ext4, the guest
# image install.sh builds for Linux (the same bytes boot under Firecracker
# and OpenVMM). Writes <out-dir>/gas-windows-host-<tag>.tar.gz,
# <out-dir>/gas-guest-<tag>.tar.gz, SHA256SUMS, and updates artifacts.json
# beside this script.
set -euo pipefail
tag="${1:?tag}"; openvmm="${2:?openvmm.exe}"; guest="${3:?guest dir}"; out="${4:?out dir}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ovmm="$(cd "$here/../../../experiments/windows_native/ovmm" && pwd)"
repo="${GAS_RELEASE_REPO:-silogen/GAS}"

for f in vmlinux-6.18 rootfs.ext4 workspace.ext4; do
  [ -f "$guest/$f" ] || { echo "missing $guest/$f" >&2; exit 2; }
done
mkdir -p "$out"
stage="$(mktemp -d)"; trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/host" "$stage/guest"

for c in ovmm-helper console-interrupt; do
  (cd "$ovmm" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags=-buildid= -o "$stage/host/$c.exe" "./cmd/$c")
done
cp "$openvmm" "$stage/host/openvmm.exe"
cp --sparse=always "$guest/vmlinux-6.18" "$guest/rootfs.ext4" "$guest/workspace.ext4" "$stage/guest/"

host="gas-windows-host-$tag.tar.gz"; img="gas-guest-$tag.tar.gz"
tar -C "$stage/host" --owner=0 --group=0 --sort=name -czf "$out/$host" .
tar -C "$stage/guest" --owner=0 --group=0 --sort=name --sparse -czf "$out/$img" .
(cd "$out" && sha256sum "$host" "$img" > SHA256SUMS)

node - "$here/artifacts.json" "$tag" "$repo" "$out" "$host" "$img" "$stage" <<'EOF'
const fs = require("fs"), path = require("path"), { execFileSync } = require("child_process");
const [file, tag, repo, out, host, img, stage] = process.argv.slice(2);
const sha = (p) => execFileSync("sha256sum", [p], { encoding: "utf8" }).split(" ")[0];
const files = (dir) => Object.fromEntries(fs.readdirSync(dir).sort().map((n) => [n, sha(path.join(dir, n))]));
const doc = {
  tag,
  base_url: `https://github.com/${repo}/releases/download/${tag}`,
  archives: [
    { name: host, sha256: sha(path.join(out, host)), files: files(path.join(stage, "host")) },
    { name: img, sha256: sha(path.join(out, img)), files: files(path.join(stage, "guest")) },
  ],
};
fs.writeFileSync(file, JSON.stringify(doc, null, 2) + "\n");
EOF
cat "$out/SHA256SUMS"
