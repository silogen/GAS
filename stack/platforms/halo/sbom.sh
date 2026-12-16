#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The Linux release's SPDX SBOM (release.yml): Syft over the unpacked archive,
# plus what Syft cannot see in it. The rootfs's Ubuntu packages are read from
# prebuilt/microvm/rootfs-packages (pack_release.sh), scanned as a root of its
# own so Syft finds each package's copyright file, and listed under
# rootfs.ext4; the guest kernel, which no cataloger finds in vmlinux, is added
# with its tag and source (versions.env).
#
#   sbom.sh <syft> <gas-<version> dir> <version> <out.spdx.json>
set -euo pipefail
syft="${1:?syft}"; tree="${2:?unpacked archive}"; version="${3:?version}"; out="${4:?out}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$here/versions.env"
source "$here/prebuilt.sh"
die(){ echo "sbom.sh: $*" >&2; exit 2; }

rp=prebuilt/microvm/rootfs-packages
[ -s "$tree/$rp/packages.tsv" ] || die "no $tree/$rp/packages.tsv"
[ "$(cat "$tree/prebuilt/microvm/vmlinux.tag")" = "$GUEST_KERNEL_TAG" ] || die "the kernel is not versions.env's $GUEST_KERNEL_TAG"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
export SYFT_CHECK_FOR_APP_UPDATE=false
"$syft" scan "dir:$tree" --exclude "./$rp/**" --source-name gas --source-version "$version" -q -o "spdx-json=$tmp/gas.json"
"$syft" scan "dir:$tree/$rp" --source-name rootfs.ext4 --source-version "$(cut -d' ' -f1 "$tree/prebuilt/microvm/rootfs.ext4.sha256")" \
  -q -o "spdx-json=$tmp/rootfs.json"

jq --slurpfile r "$tmp/rootfs.json" --arg rp "$rp/" --arg tag "$GUEST_KERNEL_TAG" \
   --arg src "$(kernel_source_name)" --arg srcsha "$GUEST_KERNEL_SOURCE_SHA256" '
  def root: [.relationships[] | select(.spdxElementId == "SPDXRef-DOCUMENT" and .relationshipType == "DESCRIBES")
             | .relatedSpdxElement] | if length == 1 then .[0] else error("not one DESCRIBES") end;
  def rename($from; $to): if . == $from then $to else . end;
  $r[0] as $r | root as $gas | ($r | root) as $fs
  | "SPDXRef-Package-rootfs.ext4" as $rid | "SPDXRef-Package-linux-kernel" as $kid
  | .packages += [$r.packages[] | if .SPDXID == $fs then .SPDXID = $rid | .name = "prebuilt/microvm/rootfs.ext4" else . end]
  | .packages += [{
      SPDXID: $kid, name: "linux", versionInfo: $tag, supplier: "NOASSERTION",
      downloadLocation: "https://github.com/amazonlinux/linux/archive/refs/tags/\($tag).tar.gz",
      packageFileName: $src, checksums: [{algorithm: "SHA256", checksumValue: $srcsha}], filesAnalyzed: false,
      sourceInfo: "prebuilt/microvm/vmlinux, built from \($src) with prebuilt/microvm/vmlinux.config; the source is a release asset",
      licenseConcluded: "GPL-2.0-only", licenseDeclared: "GPL-2.0-only", copyrightText: "NOASSERTION",
      externalRefs: [{referenceCategory: "PACKAGE-MANAGER", referenceType: "purl", referenceLocator: "pkg:github/amazonlinux/linux@\($tag)"}],
      primaryPackagePurpose: "OPERATING-SYSTEM"}]
  | .files = ((.files // []) + [($r.files // [])[] | .fileName = $rp + .fileName])
  | .hasExtractedLicensingInfos = ((.hasExtractedLicensingInfos // []) + ($r.hasExtractedLicensingInfos // []) | unique_by(.licenseId))
  | .relationships += [$r.relationships[] | select(.spdxElementId != "SPDXRef-DOCUMENT")
                       | .spdxElementId |= rename($fs; $rid) | .relatedSpdxElement |= rename($fs; $rid)]
  | .relationships += [{spdxElementId: $gas, relatedSpdxElement: $rid, relationshipType: "CONTAINS"},
                       {spdxElementId: $gas, relatedSpdxElement: $kid, relationshipType: "CONTAINS"}]
' "$tmp/gas.json" > "$tmp/sbom.json"

want="$(tail -n +2 "$tree/$rp/packages.tsv" | wc -l)"
jq -e --argjson want "$want" '
  ([.packages[] | select(any(.externalRefs[]?; .referenceLocator | startswith("pkg:deb/ubuntu/")))] | length) == $want
  and any(.packages[]; .SPDXID == "SPDXRef-Package-linux-kernel")
  and ([.packages[].SPDXID] | length) == ([.packages[].SPDXID] | unique | length)' "$tmp/sbom.json" >/dev/null \
  || die "the SBOM does not list the rootfs's $want Ubuntu packages and the kernel once each"
mv "$tmp/sbom.json" "$out"
