#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The licence texts of the third-party crates linked into sandbox-helper,
# axis-channel and sandbox-runner, which a release must carry.
#
#   crate_licenses.sh <out-dir>
#
# Takes the normal (not dev or build) dependencies of those three crates in
# stack/isolation_sandbox for x86_64 Linux from cargo metadata, checks each
# crate's archive in $CARGO_HOME/registry/cache against Cargo.lock's checksum
# and copies its top-level legal files to <out-dir>/<name>-<version>/. A crate
# that publishes none gets the file pinned in the table below, fetched from its
# repository at the commit it was published from. Writes the index to
# <out-dir>/CRATES. <out-dir> must not exist or be empty.
set -euo pipefail
out="${1:?out dir}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sbx="$(cd "$here/../../isolation_sandbox" && pwd)"
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
roots='["sandbox-helper", "axis-channel", "sandbox-runner"]'
die(){ echo "crate_licenses.sh: $*" >&2; exit 2; }

# <name>-<version> <url> <sha256>; saved as the URL's file name.
overrides=$(cat <<'EOF'
EOF
)

[ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || die "$out is not empty"
[ -s "$sbx/Cargo.lock" ] || die "no $sbx/Cargo.lock"
mkdir -p "$(dirname "$out")"
stage="$(mktemp -d "${out%/}.tmp.XXXXXX")"; work="$(mktemp -d)"
trap 'rm -rf "$stage" "$work"' EXIT

cargo fetch --locked --manifest-path "$sbx/Cargo.toml" >&2
cargo metadata --locked --format-version 1 --filter-platform x86_64-unknown-linux-gnu \
  --manifest-path "$sbx/Cargo.toml" > "$work/metadata.json"

declare -A sum
while read -r n v c; do sum["$n $v"]="$c"; done \
  < <(awk -F'"' '/^\[\[package\]\]/{n=v=""} /^name = /{n=$2} /^version = /{v=$2} /^checksum = /{print n, v, $2}' "$sbx/Cargo.lock")

jq -r --argjson roots "$roots" '
  .workspace_members as $ws
  | (reduce .resolve.nodes[] as $n ({}; .[$n.id] = [$n.deps[] | select(any(.dep_kinds[]; .kind == null)) | .pkg])) as $g
  | def close: . as $s | ([$s[], ($s[] | $g[.][])] | unique) as $t | if $t == $s then $s else $t | close end;
  ([.packages[] | select(.id as $id | $ws | index($id)) | select(.name as $r | $roots | index($r)) | .id] | close) as $all
  | .packages[] | select(.id as $id | ($all | index($id)) and ($ws | index($id) | not))
  | [.name, .version, (.source // "path"), (.license // (if .license_file then "license-file \(.license_file)" else "" end))]
  | @tsv' "$work/metadata.json" | LC_ALL=C sort > "$work/crates"
[ "$(wc -l < "$work/crates")" -gt 0 ] || die "cargo metadata names no crate under $roots"

bad=(); missing=(); index=()
while IFS=$'\t' read -r name version source license; do
  crate="$name-$version"
  case "$source" in
    registry+*|sparse+*) ;;
    *) bad+=("$crate ($source)"); continue ;;
  esac
  archives=("$cargo_home"/registry/cache/*/"$crate.crate")
  [ -f "${archives[0]}" ] || die "$crate.crate is not in $cargo_home/registry/cache"
  [ -n "${sum["$name $version"]:-}" ] || die "Cargo.lock has no checksum for $crate"
  [ "$(sha256sum < "${archives[0]}" | cut -d' ' -f1)" = "${sum["$name $version"]}" ] \
    || die "${archives[0]} is not the $crate Cargo.lock names"

  members=(); files=()
  while IFS= read -r path; do
    rel="${path#"$crate/"}"; lower="${rel,,}"
    [ "$rel" != "$path" ] || continue
    if [[ "$lower" =~ ^(licen[cs]e|unlicense|copying|notice|copyright|patents)([-._][^/]*)?$ || "$lower" =~ ^licen[cs]es?/[^/]+$ ]]; then
      members+=("$path"); files+=("$rel")
    fi
  done < <(tar -tzf "${archives[0]}" | LC_ALL=C sort)
  mkdir -p "$stage/$crate"
  if [ "${#members[@]}" -gt 0 ]; then
    tar -xzf "${archives[0]}" -C "$work" -- "${members[@]}"
    for rel in "${files[@]}"; do
      [[ -f "$work/$crate/$rel" && ! -L "$work/$crate/$rel" ]] || die "$crate/$rel in its archive is not a file"
      mkdir -p "$(dirname "$stage/$crate/$rel")"
      cp "$work/$crate/$rel" "$stage/$crate/$rel"
    done
  else
    read -r _ url pin <<<"$(awk -v c="$crate" '$1 == c' <<<"$overrides")"
    [ -n "$url" ] || { missing+=("$crate"); continue; }
    file="${url##*/}"
    curl -fsSL "$url" -o "$work/download" || die "could not fetch $url"
    [ "$(sha256sum < "$work/download" | cut -d' ' -f1)" = "$pin" ] || die "$url is not the file pinned for $crate"
    mv "$work/download" "$stage/$crate/$file"; files=("$file")
  fi
  index+=("$name"$'\t'"$version"$'\t'"$license"$'\t'"${files[*]}")
done < "$work/crates"

[ "${#bad[@]}" -eq 0 ] || die "not from a registry (a git or path dependency), so no checked archive: ${bad[*]}"
[ "${#missing[@]}" -eq 0 ] || die "no licence text in the archive and none pinned in $0's overrides: ${missing[*]}"

{
  echo "The third-party Rust crates linked into sandbox-helper, axis-channel and sandbox-runner (x86_64 Linux; also the proc-macro crates that build them, and their dependencies), and their licence texts in <name>-<version>/."
  printf 'name\tversion\tlicense\tfiles\n'
  printf '%s\n' "${index[@]}"
} > "$stage/CRATES"
find "$stage" -type d -exec chmod 0755 {} +
find "$stage" -type f -exec chmod 0644 {} +
[ ! -e "$out" ] || rmdir "$out"
mv "$stage" "$out"
echo "$out: ${#index[@]} crates"
