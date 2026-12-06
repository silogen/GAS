#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# get-gas.sh — download a GAS release for Linux, check it, unpack it and run
# its install.sh. Attached to every release (release.yml).
#
#   gh release download vX.Y.Z -R silogen/GAS -p get-gas.sh -p gas-vX.Y.Z.sigstore.json &&
#   gh attestation verify get-gas.sh -R silogen/GAS --bundle gas-vX.Y.Z.sigstore.json \
#     --signer-workflow silogen/GAS/.github/workflows/release.yml \
#     --source-ref refs/tags/vX.Y.Z --deny-self-hosted-runners &&
#   bash get-gas.sh --version vX.Y.Z [--dir ~/gas] [-- --no-router]
#
# Check this script's own provenance, as above, before running it: it is what
# checks the archive, and nothing checks it once it runs.
#
#   --version vX.Y.Z   the release (default: the latest one that is not a prerelease),
#                      or a nightly, nightly-<commit>
#   --nightly          the newest nightly: a prerelease release.yml builds each day
#                      from main's latest commit
#   --dir DIR          where to unpack (default: ./gas-<version>); must not exist
#   --no-install       unpack only
#   --from DIR         take the archive and SHA256SUMS from DIR, not the release (CI)
#   -- ARGS            passed to install.sh (./install.sh --help)
#
# The repository is private, so the download signs in with gh (gh auth login).
# The archive must match the release's SHA256SUMS and, from a release, carry
# the provenance release.yml signed for that tag (a nightly: for main at its
# commit) on a GitHub-hosted runner (gh attestation verify), or nothing is
# unpacked. The provenance is the release's signed bundle,
# gas-<version>.sigstore.json. Only v0.1.0, released before there was one, is
# checked against GitHub's attestations for the archive instead, which gh
# lists newest first, at most 1000.
set -euo pipefail

repo=silogen/GAS
version="" dir="" install=1 from="" nightly=0
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version="${2:?--version needs a value}"; shift 2 ;;
    --nightly) nightly=1; shift ;;
    --dir) dir="${2:?--dir needs a value}"; shift 2 ;;
    --no-install) install=0; shift ;;
    --from) from="${2:?--from needs a value}"; shift 2 ;;
    --) shift; break ;;
    -h|--help) sed -n '6,25p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || echo "see the header of get-gas.sh"; exit 0 ;;
    *) echo "get-gas.sh: unknown option $1 (--help)" >&2; exit 2 ;;
  esac
done

[ "$(uname -s)/$(uname -m)" = "Linux/x86_64" ] || { echo "get-gas.sh: GAS releases are for Linux x86_64 (Windows: stack\\platforms\\windows\\gas.cmd install)" >&2; exit 2; }
[ -n "$from" ] || command -v gh >/dev/null || { echo "get-gas.sh: needs gh, signed in to GitHub (https://cli.github.com, then gh auth login)" >&2; exit 2; }
if [ "$nightly" = 1 ]; then
  [ -z "$version" ] || { echo "get-gas.sh: --nightly or --version, not both" >&2; exit 2; }
  [ -z "$from" ] || { echo "get-gas.sh: --from needs --version" >&2; exit 2; }
  # --paginate runs --jq on each page, so the newest is chosen across pages here.
  version="$(gh api --paginate "repos/$repo/releases?per_page=100" --jq \
    '.[] | select(.prerelease and (.draft | not) and (.tag_name | test("^nightly-[0-9a-f]{40}$"))) | "\(.published_at) \(.tag_name)"' \
    | sort | tail -n 1 | cut -d' ' -f2)" \
    || { echo "get-gas.sh: could not list the releases of $repo (gh's error is above)" >&2; exit 2; }
  [ -n "$version" ] || { echo "get-gas.sh: no nightly of $repo to install" >&2; exit 2; }
elif [ -z "$version" ]; then
  [ -z "$from" ] || { echo "get-gas.sh: --from needs --version" >&2; exit 2; }
  version="$(gh release view -R "$repo" --json tagName -q .tagName 2>/dev/null)" \
    || { echo "get-gas.sh: no release of $repo to install; name one with --version" >&2; exit 2; }
fi
# Where release.yml built it: a vX.Y.Z from its tag, a nightly from main at its commit.
if [[ "$version" =~ ^nightly-([0-9a-f]{40})$ ]]; then
  source=(--source-ref refs/heads/main --source-digest "${BASH_REMATCH[1]}")
elif [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]]; then
  source=(--source-ref "refs/tags/$version")
else
  echo "get-gas.sh: $version is not a GAS release (vX.Y.Z, or nightly-<commit>)" >&2; exit 2
fi
tgz="gas-$version-linux-x86_64.tar.gz"
bundle="gas-$version.sigstore.json"
dir="${dir:-$PWD/gas-$version}"
[ ! -e "$dir" ] || { echo "get-gas.sh: $dir exists; remove it or pass --dir" >&2; exit 2; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
if [ -n "$from" ]; then
  cp "$from/$tgz" "$from/SHA256SUMS" "$tmp/"
else
  echo "[get-gas] downloading $repo $version"
  # gh skips a pattern no asset matches; a missing archive fails at SHA256SUMS.
  gh release download "$version" -R "$repo" -p "$tgz" -p SHA256SUMS -p "$bundle" -D "$tmp"
fi
grep "  $tgz\$" "$tmp/SHA256SUMS" > "$tmp/want" || { echo "get-gas.sh: SHA256SUMS of $version names no $tgz" >&2; exit 1; }
( cd "$tmp" && sha256sum -c --quiet --strict want ) || { echo "get-gas.sh: $tgz is not the one $version's SHA256SUMS names" >&2; exit 1; }
if [ -z "$from" ]; then
  gh attestation verify --help >/dev/null 2>&1 || { echo "get-gas.sh: this gh has no 'attestation verify'; update gh (https://cli.github.com)" >&2; exit 2; }
  # A bundle that is there but does not pass refuses; it is never looked up instead.
  if [ -f "$tmp/$bundle" ]; then proof=(--bundle "$tmp/$bundle")
  elif [ "$version" = v0.1.0 ]; then proof=(--limit 1000)
  else echo "get-gas.sh: $version has no $bundle, its signed provenance" >&2; exit 1
  fi
  gh attestation verify "$tmp/$tgz" -R "$repo" "${proof[@]}" --signer-workflow "$repo/.github/workflows/release.yml" \
    "${source[@]}" --deny-self-hosted-runners >/dev/null \
    || { echo "get-gas.sh: $tgz has no provenance from $repo's release.yml for $version" >&2; exit 1; }
  echo "[get-gas] provenance: built by release.yml for $version on a GitHub-hosted runner"
fi

mkdir -p "$dir"
tar -xzf "$tmp/$tgz" -C "$dir" --strip-components=1
echo "[get-gas] $version in $dir ($(cat "$dir/.gas-ref"))"
if [ "$install" = 1 ]; then
  cd "$dir"
  rm -rf "$tmp"; trap - EXIT
  exec ./install.sh "$@"
fi
echo "[get-gas] next: cd $dir && ./install.sh"
