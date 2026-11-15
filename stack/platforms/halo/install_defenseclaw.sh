#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_defenseclaw.sh — install the DefenseClaw gateway at the pinned
# release into $HALO_TOOLS/bin, fetch that release's rule packs, and check
# the AMD pack decides a safe and an unsafe command. Idempotent.
#
#   bash stack/platforms/halo/install_defenseclaw.sh
#
# The gateway is the release binary, checked against the sha256 pinned in
# versions.env. The release tarball carries no policies, so they come from
# the same tag of the source repo (sparse: policies/ only).
#
# Never runs `defenseclaw setup`, which patches ~/.claude/settings.json.
# Start it for the gateway with platforms/halo/start_defenseclaw.sh.
set -euo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HALO_DIR/env.sh"
source "$HALO_DIR/versions.env"
say(){ printf '\n\033[1;36m[defenseclaw]\033[0m %s\n' "$*"; }

case "$(uname -m)" in
  x86_64) arch=amd64; want="$DEFENSECLAW_SHA256_AMD64" ;;
  aarch64|arm64) arch=arm64; want="$DEFENSECLAW_SHA256_ARM64" ;;
  *) echo "FATAL: no DefenseClaw release for $(uname -m)" >&2; exit 2 ;;
esac

bash "$HALO_DIR/start_defenseclaw.sh" --preflight
SRC="$HALO_TOOLS/repos/defenseclaw"
BIN="$HALO_TOOLS/bin/defenseclaw-gateway"
mkdir -p "$HALO_TOOLS/bin" "$HALO_TOOLS/repos"

if [ ! -x "$BIN" ] || [ "$(cat "$BIN.version" 2>/dev/null)" != "$DEFENSECLAW_REF" ]; then
  tarball="defenseclaw-$DEFENSECLAW_REF-linux-$arch.tar.gz"
  say "downloading $tarball"
  tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
  curl -fsSL --retry 3 -o "$tmp/$tarball" "$DEFENSECLAW_RELEASES/download/$DEFENSECLAW_REF/$tarball"
  got="$(sha256sum "$tmp/$tarball" | cut -d' ' -f1)"
  [ "$got" = "$want" ] || { echo "FATAL: $tarball sha256 $got, versions.env pins $want" >&2; exit 2; }
  tar -xzf "$tmp/$tarball" -C "$tmp" defenseclaw-gateway
  install -m 0755 "$tmp/defenseclaw-gateway" "$BIN"
  echo "$DEFENSECLAW_REF" > "$BIN.version"
else say "defenseclaw-gateway $DEFENSECLAW_REF present"; fi

if [ ! -d "$SRC/.git" ]; then
  say "cloning the rule packs from $DEFENSECLAW_GIT"
  git clone --filter=blob:none --no-checkout "$DEFENSECLAW_GIT" "$SRC"
  git -C "$SRC" sparse-checkout set policies
fi
( cd "$SRC" \
  && { git rev-parse -q --verify "${DEFENSECLAW_REF}^{commit}" >/dev/null || git fetch --filter=blob:none --tags origin; } \
  && git checkout -q --detach "$DEFENSECLAW_REF" )

say "smoke test"
# On an upgrade the installed gas-policy holds 18970 and 18971: the smoke
# test's own DefenseClaw then takes the first free pair above them.
held(){ [ -n "$(ss -ltnH "sport = :$1" 2>/dev/null)" ]; }
if [ -z "${DC_PORT:-}" ] && { held 18970 || held 18971; }; then
  smoke_port=""
  for p in $(seq 18980 2 19098); do
    held "$p" || held "$((p + 1))" || { smoke_port="$p"; break; }
  done
  [ -n "$smoke_port" ] || { echo "FATAL: 18970 is in use and no free port pair in 18980-19099 for the smoke test; set DC_PORT" >&2; exit 2; }
  say "18970 is in use (the installed gas-policy?): the smoke test's DefenseClaw listens on $smoke_port-$((smoke_port + 1))"
  export DC_PORT="$smoke_port" DC_GUARDRAIL_PORT="$((smoke_port + 1))"
fi
bash "$HALO_DIR/start_defenseclaw.sh" --smoke
say "DONE"
