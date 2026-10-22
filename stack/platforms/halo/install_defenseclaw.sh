#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_defenseclaw.sh — build the DefenseClaw gateway at the pinned release
# into $HALO_TOOLS/bin and check it answers an inspect call. Idempotent.
#
#   bash stack/platforms/halo/install_defenseclaw.sh
#
# Never runs `defenseclaw setup`, which patches ~/.claude/settings.json.
# Start it for the gateway with platforms/halo/start_defenseclaw.sh.
set -euo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HALO_DIR/env.sh"
source "$HALO_DIR/versions.env"
say(){ printf '\n\033[1;36m[defenseclaw]\033[0m %s\n' "$*"; }

command -v go >/dev/null || { echo "FATAL: Go is missing; run ./install.sh first" >&2; exit 2; }
bash "$HALO_DIR/start_defenseclaw.sh" --preflight
SRC="$HALO_TOOLS/repos/defenseclaw"
BIN="$HALO_TOOLS/bin/defenseclaw-gateway"

if [ ! -d "$SRC/.git" ]; then
  say "cloning $DEFENSECLAW_GIT"
  git clone --filter=blob:none "$DEFENSECLAW_GIT" "$SRC"
fi
( cd "$SRC" \
  && { git rev-parse -q --verify "${DEFENSECLAW_REF}^{commit}" >/dev/null || git fetch --filter=blob:none --tags origin; } \
  && git checkout -q --detach "$DEFENSECLAW_REF" )

if [ ! -x "$BIN" ] || [ "$(cat "$BIN.version" 2>/dev/null)" != "$DEFENSECLAW_REF" ]; then
  say "building defenseclaw-gateway $DEFENSECLAW_REF"
  # `make gateway`, not `go build`: it drops the placeholder the gateway's
  # //go:embed of the OpenClaw extension needs on a fresh clone.
  ( cd "$SRC" && make SHELL=/bin/bash gateway )
  install -m 0755 "$SRC/defenseclaw-gateway" "$BIN"
  echo "$DEFENSECLAW_REF" > "$BIN.version"
else say "defenseclaw-gateway $DEFENSECLAW_REF present"; fi

say "inspect smoke test"
bash "$HALO_DIR/start_defenseclaw.sh" --smoke
say "DONE"
