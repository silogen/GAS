#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install.sh — from a fresh clone to a working deskside gateway, no sudo.
#
#   ./install.sh                      Node 22, Claude Code, Go, Rust, AXIS, npm deps, unit tests
#   ./install.sh --with-router        + vLLM Semantic Router and its embedding models
#   ./install.sh --with-defenseclaw   + DefenseClaw gateway
#   ./install.sh --with-microvm       + Firecracker, guest kernel, rootfs, sandbox-helper
#   ./install.sh --all                all of the above
#   ./install.sh --check              report what is installed; install nothing
#
# Node goes to ~/.nvm, everything else to $HALO_TOOLS (default ~/halo-toolchain).
# Dotfiles are not touched: use `source stack/platforms/halo/env.sh` in each
# shell. Versions are pinned in stack/platforms/halo/versions.env. Re-running
# is safe and only redoes what is missing or out of date.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HALO_DIR="$ROOT/stack/platforms/halo"
source "$HALO_DIR/versions.env"

with_router=0 with_dc=0 with_vm=0 check_only=0
for a in "$@"; do
  case "$a" in
    --with-router) with_router=1 ;;
    --with-defenseclaw) with_dc=1 ;;
    --with-microvm) with_vm=1 ;;
    --all) with_router=1 with_dc=1 with_vm=1 ;;
    --check) check_only=1 ;;
    -h|--help) sed -n '6,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $a (see --help)" >&2; exit 2 ;;
  esac
done

say(){ printf '\n\033[1;35m[install]\033[0m %s\n' "$*"; }
row(){ printf '  %-14s %-8s %s\n' "$1" "$2" "$3"; }

check(){
  set +e
  source "$HALO_DIR/env.sh" >/dev/null 2>&1
  local core_ok=0 v
  echo; echo "Core"
  v="$(node --version 2>/dev/null)"
  if [ "$v" = "v$NODE_VERSION" ] && [ "$(command -v node)" = "$NVM_DIR/versions/node/v$NODE_VERSION/bin/node" ]; then
    row node ok "$v ($(command -v node))"
  else row node MISSING "need Node $NODE_VERSION via nvm, found ${v:-none} ($(command -v node || echo none))"; core_ok=1; fi
  v="$(claude --version 2>/dev/null | awk '{print $1}')"
  [ "$v" = "$CLAUDE_CODE_VERSION" ] && row claude ok "$v" || { row claude MISSING "need $CLAUDE_CODE_VERSION, found ${v:-none}"; core_ok=1; }
  v="$(go version 2>/dev/null | awk '{print $3}')"
  [ "$v" = "go$GO_VERSION" ] && row go ok "$v" || { row go MISSING "need go$GO_VERSION, found ${v:-none}"; core_ok=1; }
  v="$(cargo --version 2>/dev/null)"
  [ -n "$v" ] && row rust ok "$v" || { row rust MISSING ""; core_ok=1; }
  v="$(git -C "$HALO_TOOLS/repos/axis" rev-parse HEAD 2>/dev/null)"
  if [ -x "$HALO_TOOLS/bin/axis" ] && [ "$v" = "$AXIS_REF" ]; then row axis ok "$(axis --version 2>/dev/null) @ ${v:0:7}"
  else row axis MISSING "need $AXIS_REPO @ ${AXIS_REF:0:7}"; core_ok=1; fi
  [ -d "$ROOT/stack/node_modules/better-sqlite3" ] && row npm-deps ok "stack/node_modules" || { row npm-deps MISSING ""; core_ok=1; }

  echo; echo "Inference"
  v="$(curl -sf -m 3 "http://127.0.0.1:${LEMONADE_PORT:-13305}/api/v1/health" 2>/dev/null \
       | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("model_loaded") or "no model loaded")' 2>/dev/null)"
  if [ -n "$v" ]; then row lemonade ok ":${LEMONADE_PORT:-13305}, $v"
  elif command -v lemonade-server >/dev/null || command -v lemond >/dev/null; then row lemonade off "installed, not running: bash stack/lemonade/run_lemonade.sh"
  else row lemonade MISSING "local tier needs Lemonade: https://lemonade-server.ai/install_options.html#linux"; fi

  echo; echo "Optional"
  v="$(git -C "$ROUTER_REPO_DIR" describe --tags 2>/dev/null)"
  if [ -x "$ROUTER_REPO_DIR/bin/router" ] && [ -d "$ROUTER_REPO_DIR/models/mom-embedding-light" ] && [ "$v" = "$ROUTER_REF" ]; then
    row router ok "$v ($ROUTER_REPO_DIR)"
  else row router -- "./install.sh --with-router"; fi
  if [ "$(cat "$HALO_TOOLS/bin/defenseclaw-gateway.version" 2>/dev/null)" = "$DEFENSECLAW_REF" ]; then
    if v="$(bash "$HALO_DIR/start_defenseclaw.sh" --check-perms 2>&1)"; then row defenseclaw ok "$DEFENSECLAW_REF"
    else row defenseclaw blocked "$v"; fi
  else row defenseclaw -- "./install.sh --with-defenseclaw"; fi
  if [ -x "$MICROVM_ARTIFACTS/firecracker" ] && [ -s "$MICROVM_ARTIFACTS/vmlinux" ] && [ -s "$MICROVM_ARTIFACTS/rootfs.ext4" ]; then
    row microvm ok "$(cat "$MICROVM_ARTIFACTS/vmlinux.tag" 2>/dev/null), $MICROVM_ARTIFACTS"
  else row microvm -- "./install.sh --with-microvm"; fi
  echo
  set -e
  return "$core_ok"
}

if [ "$check_only" = 1 ]; then check; exit $?; fi

# --- preflight ----------------------------------------------------------------
[ "$(uname -s)/$(uname -m)" = "Linux/x86_64" ] || { echo "FATAL: Linux x86_64 only" >&2; exit 2; }
missing=()
for c in git curl tar python3 make gcc pkg-config; do command -v "$c" >/dev/null || missing+=("$c"); done
python3 -c 'import venv, sqlite3' 2>/dev/null || missing+=("python3-venv")
if [ "${#missing[@]}" -gt 0 ]; then
  echo "FATAL: missing system packages: ${missing[*]}" >&2
  echo "  Ubuntu/Debian: sudo apt-get install -y git curl tar python3 python3-venv build-essential pkg-config" >&2
  exit 2
fi
curl -sfI -m 10 https://github.com >/dev/null || { echo "FATAL: no outbound HTTPS to github.com" >&2; exit 2; }

# --- Node via nvm ---------------------------------------------------------------
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if [ ! -s "$NVM_DIR/nvm.sh" ]; then
  say "installing nvm $NVM_VERSION -> $NVM_DIR"
  curl -fsSL "https://raw.githubusercontent.com/nvm-sh/nvm/$NVM_VERSION/install.sh" | PROFILE=/dev/null bash
fi
set +u; . "$NVM_DIR/nvm.sh"
if [ "$(nvm version "$NODE_VERSION")" = "N/A" ]; then
  say "installing Node $NODE_VERSION"
  nvm install "$NODE_VERSION"
fi
nvm alias default "$NODE_VERSION" >/dev/null
nvm use "$NODE_VERSION" >/dev/null; set -u
say "node $(node --version) / npm $(npm --version)"

# --- Claude Code ----------------------------------------------------------------
if [ "$(claude --version 2>/dev/null | awk '{print $1}')" != "$CLAUDE_CODE_VERSION" ]; then
  say "installing Claude Code $CLAUDE_CODE_VERSION"
  npm install -g --no-audit --no-fund "@anthropic-ai/claude-code@$CLAUDE_CODE_VERSION" >/dev/null
fi
say "claude $(claude --version)"

# --- Go, Rust, AXIS, npm deps, unit tests, AXIS smoke ---------------------------
( cd "$ROOT/stack" && bash "$HALO_DIR/setup.sh" )

[ "$with_router" = 1 ] && bash "$HALO_DIR/install_router.sh"
[ "$with_dc" = 1 ] && bash "$HALO_DIR/install_defenseclaw.sh"
[ "$with_vm" = 1 ] && bash "$HALO_DIR/install_microvm.sh"

say "installed"
check || { echo "Core is incomplete; see above." >&2; exit 1; }
echo "Next, in each new shell:  source stack/platforms/halo/env.sh"
echo "Then see README.md, \"Run it\"."
