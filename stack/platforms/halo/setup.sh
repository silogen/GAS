#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# platforms/halo/setup.sh — one-shot, idempotent toolchain bring-up for
# gateway on a Strix Halo deskside (or any clean Ubuntu box).
# Re-running is safe. Everything is installed under $HALO_TOOLS and does NOT
# touch shared system paths, sudo, or the account's dotfiles.
#
#   source stack/platforms/halo/env.sh   # sets HALO_TOOLS, paths
#   bash   stack/platforms/halo/setup.sh
#   bash   stack/platforms/halo/run.sh
#
# The AXIS policy is the committed platforms/halo/axis-policy-native.yaml — this
# script only builds the external binaries (Go, Rust, AXIS) that can't live in
# the repo.
set -euo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CSI="$(dirname "$(dirname "$HALO_DIR")")"   # .../stack (halo lives under platforms/)
source "$HALO_DIR/env.sh"
# Go, AXIS_REPO and AXIS_REF are pinned there; override from the environment.
source "$HALO_DIR/versions.env"

say(){ printf '\n\033[1;36m[halo-setup]\033[0m %s\n' "$*"; }
have(){ command -v "$1" >/dev/null 2>&1; }

mkdir -p "$HALO_TOOLS"/{repos,bin,gopath,gocache}
chmod 755 "$HALO_TOOLS" "$HALO_TOOLS/bin"   # axis rejects a group/world-writable launcher dir

have node || { echo "FATAL: node not found. Run ./install.sh from the repo root, which installs Node via nvm"; exit 2; }
# npm ships WITH Node; if it is missing the box has a partial/system Node without
# npm on PATH. Fail fast here rather than deep inside the first `npm install`.
have npm || { echo "FATAL: npm not found. Install Node via nvm (bundles npm) so 'npm' is on PATH: https://github.com/nvm-sh/nvm"; exit 2; }
say "node $(node --version) / npm $(npm --version)"

# --- Go --------------------------------------------------------------------
if [ "$("$HALO_TOOLS/go/bin/go" version 2>/dev/null | awk '{print $3}')" != "go${GO_VERSION}" ]; then
  say "installing Go ${GO_VERSION} -> $HALO_TOOLS/go"
  curl -fsSL -o /tmp/go.tgz "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz"
  rm -rf "$HALO_TOOLS/go" && tar -C "$HALO_TOOLS" -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
else say "Go ${GO_VERSION} present"; fi
go version

# --- Rust ------------------------------------------------------------------
# env.sh leaves CARGO_HOME unset when it keeps the machine's own rustup.
if { [ -n "${CARGO_HOME:-}" ] && [ ! -x "$CARGO_HOME/bin/cargo" ]; } \
  || { [ -z "${CARGO_HOME:-}" ] && ! command -v cargo >/dev/null 2>&1; }; then
  say "installing Rust (rustup, minimal) -> $HALO_TOOLS/{rustup,cargo}"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal
else say "Rust present"; fi
cargo --version

# --- AXIS (public, build from source) -------------------------------------
if [ ! -d "$HALO_TOOLS/repos/axis/.git" ]; then
  say "cloning $AXIS_REPO"
  git clone --filter=blob:none "$AXIS_REPO" "$HALO_TOOLS/repos/axis"
fi
# Check out AXIS_REF on every run. A full SHA already present needs no fetch;
# anything else (a branch such as main, a tag) is fetched, so reruns pick up new
# commits. --tags keeps new release tags resolvable for install.sh --check.
( cd "$HALO_TOOLS/repos/axis" \
  && git remote set-url origin "$AXIS_REPO" \
  && if [[ "$AXIS_REF" =~ ^[0-9a-f]{40}$ ]] && git cat-file -e "${AXIS_REF}^{commit}" 2>/dev/null; then
       git checkout --detach "$AXIS_REF"
     else
       git fetch --filter=blob:none --tags origin "$AXIS_REF" && git checkout --detach FETCH_HEAD
     fi )
AXIS_COMMIT="$(git -C "$HALO_TOOLS/repos/axis" rev-parse HEAD)"
say "AXIS $AXIS_REF -> ${AXIS_COMMIT:0:12}"
# bin/.axis-ref records the repo and commit the binaries were built from, so a
# build from another repo or commit is rebuilt rather than kept.
if [ ! -x "$HALO_TOOLS/bin/axis" ] || [ "$(cat "$HALO_TOOLS/bin/.axis-ref" 2>/dev/null)" != "$AXIS_REPO $AXIS_COMMIT" ]; then
  say "building AXIS (cargo build --release; a few minutes)"
  ( cd "$HALO_TOOLS/repos/axis" && cargo build --release -p axis-cli -p axis-daemon -p axis-sandbox --bins )
  cp "$HALO_TOOLS/repos/axis/target/release/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper} "$HALO_TOOLS/bin/"
  chmod 755 "$HALO_TOOLS/bin/"*
  echo "$AXIS_REPO $AXIS_COMMIT" > "$HALO_TOOLS/bin/.axis-ref"
else say "AXIS present ($($HALO_TOOLS/bin/axis --version 2>/dev/null))"; fi

# --- axis-channel (SCM_RIGHTS mint + LD_PRELOAD) ---------------------------
say "building axis-channel"
( cd "$CSI/isolation_sandbox" && cargo build --release -p axis-channel )
cp "$CSI/isolation_sandbox/target/release/axis-channel" "$HALO_TOOLS/bin/axis-channel"
if [ ! -f "$CSI/isolation_sandbox/target/release/libaxis_channel.so" ]; then
  echo "FAIL: libaxis_channel.so was not built (need gcc)" >&2
  exit 1
fi
cp "$CSI/isolation_sandbox/target/release/libaxis_channel.so" "$HALO_TOOLS/bin/libaxis_channel.so"
chmod 755 "$HALO_TOOLS/bin/axis-channel" "$HALO_TOOLS/bin/libaxis_channel.so"

# --- lemonade-sdk (public, fallback build source) --------------------------
[ -d "$HALO_TOOLS/repos/lemonade-sdk/.git" ] || \
  git clone https://github.com/lemonade-sdk/lemonade.git "$HALO_TOOLS/repos/lemonade-sdk" || true

# --- repos/ symlinks so run_gateway.sh / run_lemonade.sh can find them -------
# Symlinks in both $HOME/repos and the legacy sibling path for compatibility.
say "linking repos into $HOME/repos"
mkdir -p "$HOME/repos"
ln -sfn "$HALO_TOOLS/repos/lemonade-sdk" "$HOME/repos/lemonade-sdk"

# --- npm deps + unit tests -------------------------------------------------
# Install npm deps at the stack root. The whole codebase (gateway + both planes
# + shared) resolves better-sqlite3 and the MCP SDK from $CSI/node_modules.
say "installing npm deps"
( cd "$CSI" && npm install --no-audit --no-fund >/dev/null )
say "running unit tests"
( cd "$CSI" && node --test 'gateway/**/*.test.js' 2>&1 | grep -E '# (tests|pass|fail)' )

# --- AXIS smoke test -------------------------------------------------------
say "AXIS smoke test (expect ROCM_OK)"
# A stale axisd under $XDG_RUNTIME_DIR/axis makes `axis run` wait forever.
timeout 30 axis run --policy "$HALO_DIR/axis-policy-native.yaml" -- bash -c 'echo ROCM_OK' </dev/null 2>/dev/null | grep -q ROCM_OK \
  && echo "  AXIS OK" || { echo "  AXIS SMOKE FAILED — check policy/perms, or a stale daemon in ${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/axis" >&2; exit 1; }

say "DONE. Now:  bash $HALO_DIR/run.sh"
