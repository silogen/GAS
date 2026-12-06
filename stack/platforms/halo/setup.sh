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
# the repo. A release (env.sh's GAS_PREBUILT) brings AXIS and axis-channel
# built, so it installs no Rust and builds neither.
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

if [ -n "$GAS_PREBUILT" ]; then
  # --- a release: AXIS and axis-channel as CI built them --------------------
  # .axis-ref names the commit built.
  say "release: AXIS and axis-channel from $GAS_PREBUILT (no Rust, no build)"
  . "$HALO_DIR/prebuilt.sh"
  prebuilt_verify "$GAS_PREBUILT" || exit 1
  [ "$(cat "$GAS_PREBUILT/axis/.axis-ref")" = "$AXIS_REPO $AXIS_REF" ] \
    || { echo "FATAL: the release's AXIS is $(cat "$GAS_PREBUILT/axis/.axis-ref"), but versions.env pins $AXIS_REPO $AXIS_REF" >&2; exit 1; }
  rm -f "$HALO_TOOLS/bin/.axis-ref"
  install -m 0755 "$GAS_PREBUILT/axis/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper} "$HALO_TOOLS/bin/"
  cp "$GAS_PREBUILT/axis/.axis-ref" "$HALO_TOOLS/bin/.axis-ref"
else
  # --- Rust ----------------------------------------------------------------
  # env.sh leaves CARGO_HOME unset when it keeps the machine's own rustup.
  if { [ -n "${CARGO_HOME:-}" ] && [ ! -x "$CARGO_HOME/bin/cargo" ]; } \
    || { [ -z "${CARGO_HOME:-}" ] && ! command -v cargo >/dev/null 2>&1; }; then
    say "installing Rust (rustup, minimal) -> $HALO_TOOLS/{rustup,cargo}"
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal
  else say "Rust present"; fi
  cargo --version

  # --- AXIS (public, build from source) -----------------------------------
  # axis_build.sh checks out AXIS_REF and rebuilds when bin/.axis-ref names
  # another repo or commit; it refuses a checkout with local changes.
  . "$HALO_DIR/axis_build.sh"
  axis_build || exit 1

  # --- axis-channel (SCM_RIGHTS mint + LD_PRELOAD) and sandbox-helper -------
  # install_service_accounts.sh installs sandbox-helper from target/release on
  # every desk, with or without the session microVM.
  say "building axis-channel and sandbox-helper"
  ( cd "$CSI/isolation_sandbox" && cargo build --release -p axis-channel -p sandbox-helper )
fi
cp "$CSI/isolation_sandbox/target/release/axis-channel" "$HALO_TOOLS/bin/axis-channel"
if [ ! -f "$CSI/isolation_sandbox/target/release/libaxis_channel.so" ]; then
  echo "FAIL: libaxis_channel.so is not beside axis-channel in $CSI/isolation_sandbox/target/release" >&2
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
# release.yml runs these on the release's commit before it packs it; the smoke
# tests below still check this host.
if [ -n "$GAS_PREBUILT" ]; then
  say "unit tests: run by release.yml on $(cat "$CSI/../.gas-ref"), not again here"
else
  say "running unit tests"
  tests_log="$HALO_TOOLS/unit-tests.log"
  tests_rc=0
  ( cd "$CSI" && node --test 'gateway/**/*.test.js' ) > "$tests_log" 2>&1 || tests_rc=$?
  grep -E '^# (tests|pass|fail)' "$tests_log" || true
  if [ "$tests_rc" != 0 ]; then
    echo "FAILED unit tests (node --test exited $tests_rc):" >&2
    grep -E '^[[:space:]]*not ok ' "$tests_log" | sed -E 's/^[[:space:]]*not ok [0-9]+ - /  /' | sort -u >&2
    echo "the full output is $tests_log" >&2
    exit 1
  fi
fi

# --- AXIS smoke test -------------------------------------------------------
say "AXIS smoke test (expect ROCM_OK)"
# A stale axisd under $XDG_RUNTIME_DIR/axis makes `axis run` wait forever.
timeout 30 axis run --policy "$HALO_DIR/axis-policy-native.yaml" -- bash -c 'echo ROCM_OK' </dev/null 2>/dev/null | grep -q ROCM_OK \
  && echo "  AXIS OK" || { echo "  AXIS SMOKE FAILED — check policy/perms, or a stale daemon in ${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/axis" >&2; exit 1; }

say "DONE. Now:  bash $HALO_DIR/run.sh"
