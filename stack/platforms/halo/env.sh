#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# platforms/halo/env.sh — source this to run gateway on a Strix Halo
# deskside. Repo-relative and self-locating: no per-user paths are hardcoded.
#
#   source stack/platforms/halo/env.sh
#   bash   stack/platforms/halo/run.sh          # functional loop
#
# The heavy toolchain (Go, Rust, the built AXIS binary) lives OUTSIDE the repo
# under $HALO_TOOLS (built by platforms/halo/setup.sh). Override HALO_TOOLS to
# relocate it. Safe to source multiple times.

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Toolchain root (built artifacts, not committed to the repo).
export HALO_TOOLS="${HALO_TOOLS:-$HOME/halo-toolchain}"

# Isolated Go / Rust caches under the toolchain root.
export GOPATH="$HALO_TOOLS/gopath"
export GOCACHE="$HALO_TOOLS/gocache"
export GOMODCACHE="$HALO_TOOLS/gopath/pkg/mod"
# Keep a Rust toolchain the machine already has: pointing RUSTUP_HOME at an
# empty dir breaks that rustup. CARGO_HOME then stays unset.
if [ -n "${RUSTUP_HOME:-}" ] || { [ ! -d "$HALO_TOOLS/rustup" ] && command -v rustup >/dev/null 2>&1; }; then
  :
else
  export RUSTUP_HOME="$HALO_TOOLS/rustup"
  export CARGO_HOME="$HALO_TOOLS/cargo"
fi

# Node 22 from nvm (install.sh installs both). Never the system Node.
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
if [ -s "$NVM_DIR/nvm.sh" ]; then
  . "$NVM_DIR/nvm.sh" >/dev/null 2>&1
  nvm use "$(. "$HALO_DIR/versions.env" && echo "$NODE_VERSION")" >/dev/null 2>&1 || true
fi
# Claude Code stays at CLAUDE_CODE_VERSION, the version GAS's launch is checked
# against (scripts/tool_gating.env.sh, CLAUDE_KNOWN_GOOD).
export DISABLE_AUTOUPDATER=1

# A release (pack_release.sh) carries AXIS, sandbox-helper, axis-channel and
# the microVM's kernel, rootfs and Firecracker, built in CI, under prebuilt/:
# setup.sh and install_microvm.sh install those and compile none of them. Set
# from this tree only, never from the caller, so a clone always builds its own.
# A prebuilt/ without its SHA256SUMS is still a release: prebuilt_verify refuses it.
GAS_PREBUILT=""
[ -d "$HALO_DIR/../../../prebuilt" ] && GAS_PREBUILT="$(cd "$HALO_DIR/../../../prebuilt" && pwd)"
export GAS_PREBUILT
# A script that builds sandbox-helper or axis-channel in a release (the e2e
# scripts do) builds them outside the tree: over the packed ones, every later
# prebuilt_verify, and so setup.sh and the installer, would refuse the release.
# A clone sourced in the same shell builds in its own tree again.
if [ -n "$GAS_PREBUILT" ] && [ -z "${CARGO_TARGET_DIR:-}" ]; then
  export CARGO_TARGET_DIR="$HALO_TOOLS/cargo-target"
elif [ -z "$GAS_PREBUILT" ] && [ "${CARGO_TARGET_DIR:-}" = "$HALO_TOOLS/cargo-target" ]; then
  unset CARGO_TARGET_DIR
fi

# Optional components, where install.sh puts them.
export ROUTER_REPO_DIR="${ROUTER_REPO_DIR:-$HALO_TOOLS/repos/semantic-router}"
export MICROVM_ARTIFACTS="${MICROVM_ARTIFACTS:-$HALO_TOOLS/microvm}"
export DEFENSECLAW_HOME="${DEFENSECLAW_HOME:-$HALO_TOOLS/defenseclaw}"
# The connector's default admission engine; start_defenseclaw.sh writes this token.
export DEFENSECLAW_TOKEN_FILE="${DEFENSECLAW_TOKEN_FILE:-$DEFENSECLAW_HOME/token}"

# PATH: built axis bin dir first, then Go, then Rust/cargo; the Python venvs
# (lemon-venv's lemonade-server, install_router.sh's hf-venv) go last. Their
# python3 lives under $HALO_TOOLS, which a sandboxed command cannot see: first
# on PATH, the gateway's policy probe could not start python3 and refused to
# start (host_socket_unprobed).
export PATH="$HALO_TOOLS/bin:$HALO_TOOLS/go/bin:${CARGO_HOME:+$CARGO_HOME/bin:}$PATH:$HALO_TOOLS/lemon-venv/bin:$HALO_TOOLS/hf-venv/bin"

# A private temp dir, so files with fixed names (the gateway's per-session
# trace statefile) don't collide with other users of a shared /tmp. Kept
# short: a deep TMPDIR pushes the microVM's unix sockets past the 108-byte
# limit. Lemonade needs it exec-capable, so with /tmp noexec it goes under
# $HALO_TOOLS instead.
if [ -z "${TMPDIR:-}" ]; then
  if findmnt -no OPTIONS --target /tmp 2>/dev/null | grep -qw noexec; then
    export TMPDIR="$HALO_TOOLS/tmp"
    mkdir -p "$TMPDIR" 2>/dev/null || true
  else
    _gas_tmp="/tmp/gas-$(id -u)"
    mkdir -m 700 "$_gas_tmp" 2>/dev/null || true
    # Only a real directory of ours that nobody else can write to.
    if [ -d "$_gas_tmp" ] && [ ! -L "$_gas_tmp" ] && [ -O "$_gas_tmp" ] \
       && [ "$(stat -c %a "$_gas_tmp" 2>/dev/null)" = 700 ]; then
      export TMPDIR="$_gas_tmp"
    fi
    unset _gas_tmp
  fi
fi

# AXIS: the unprivileged native policy that ships with the repo (Halo target).
export AXIS_BIN="axis"
export AXIS_POLICY="$HALO_DIR/axis-policy-native.yaml"
# H0.1 pin is the sibling .digest file, not a hash of the live yaml
# (hashing at start would accept a swapped policy). Do not set
# POLICY_DIGEST_REQUIRED here: RUN_CC=0 must stay 13/0. Production
# jobs (SWE RUN_CC=1, h0_try_start) set required=1.
if [ -z "${EXPECTED_POLICY_DIGEST:-}" ] && [ -f "$HALO_DIR/axis-policy-native.digest" ]; then
  EXPECTED_POLICY_DIGEST="$(grep -E '^sha256:[0-9a-f]{64}' "$HALO_DIR/axis-policy-native.digest" | head -1 | tr -d '\r')"
  export EXPECTED_POLICY_DIGEST
fi
# export REQUIRE_TPM_QUOTE=1   # fTPM PCR 16; does not set D0 verified

# Deskside hardening: fail-closed audit is on by default on the real deskside;
# the userspace fork-bomb cap is sized above the live thread baseline so legit
# forks are unaffected.
export AUDIT_REQUIRED="${AUDIT_REQUIRED:-1}"
export AXIS_ULIMIT_NPROC="${AXIS_ULIMIT_NPROC:-$(( $(ps -eLf -u "$USER" 2>/dev/null | wc -l) + 4096 ))}"

# SQLite audit DB (written by both planes into the same file).
export AUDIT_DB="${AUDIT_DB:-$HOME/axis-audit.db}"

# Ports (override if occupied on the shared box).
export LEMONADE_PORT="${LEMONADE_PORT:-13305}"
export PROXY_PORT="${PROXY_PORT:-13399}"
