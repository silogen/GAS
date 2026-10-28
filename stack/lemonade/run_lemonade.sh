#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run_lemonade.sh — install + serve a 7B GGUF on CPU with Lemonade, and expose
# the Anthropic-compatible endpoint Claude Code talks to.
#
# Lemonade serves a quantized GGUF model locally (on the APU, or on CPU where no
# GPU backend is available) — entirely sufficient to prove the inference plane
# wiring (Claude Code -> Lemonade) since the tool/audit plane is backend-agnostic.
#
# Env:
#   LEMONADE_PORT   server port                 (default: 13305)
#   LEMONADE_HOST   server host                 (default: 127.0.0.1; e.g. the Windows
#                   host from WSL2 when Lemonade runs natively on Windows)
#   LEMON_MODEL     model to serve              (default: Qwen3-8B-GGUF)
#   LEMON_REPO      lemonade checkout (source build fallback)
#                   (default: $HOME/repos/lemonade-sdk;
#                    clone from https://github.com/lemonade-sdk/lemonade)
#   LEMON_LOG       server log                  (default: /tmp/lemonade.log)
#   LEMON_CTX       context size for the load   (default: 32768; Claude Code's
#                   first request alone is ~5.4k tokens, over llama.cpp's 4096)
#   LEMON_TIMEOUT   lemond global_timeout, s    (default: 3600; lemond's 600 s
#                   cap includes queueing, and a CPU-only prefill of Claude
#                   Code's ~10k-token prompt alone exceeds it)
#   LEMON_EMBED_VERSION  prebuilt release used when apt is unavailable
#                   (default: 2026.42.1; x86_64 only, no sudo)
#   LEMON_CA_BUNDLE PEM bundle for TLS-intercepting networks. lemond's bundled
#                   libcurl only reads /etc/ssl/certs/ca-certificates.crt, so it
#                   is bind-mounted there in a private user+mount namespace.
#
# Prints, on success:
#   ANTHROPIC_BASE_URL=http://127.0.0.1:<port>
# which the test runners feed to Claude Code (with a dummy key).
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LEMONADE_PORT="${LEMONADE_PORT:-13305}"
LEMONADE_HOST="${LEMONADE_HOST:-127.0.0.1}"
LEMON_MODEL="${LEMON_MODEL:-Qwen3-8B-GGUF}"
LEMON_REPO="${LEMON_REPO:-$(cd "$HERE/../../../repos/lemonade-sdk" 2>/dev/null && pwd || echo "$HOME/repos/lemonade-sdk")}"
LEMON_LOG="${LEMON_LOG:-/tmp/lemonade.log}"
LEMON_CTX="${LEMON_CTX:-32768}"
LEMON_TIMEOUT="${LEMON_TIMEOUT:-3600}"
HEALTH="http://$LEMONADE_HOST:$LEMONADE_PORT/api/v1/health"

say(){ printf '\n[lemonade] %s\n' "$*"; }

# --- 1. ensure a lemonade server CLI is available -------------------------
have_server() { command -v lemonade-server >/dev/null 2>&1 || command -v lemond >/dev/null 2>&1; }

if ! have_server; then
  say "lemonade-server not found; installing"
  if command -v apt-get >/dev/null 2>&1; then
    # Debian Trixie+/Ubuntu ship a package.
    sudo apt-get update -y && sudo apt-get install -y lemonade-server || true
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y lemonade-server || true
  fi
fi

# Fallback without sudo: the prebuilt embeddable release (lemond + lemonade CLI).
LEMON_EMBED_VERSION="${LEMON_EMBED_VERSION:-2026.42.1}"
LEMON_EMBED_ROOT="${LEMON_EMBED_ROOT:-${HALO_TOOLS:-$HOME/.local/share}/lemonade-embed}"
if ! have_server && [ "$(uname -m)" = x86_64 ]; then
  embed="$LEMON_EMBED_ROOT/lemonade-embeddable-$LEMON_EMBED_VERSION-ubuntu-x64"
  if [ ! -x "$embed/lemond" ]; then
    say "fetching prebuilt Lemonade $LEMON_EMBED_VERSION -> $LEMON_EMBED_ROOT"
    mkdir -p "$LEMON_EMBED_ROOT" && \
      curl -fsSL "https://github.com/lemonade-sdk/lemonade/releases/download/v$LEMON_EMBED_VERSION/lemonade-embeddable-$LEMON_EMBED_VERSION-ubuntu-x64.tar.gz" \
      | tar -xz -C "$LEMON_EMBED_ROOT" || true
  fi
  [ -x "$embed/lemond" ] && export PATH="$embed:$PATH"
fi

# Fallback: build from the cloned source (CMake C++ project).
if ! have_server; then
  if [ -n "${LEMON_REPO:-}" ] && [ -d "$LEMON_REPO" ]; then
    say "building lemonade from source at $LEMON_REPO"
    ( cd "$LEMON_REPO" && yes | ./setup.sh && cmake --build --preset default ) || true
    # Put the freshly built binaries on PATH for this script.
    [ -d "$LEMON_REPO/build" ] && export PATH="$LEMON_REPO/build:$PATH"
  fi
fi

if ! have_server; then
  echo "[lemonade] FATAL: could not install/build lemonade-server."
  echo "           Install manually: https://lemonade-server.ai/install_options.html#linux"
  exit 2
fi

SERVER_BIN="$(command -v lemonade-server || command -v lemond)"
CLI_BIN="$(command -v lemonade || echo "$SERVER_BIN")"
say "server: $SERVER_BIN"

# --- 2. start the server --------------------------------------------------
if ! curl -sf "$HEALTH" >/dev/null 2>&1; then
  say "starting server on :$LEMONADE_PORT -> $LEMON_LOG"
  launch=()
  if [ -n "${LEMON_CA_BUNDLE:-}" ]; then
    # shellcheck disable=SC2016
    launch=(unshare -Ur -m bash -c 'mount --bind "$0" /etc/ssl/certs/ca-certificates.crt && exec "$@"' "$LEMON_CA_BUNDLE")
  fi
  if [[ "$SERVER_BIN" == *lemonade-server ]]; then
    LEMONADE_PORT="$LEMONADE_PORT" "${launch[@]}" "$SERVER_BIN" serve --port "$LEMONADE_PORT" >"$LEMON_LOG" 2>&1 &
  else
    LEMONADE_PORT="$LEMONADE_PORT" "${launch[@]}" "$SERVER_BIN" --port "$LEMONADE_PORT" >"$LEMON_LOG" 2>&1 &
  fi
  echo $! > /tmp/lemonade.pid
fi

for _ in $(seq 1 150); do
  curl -sf "$HEALTH" >/dev/null 2>&1 && break; sleep 0.4
done
curl -sf "$HEALTH" >/dev/null 2>&1 || { echo "[lemonade] FATAL: server not healthy; log:"; tail -40 "$LEMON_LOG" 2>/dev/null; exit 2; }
say "server healthy ($HEALTH)"
if [ "$CLI_BIN" != "$SERVER_BIN" ]; then
  LEMONADE_HOST="$LEMONADE_HOST" LEMONADE_PORT="$LEMONADE_PORT" "$CLI_BIN" --no-discovery config set "global_timeout=$LEMON_TIMEOUT" >>"$LEMON_LOG" 2>&1 || \
    say "could not set global_timeout (older lemonade?); continuing"
fi

# --- 3. pull + load the 7B GGUF (CPU) -------------------------------------
# A /load of a model that is already loaded restarts its backend, which drops
# every other client of a shared server.
if curl -sf "$HEALTH" 2>/dev/null | python3 -c '
import json, sys
d = json.load(sys.stdin)
names = {d.get("model_loaded")} | {m.get("model_name") for m in d.get("all_models_loaded") or []}
sys.exit(0 if sys.argv[1] in names else 1)' "$LEMON_MODEL"; then
  say "$LEMON_MODEL already loaded; leaving it as it is"
  say "READY"
  echo "ANTHROPIC_BASE_URL=http://$LEMONADE_HOST:$LEMONADE_PORT"
  echo "LEMON_MODEL=$LEMON_MODEL"
  exit 0
fi
say "pulling + loading $LEMON_MODEL on CPU (first pull downloads weights; slow)"
LEMONADE_HOST="$LEMONADE_HOST" LEMONADE_PORT="$LEMONADE_PORT" "$CLI_BIN" pull "$LEMON_MODEL" >>"$LEMON_LOG" 2>&1 || \
  say "pull returned non-zero (model may already be present); continuing"
# Load it into a server slot so the first request doesn't time out.
curl -sf -X POST "http://$LEMONADE_HOST:$LEMONADE_PORT/api/v1/load" \
  -H 'content-type: application/json' \
  -d "{\"model_name\":\"$LEMON_MODEL\",\"ctx_size\":$LEMON_CTX}" >/dev/null 2>&1 || true

say "READY"
echo "ANTHROPIC_BASE_URL=http://$LEMONADE_HOST:$LEMONADE_PORT"
echo "LEMON_MODEL=$LEMON_MODEL"
