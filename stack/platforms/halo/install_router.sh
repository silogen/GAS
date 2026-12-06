#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_router.sh — build the vLLM Semantic Router (CPU) at the pinned ref,
# fetch the embedding models the gateway's router config needs, and check the
# classify API answers. Idempotent; everything lands under $HALO_TOOLS, with a
# symlink at ~/repos/semantic-router.
#
#   bash stack/platforms/halo/install_router.sh
#
# The gateway only consults the router's classify API; start it with
# platforms/halo/start_router.sh and run the gateway with LEMON_ROUTER=on.
set -euo pipefail

HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HALO_DIR/env.sh"
source "$HALO_DIR/versions.env"
say(){ printf '\n\033[1;36m[router]\033[0m %s\n' "$*"; }

command -v cargo >/dev/null && command -v go >/dev/null \
  || { echo "FATAL: Go and Rust are missing; run ./install.sh first" >&2; exit 2; }

if [ ! -d "$ROUTER_REPO_DIR/.git" ]; then
  say "cloning $ROUTER_GIT"
  git clone --filter=blob:none "$ROUTER_GIT" "$ROUTER_REPO_DIR"
fi
# The router has no bind-address flag: its API, ExtProc and metrics servers
# listen on ":<port>", every interface. The gateway only calls it on
# 127.0.0.1, so the build binds all three there.
LISTEN_FILES=(src/semantic-router/cmd/runtime_bootstrap.go src/semantic-router/pkg/apiserver/server.go
              src/semantic-router/pkg/extproc/server.go)
( cd "$ROUTER_REPO_DIR" || exit 1
  git checkout -q -- "${LISTEN_FILES[@]}" 2>/dev/null || true
  { git rev-parse -q --verify "${ROUTER_REF}^{commit}" >/dev/null || git fetch --filter=blob:none --tags origin; } \
    && git checkout -q --detach "$ROUTER_REF" \
    && sed -i 's/fmt\.Sprintf(":%d"/fmt.Sprintf("127.0.0.1:%d"/' "${LISTEN_FILES[@]}" \
    && [ "$(cat "${LISTEN_FILES[@]}" | grep -c 'fmt.Sprintf("127.0.0.1:%d"')" = 3 ] ) \
  || { echo "FATAL: could not check out router $ROUTER_REF and bind it to 127.0.0.1 (${LISTEN_FILES[*]})" >&2; exit 1; }
ref="$(git -C "$ROUTER_REPO_DIR" rev-parse HEAD)"
stamp="$ROUTER_REPO_DIR/bin/.built-$ref-loopback"

# `make build` builds candle for CPU when nvcc is absent, then the Go router.
# Its Go link and start_router.sh find the bindings' libraries in each
# *-binding/target/release, so the build ignores any CARGO_TARGET_DIR
# (env.sh sets one in a release).
if [ ! -x "$ROUTER_REPO_DIR/bin/router" ] || [ ! -e "$stamp" ]; then
  say "building router $ROUTER_REF (Rust bindings + Go; 10-20 min on first build)"
  ( cd "$ROUTER_REPO_DIR" && env -u CI -u CARGO_TARGET_DIR make build )
  rm -f "$ROUTER_REPO_DIR"/bin/.built-* && touch "$stamp"
else say "router $ROUTER_REF present"; fi

# The router's model download shells out to the Hugging Face CLI.
if [ ! -x "$HALO_TOOLS/hf-venv/bin/hf" ] \
   || [ "$("$HALO_TOOLS/hf-venv/bin/python" -c 'import huggingface_hub; print(huggingface_hub.__version__)' 2>/dev/null)" != "$HF_HUB_VERSION" ]; then
  say "installing huggingface_hub $HF_HUB_VERSION -> $HALO_TOOLS/hf-venv"
  [ -x "$HALO_TOOLS/hf-venv/bin/pip" ] || python3 -m venv "$HALO_TOOLS/hf-venv"
  "$HALO_TOOLS/hf-venv/bin/pip" install -q "huggingface_hub[cli]==$HF_HUB_VERSION"
fi

CONFIG="${ROUTER_CONFIG:-$HALO_DIR/../../../tests/router_test/config.yaml}"
# The router writes router-runtime.json beside its config; keep that out of the checkout.
mkdir -p "$HALO_TOOLS/run"; cp "$CONFIG" "$HALO_TOOLS/run/router-config.yaml"; CONFIG="$HALO_TOOLS/run/router-config.yaml"
export LD_LIBRARY_PATH="$ROUTER_REPO_DIR/candle-binding/target/release:$ROUTER_REPO_DIR/ml-binding/target/release:$ROUTER_REPO_DIR/nlp-binding/target/release${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
say "downloading the models $(basename "$CONFIG") names"
( cd "$ROUTER_REPO_DIR" && ./bin/router -config="$CONFIG" --download-only )
# v0.3.0 fetches its jailbreak model only when a routing decision uses it
# (pkg/modeldownload/feature_gates.go). router-config-checks.yaml, for the
# gateway's experimental GAS_ROUTER_CHECKS, has a decision for that which is
# never chosen; fetch the model here too if the config names it and it is
# still missing.
model=mmbert32k-jailbreak-detector-merged
if grep -q "models/$model" "$CONFIG" && [ ! -f "$ROUTER_REPO_DIR/models/$model/config.json" ]; then
  say "downloading $model (for GAS_ROUTER_CHECKS)"
  "$HALO_TOOLS/hf-venv/bin/hf" download "llm-semantic-router/$model" --local-dir "$ROUTER_REPO_DIR/models/$model"
fi

# tests/router_test and experiments/ default to ~/repos/semantic-router.
mkdir -p "$HOME/repos"
[ -e "$HOME/repos/semantic-router" ] || ln -s "$ROUTER_REPO_DIR" "$HOME/repos/semantic-router"

say "classify smoke test"
bash "$HALO_DIR/start_router.sh" --smoke
say "DONE"
