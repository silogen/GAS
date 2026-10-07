#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The halo e2e job (.github/workflows/halo-e2e.yml): build AXIS and the stack
# from scratch on a Strix Halo node, run the tests that need real AXIS and a real
# Claude Code agent, then delete everything the build and the tests wrote.
#
#   halo-e2e.sh setup     # once per node, as the runner's account: tools and runner
#   halo-e2e.sh build     # AXIS at setup.sh's pin, npm ci, Claude Code
#   halo-e2e.sh test      # the model-free AXIS e2e, then the Claude Code e2e
#   halo-e2e.sh cleanup   # stop what the tests left running, delete the work dir
#   halo-e2e.sh all       # build, test and cleanup, for a run by hand
#
# The credentials are files, and a config file says where they are:
# HALO_E2E_CONFIG, by default ~/.config/gas/halo-e2e.conf, one KEY=path per line,
# with ~/ for the home. For example:
#
#   GW_ENV=~/.config/gas/llm_gateway_env
#   RUNNER_TOKEN=~/.config/gas/runner-token
#
# GW_ENV is the file the tests source for the gateway: ANTHROPIC_BASE_URL and
# ANTHROPIC_CUSTOM_HEADERS, and GATEWAY_USER if the gateway wants a user header.
# RUNNER_TOKEN is the file setup reads a runner registration token from; an admin
# of the repository creates the token, and setup deletes the file once it is used.
# A variable of the same name overrides the config file. The config file and the
# files it names must belong to the account and be readable by it alone.
#
# setup installs rustup, nvm with Node 22 and the GitHub Actions runner, and
# registers the runner. It skips what is already done, needs no sudo, and prints
# the one command root has to run. The work dir is HALO_E2E_ROOT, by default
# $RUNNER_TEMP/halo-e2e on the runner and $TMPDIR/halo-e2e elsewhere; the tests'
# logs are in its logs/. The tests listen on ports 13399 and 13400, so one run at
# a time per node. The Rust and npm download caches stay in the account's home.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STACK="$REPO/stack"
ROOT="${HALO_E2E_ROOT:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/halo-e2e}"
MARK="$ROOT/.halo-e2e"
CONFIG="${HALO_E2E_CONFIG:-$HOME/.config/gas/halo-e2e.conf}"
NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
CLAUDE_CODE_VERSION="${CLAUDE_CODE_VERSION:-2.1.121}"
JOBS="${HALO_E2E_JOBS:-8}"   # the node is shared; leave its other users some cores
RUNNER_DIR="${RUNNER_DIR:-$HOME/actions-runner}"
RUNNER_URL="${RUNNER_URL:-https://github.com/silogen/GAS}"
RUNNER_NAME="${RUNNER_NAME:-halo2}"
RUNNER_LABELS="${RUNNER_LABELS:-halo2}"   # what halo-e2e.yml's runs-on asks for
RUNNER_VERSION=2.338.0   # only for the first install; the runner then updates itself
RUNNER_SHA256=af4b794c1bc41d73d40535e3fe092a39f9679cd8d965954c2aca25a05ca41d32
NVM_VERSION=v0.40.8
export PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
export npm_config_cache="${npm_config_cache:-$HOME/.npm}"
RESULTS=()
FAILED=0

group() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::group::$*"; else echo "=== $*"; fi; }
endgroup() { if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::endgroup::"; fi; }

use_node() {
  set +u   # nvm.sh is not written for set -u
  # shellcheck disable=SC1091
  . "$NVM_DIR/nvm.sh"
  nvm use 22 >/dev/null
  set -u
}

# Only ever delete a work dir this script made.
wipe_root() {
  if [ -e "$ROOT" ] && [ ! -e "$MARK" ]; then
    echo "$ROOT exists but halo-e2e.sh did not make it; not deleting it" >&2
    exit 1
  fi
  rm -rf "$ROOT"
}

# Is $1 a file of ours that no one else can read or write?
private_file() {
  [ -f "$1" ] && [ "$(stat -c %u "$1")" = "$(id -u)" ] || return 1
  case "$(stat -c %a "$1")" in ?00) return 0 ;; *) return 1 ;; esac
}

conf() {  # the path the config file gives for $1, with ~/ expanded
  local v=""
  if [ -f "$CONFIG" ]; then v=$(sed -n "s/^$1=//p" "$CONFIG" | tail -n 1); fi
  case "$v" in \~/*) v="$HOME/${v#\~/}" ;; esac
  printf '%s' "$v"
}

load_config() {
  if [ -e "$CONFIG" ] && ! private_file "$CONFIG"; then
    echo "$CONFIG must belong to $(id -un) and be readable by it alone" >&2
    exit 1
  fi
  GW_ENV="${GW_ENV:-$(conf GW_ENV)}"
  RUNNER_TOKEN="${RUNNER_TOKEN:-$(conf RUNNER_TOKEN)}"
  if [ -z "$GW_ENV" ] || ! private_file "$GW_ENV"; then
    echo "set GW_ENV in $CONFIG to the gateway settings, a file of $(id -un)'s that only it can read" >&2
    exit 1
  fi
}

setup() {
  load_config
  group "rustup"
  if [ ! -x "${CARGO_HOME:-$HOME/.cargo}/bin/rustup" ]; then
    curl --proto '=https' --tlsv1.2 -fsSL https://sh.rustup.rs |
      sh -s -- -y --profile minimal --default-toolchain none --no-modify-path
  fi
  rustup set auto-self-update disable   # build installs the toolchain AXIS pins
  endgroup

  group "nvm $NVM_VERSION and Node 22"
  if [ ! -s "$NVM_DIR/nvm.sh" ]; then
    git clone -q --depth 1 --branch "$NVM_VERSION" https://github.com/nvm-sh/nvm.git "$NVM_DIR"
  fi
  set +u
  # shellcheck disable=SC1091
  . "$NVM_DIR/nvm.sh"
  nvm install 22 >/dev/null
  set -u
  echo "Node $(node --version)"
  endgroup

  group "GitHub Actions runner"
  if [ ! -x "$RUNNER_DIR/config.sh" ]; then
    mkdir -p "$RUNNER_DIR"
    curl -fsSL -o "$RUNNER_DIR/runner.tar.gz" \
      "https://github.com/actions/runner/releases/download/v$RUNNER_VERSION/actions-runner-linux-x64-$RUNNER_VERSION.tar.gz"
    echo "$RUNNER_SHA256  $RUNNER_DIR/runner.tar.gz" | sha256sum -c -
    tar -xzf "$RUNNER_DIR/runner.tar.gz" -C "$RUNNER_DIR"
    rm -f "$RUNNER_DIR/runner.tar.gz"
  fi
  if [ ! -s "$RUNNER_DIR/.runner" ]; then
    if [ -z "$RUNNER_TOKEN" ] || ! private_file "$RUNNER_TOKEN"; then
      echo "To register the runner, put a registration token from an admin of $RUNNER_URL in a file" \
        "only $(id -un) can read, set RUNNER_TOKEN to it in $CONFIG, and run setup again." >&2
      exit 1
    fi
    # The token goes in through the environment, because command lines are visible to every user.
    (cd "$RUNNER_DIR" && ACTIONS_RUNNER_INPUT_TOKEN=$(cat "$RUNNER_TOKEN") ./config.sh --unattended \
      --url "$RUNNER_URL" --name "$RUNNER_NAME" --labels "$RUNNER_LABELS")
    rm -f "$RUNNER_TOKEN"
  fi
  echo "the runner in $RUNNER_DIR is registered"
  endgroup

  if [ -s "$RUNNER_DIR/.service" ] && systemctl is-active --quiet "$(cat "$RUNNER_DIR/.service")"; then
    echo "its service $(cat "$RUNNER_DIR/.service") is running"
  else
    echo "Last step, as root: cd $RUNNER_DIR && ./svc.sh install $(id -un) && ./svc.sh start"
  fi
}

build() {
  wipe_root
  mkdir -p "$ROOT/bin" "$ROOT/home" "$ROOT/tmp" "$ROOT/logs"
  touch "$MARK"
  chmod 755 "$ROOT" "$ROOT/bin"   # axis refuses a launcher dir that others can write to

  # The AXIS that setup.sh builds, at the pin setup.sh holds.
  local setup="$STACK/platforms/halo/setup.sh" repo ref smoke
  repo=$(sed -n 's/^AXIS_REPO="\${AXIS_REPO:-\(.*\)}"$/\1/p' "$setup")
  ref=$(sed -n 's/^AXIS_REF="\${AXIS_REF:-\([0-9a-f]\{40\}\)}"$/\1/p' "$setup")
  if [ -z "$repo" ] || [ -z "$ref" ]; then
    echo "cannot read AXIS_REPO and AXIS_REF from $setup" >&2
    exit 1
  fi
  group "AXIS ${ref:0:7} from $repo"
  git init -q "$ROOT/axis"
  git -C "$ROOT/axis" fetch -q --depth 1 "$repo" "$ref"
  git -C "$ROOT/axis" checkout -q --detach FETCH_HEAD
  (
    cd "$ROOT/axis"
    rustup toolchain install --no-self-update   # the one its rust-toolchain.toml pins
    nice -n 10 cargo build --release --locked -j "$JOBS" -p axis-cli -p axis-daemon -p axis-sandbox --bins
  )
  install -m 755 "$ROOT/axis/target/release/"{axis,axisd,axis-seccomp-launcher,axis-netns-helper} "$ROOT/bin/"
  smoke=$(HOME="$ROOT/home" TMPDIR="$ROOT/tmp" "$ROOT/bin/axis" run \
    --policy "$STACK/platforms/halo/axis-policy-native.yaml" -- bash -c 'echo AXIS_OK' 2>&1) || true
  case "$smoke" in
    *AXIS_OK*) echo "AXIS smoke test passed" ;;
    *) echo "AXIS smoke test failed: $smoke" >&2; exit 1 ;;
  esac
  endgroup

  use_node
  group "npm ci"
  (cd "$STACK" && npm ci --no-audit --no-fund)
  endgroup

  group "Claude Code $CLAUDE_CODE_VERSION"
  HOME="$ROOT/home" npm install --prefix "$ROOT/claude" --no-save --no-audit --no-fund \
    "@anthropic-ai/claude-code@$CLAUDE_CODE_VERSION"
  HOME="$ROOT/home" "$ROOT/claude/node_modules/.bin/claude" --version
  endgroup

  printf 'AXIS %s (%s), Claude Code %s, Node %s\n' \
    "${ref:0:7}" "$repo" "$CLAUDE_CODE_VERSION" "$(node --version)" > "$ROOT/build-info"
}

run() {  # $1=name, then the command
  local name=$1 rc start=$SECONDS
  shift
  group "$name"
  set +e
  env PATH="$ROOT/bin:$ROOT/claude/node_modules/.bin:$PATH" AXIS_BIN="$ROOT/bin/axis" \
    HOME="$ROOT/home" TMPDIR="$ROOT/tmp" NVM_DIR="$NVM_DIR" GW_ENV="$GW_ENV" \
    E2E_FAIL_DIR="$ROOT/logs/$name.failed" DISABLE_AUTOUPDATER=1 \
    timeout -k 30 1200 "$@" < /dev/null 2>&1 | tee "$ROOT/logs/$name.log"
  rc=${PIPESTATUS[0]}
  set -e
  endgroup
  RESULTS+=("$name $rc $((SECONDS - start))")
  if [ "$rc" -ne 0 ]; then FAILED=$((FAILED + 1)); fi
}

# The credentials in GW_ENV, one per line, written to a file only we can read:
# on a shared node a command line is visible to every user, so they never go on one.
write_secrets() {
  (
    set +u
    # shellcheck disable=SC1090
    . "$GW_ENV"
    h=${ANTHROPIC_CUSTOM_HEADERS:-}
    h=${h%%$'\n'*}
    for s in "${h#*: }" "${GATEWAY_KEY:-}" "${ANTHROPIC_API_KEY:-}" "${ANTHROPIC_AUTH_TOKEN:-}"; do
      if [ ${#s} -ge 8 ]; then printf '%s\n' "$s"; fi
    done
  ) | (umask 077 && sort -u > "$ROOT/secrets")
}

# Blank the credentials in the logs before they are uploaded; drop any binary
# file that holds one.
redact() {
  local f
  if [ ! -s "$ROOT/secrets" ]; then return 0; fi
  { grep -rlF -f "$ROOT/secrets" "$ROOT/logs" || true; } | while IFS= read -r f; do
    if grep -qI . "$f"; then
      SECRETS="$ROOT/secrets" perl -pi -e '
        BEGIN { open my $fh, "<", $ENV{SECRETS} or die $!; chomp(@s = <$fh>) }
        for my $s (@s) { s/\Q$s\E/***/g }' "$f"
    else
      rm -f "$f"
      echo "dropped $f from the logs: it holds a gateway credential"
    fi
  done
}

summary() {
  local r name rc secs result table
  table="| Test | Result | Time |"$'\n'"|---|---|---|"
  for r in "${RESULTS[@]}"; do
    read -r name rc secs <<<"$r"
    if [ "$rc" -eq 0 ]; then result=pass; else result="**fail** (exit $rc)"; fi
    table+=$'\n'"| \`$name\` | $result | $secs s |"
  done
  printf '%s\n%s\n' "$(cat "$ROOT/build-info")" "$table"
  if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    printf '## Halo e2e on %s\n\n%s\n\n%s\n' "$(hostname)" "$(cat "$ROOT/build-info")" "$table" >> "$GITHUB_STEP_SUMMARY"
  fi
}

run_tests() {
  local port s
  if [ ! -e "$ROOT/build-info" ]; then
    echo "no build in $ROOT; run '$0 build' first" >&2
    exit 1
  fi
  load_config
  for port in 13399 13400; do
    if ss -ltn | grep -q ":$port "; then
      echo "port $port is in use, probably by another e2e run on this node" >&2
      exit 1
    fi
  done

  write_secrets
  if [ -n "${GITHUB_ACTIONS:-}" ]; then
    while IFS= read -r s; do echo "::add-mask::$s"; done < "$ROOT/secrets"
  fi

  use_node
  # The e2e scripts put nvm's Node first on PATH, so a claude installed in it
  # would run instead of the one the build installed.
  if [ -e "$(dirname "$(command -v node)")/claude" ]; then
    echo "warning: the tests will run $(dirname "$(command -v node)")/claude, not the build's" >&2
  fi
  mkdir -p "$ROOT/tmp/real-axis"
  run halo_e2e_real_axis env AUDIT_DB="$ROOT/tmp/real-axis/audit.db" \
    AXIS_STATE_ROOT="$ROOT/tmp/real-axis/state" AXIS_POLICY_DIR="$STACK/platforms/halo" \
    node "$STACK/scripts/halo_e2e_real_axis.mjs"
  # Here Claude Code calls the gateway directly, so pin a model id the gateway
  # serves, and keep Claude Code's background calls to other models off.
  run halo_claude_e2e env CLAUDE_MODEL=claude-sonnet-4-6 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    bash "$STACK/scripts/halo_claude_e2e.sh"
  run halo_claude_perturn_e2e bash "$STACK/scripts/halo_claude_perturn_e2e.sh"
  run halo_claude_unified_e2e bash "$STACK/scripts/halo_claude_unified_e2e.sh"

  redact
  rm -f "$ROOT/secrets"
  summary
  [ "$FAILED" -eq 0 ]
}

cleanup() {
  # What a test can leave running: the proxy or the unified gateway, the stdio
  # tool plane, claude, an axis sandbox, or after a timeout the e2e script itself.
  local uid sig pat left
  uid=$(id -u)
  for sig in TERM KILL; do
    for pat in "$ROOT/" "$STACK/gateway/" "$STACK/scripts/halo_"; do
      pkill "-$sig" -u "$uid" -f -- "$pat" || true
    done
    sleep 2
  done
  left=$({ pgrep -u "$uid" -f -- "$ROOT/|$STACK/gateway/|$STACK/scripts/halo_" || true; } | wc -l)
  if [ "$left" -ne 0 ]; then echo "warning: $left processes of this run are still running" >&2; fi
  wipe_root
  rm -rf "$STACK/node_modules"
  echo "removed $ROOT and $STACK/node_modules"
}

case "${1:-}" in
  setup) setup ;;
  build) build ;;
  test) run_tests ;;
  cleanup) cleanup ;;
  all) trap cleanup EXIT; build; run_tests ;;
  *) echo "usage: $0 setup | build | test | cleanup | all" >&2; exit 2 ;;
esac
