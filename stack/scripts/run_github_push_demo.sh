#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Starts a Firecracker session-sandbox helper and runs github_push_demo.mjs
# against it (../demos/github_push/): a GitHub issue fixed in the session
# microVM and pushed to GitHub by GAS, after an approver.
#
# From stack/:
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> GITHUB_REPO=<owner/name> \
#     bash scripts/run_github_push_demo.sh
#
# GITHUB_REPO is seeded from demos/github_push/logdates, with issue #1 open
# (demos/github_push/README.md). TOKEN_FILE ($HOME/.config/gas-demo/github-token,
# mode 600) holds a token with contents read and write on it (and issues read,
# to show the issue); GAS gets it only inside its credential proxy. Each run
# pushes a new branch gas/issue-1-<time>. PAUSE=<seconds> pauses after each
# step. Needs /dev/kvm and npm ci in stack/.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
SANDBOX="$STACK/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
GITHUB_REPO="${GITHUB_REPO:?set GITHUB_REPO to owner/name}"
TOKEN_FILE="${TOKEN_FILE:-$HOME/.config/gas-demo/github-token}"

die() { echo "$*" >&2; exit 1; }
[ -d "$STACK/node_modules" ] || die "run npm ci in $STACK first"
[ -s "$TOKEN_FILE" ] || die "no token in $TOKEN_FILE"
[ "$(stat -c %a "$TOKEN_FILE")" = 600 ] || die "chmod 600 $TOKEN_FILE"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm not accessible"
# Zombies (<defunct>) run nothing; only live helpers and VMMs are in the way.
live="$(ps -u "$(id -u)" -o pid=,stat=,comm= | awk '$2 !~ /^Z/ && ($3 == "sandbox-helper" || $3 == "firecracker")')"
[ -z "$live" ] || die "a sandbox helper or Firecracker of yours is running; stop it first:
$live"

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper </dev/null
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"

run="$(mktemp -d "${TMPDIR:-/tmp}/github-push-demo.XXXXXX")"
mkdir -p "$run/roots"
helper_pid=""
cleanup() {
  if [ -n "$helper_pid" ]; then
    kill "$helper_pid" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$helper_pid" 2>/dev/null || break; sleep 0.1; done
    kill -9 "$helper_pid" 2>/dev/null || true
  fi
  # The helper's microVMs run from its state dir; none may outlive the demo.
  pkill -u "$(id -u)" -f "$run/" 2>/dev/null || true
  sleep 0.5
  pkill -9 -u "$(id -u)" -f "$run/" 2>/dev/null || true
  rm -rf "$run"
}
trap cleanup EXIT

cat > "$run/helper.json" <<EOF
{
  "control_socket": "$run/helper.sock",
  "state_dir": "$run/state",
  "export_root": "$run/export",
  "workspace_roots": ["$run/roots"],
  "require_enforcement": true,
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true
  }
}
EOF

RUST_LOG=warn "$BIN/sandbox-helper" --config "$run/helper.json" 2>"$run/helper.log" </dev/null &
helper_pid=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$run/helper.sock" ] && break; kill -0 "$helper_pid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$helper_pid" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$run/helper.sock" ] || { cat "$run/helper.log" >&2; die "helper $HELPER_WHY"; }

cd "$STACK"
SANDBOX_SOCKET="$run/helper.sock" SANDBOX_STATE_DIR="$run/state" \
  GITHUB_REPO="$GITHUB_REPO" TOKEN_FILE="$TOKEN_FILE" \
  node "$HERE/github_push_demo.mjs" "$run/roots/demo" 2>>"$run/gateway.log" || {
  echo; echo "the gateway's log:"; tail -20 "$run/gateway.log"; exit 1
}
