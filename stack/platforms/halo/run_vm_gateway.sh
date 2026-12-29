#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A development gateway from this checkout with the harness in the session
# microVM (HARNESS_IN_VM=1, the product default). run_unified.sh alone cannot
# start that: it needs a sandbox helper that can boot the VM, a channel
# between the two, the command the harness runs, and the model the local
# Lemonade serves. This sets them up, runs run_unified.sh in the foreground,
# and on Ctrl-C (with --prompt, once claude ends) stops the gateway and the
# helper.
#
#   source stack/platforms/halo/env.sh
#   bash stack/platforms/halo/run_vm_gateway.sh                    # Claude Code on a terminal in the VM
#   bash stack/platforms/halo/run_vm_gateway.sh --prompt "<task>"  # one claude -p run: prints its answer and returns
#
# On a terminal, attach from another shell with the command it prints
# (scripts/gas_terminal.mjs attach); Ctrl-Space detaches and the harness goes on.
# With --prompt the helper does not report when the detached claude ends, so
# this asks the VM, as the harness user, every 2 s; once claude is gone it
# prints the VM's /home/harness/harness.log, where claude -p writes the
# answer, and stops the gateway and the helper. It returns 0 once claude has
# ended, failed or not: the runner does not keep a detached harness's exit
# status, so a failed run (a refused key, a crash) shows in that output only.
#
# Needs: npm ci in stack/; install_microvm.sh's artifacts in MICROVM_ARTIFACTS
# (firecracker, vmlinux, rootfs.ext4, claude-harness); /dev/kvm; cargo, except
# in a release, which brings the helper and axis-channel built; and a
# model: Lemonade at LEMON_UPSTREAM (http://127.0.0.1:13305) with a model
# loaded, or LEMON_FORCE_FRONTIER=1 with FRONTIER_UPSTREAM, FRONTIER_AUTH_HEADER
# and FRONTIER_AUTH_KEY. With DefenseClaw among GAS_POLICY_ENGINES (the
# default), a DefenseClaw at DEFENSECLAW_URL that takes DEFENSECLAW_TOKEN_FILE
# (start_defenseclaw.sh); GAS_POLICY_ENGINES=amd judges with the AMD rules only.
#
# Optional (env):
#   LEMON_MODEL              the model Lemonade has loaded   local model id
#   HARNESS_PERMISSION_MODE  default        Claude Code's permission mode on the
#                                           terminal (never bypassPermissions)
#   HELPER_WAIT_S            60             how long to wait for the helper's socket
#   PROMPT_START_S           300            --prompt: how long to wait for claude to start in the VM
#   GAS_LAYOUT               user           a checkout the desk user can change
#                                           (gas_layout.js); system is the installer's
#   every run_unified.sh variable, AUDIT_DB (./audit.db) among them.
set -euo pipefail

HALO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HALO/../.." && pwd)"
die(){ echo "[vm-gateway] $*" >&2; exit 2; }

# This developer launcher creates its own helper with no broker socket.
# Never boot a template for an arm that requires receipted execution.
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
[ "${GAS_EXPERIMENTAL_AXIS_MODE-per_call}" = per_call ] ||
  die "GAS_EXPERIMENTAL_AXIS_MODE requires a broker-backed helper; this launcher supports only per_call"

PROMPT=""
case "${1:-}" in
  "") ;;
  --prompt) [ -n "${2:-}" ] || die "--prompt needs the task"; PROMPT="$2" ;;
  *) die "usage: run_vm_gateway.sh [--prompt \"<task>\"]" ;;
esac

# A release is this tree's prebuilt/, as env.sh decides; the helper and
# axis-channel this script starts are this tree's too.
PREBUILT=""
[ -d "$STACK/../prebuilt" ] && PREBUILT="$(cd "$STACK/../prebuilt" && pwd)"
{ [ -z "${GAS_PREBUILT:-}$PREBUILT" ] || { [ -n "${GAS_PREBUILT:-}" ] && [ -n "$PREBUILT" ] && [ "$GAS_PREBUILT" -ef "$PREBUILT" ]; }; } \
  || die "GAS_PREBUILT is ${GAS_PREBUILT:-unset}, not this tree's (${PREBUILT:-none}): source $HALO/env.sh"
command -v node >/dev/null || die "no node on PATH: source stack/platforms/halo/env.sh"
[ -n "$PREBUILT" ] || command -v cargo >/dev/null || die "no cargo on PATH: source stack/platforms/halo/env.sh"
[ -d "$STACK/node_modules/better-sqlite3" ] || die "no $STACK/node_modules: run npm ci in $STACK"
if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
  die "/dev/kvm is not readable and writable by $(id -un) (the kvm group)"
fi
ART="${MICROVM_ARTIFACTS:-}"
[ -n "$ART" ] || die "MICROVM_ARTIFACTS is unset: source stack/platforms/halo/env.sh"
for f in firecracker vmlinux rootfs.ext4 claude-harness/bin/claude claude-harness/bin/node; do
  [ -e "$ART/$f" ] || die "no $ART/$f: run bash stack/platforms/halo/install_microvm.sh"
done

# With DefenseClaw among the engines (the default), a call it does not answer
# is refused (guard_unavailable): every run would be, so say so now.
case ",${GAS_POLICY_ENGINES:-defenseclaw,amd}," in
  *,defenseclaw,*|*,both,*)
    dc_url="${DEFENSECLAW_URL:-http://127.0.0.1:18970}"
    dc_token="${DEFENSECLAW_TOKEN_FILE:-}"
    dc_fix="start yours with bash stack/platforms/halo/start_defenseclaw.sh (it writes \$DEFENSECLAW_TOKEN_FILE), point DEFENSECLAW_URL and DEFENSECLAW_TOKEN_FILE at the one running, or set GAS_POLICY_ENGINES=amd"
    if [ -z "$dc_token" ] || [ ! -s "$dc_token" ] || [ ! -r "$dc_token" ]; then
      die "DefenseClaw judges each run, and its token file ${dc_token:-(DEFENSECLAW_TOKEN_FILE unset)} is missing or unreadable: $dc_fix"
    fi
    dc_code="$(curl -s -o /dev/null -w '%{http_code}' -m 5 -X POST "${dc_url%/}/api/v1/claude-code/hook" \
      -H @<(printf 'Authorization: Bearer %s\n' "$(cat "$dc_token")") -H 'content-type: application/json' \
      -H 'x-defenseclaw-client: deskside-connector' \
      -d '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"true"},"tool_use_id":"run-vm-gateway-preflight"}' \
      || true)"
    [ "$dc_code" = 200 ] \
      || die "DefenseClaw at $dc_url does not accept the token in $dc_token (HTTP ${dc_code:-none}), so every run would be refused: $dc_fix"
    ;;
esac

SBX="$STACK/isolation_sandbox"
if [ -n "$PREBUILT" ]; then
  # A release: the helper and axis-channel it was packed with, still unchanged.
  . "$HALO/prebuilt.sh"
  prebuilt_verify "$PREBUILT" || die "the release's sandbox-helper or axis-channel changed since it was packed"
  BIN="$SBX/target/release"
  echo "[vm-gateway] release: sandbox-helper and axis-channel from $BIN" >&2
else
  echo "[vm-gateway] building sandbox-helper and axis-channel (cargo, incremental)" >&2
  cargo build -q --release --manifest-path "$SBX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null
  BIN="$(cargo metadata --manifest-path "$SBX/Cargo.toml" --format-version 1 --no-deps \
    | node -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>process.stdout.write(JSON.parse(s).target_directory))')/release"
fi

if [ "${LEMON_FORCE_FRONTIER:-}" != 1 ]; then
  # Claude Code asks for a claude-* model, which Lemonade does not serve: the
  # gateway sends its local calls as LEMON_MODEL, in Lemonade's OpenAI form.
  export LEMON_TRANSLATE_LOCAL="${LEMON_TRANSLATE_LOCAL:-1}"
  if [ -z "${LEMON_MODEL:-}" ]; then
    up="${LEMON_UPSTREAM:-http://127.0.0.1:13305}"
    LEMON_MODEL="$(curl -sf -m 3 "${up%/}/api/v1/health" 2>/dev/null \
      | node -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>{try{process.stdout.write(String(JSON.parse(s).model_loaded||""))}catch{}})' \
      || true)"
    [ -n "$LEMON_MODEL" ] || die "Lemonade at $up answers with no model loaded: load one, set LEMON_MODEL, or set LEMON_FORCE_FRONTIER=1 and a frontier"
  fi
  export LEMON_MODEL
  echo "[vm-gateway] local model: $LEMON_MODEL" >&2
fi

# sockaddr_un.sun_path is 108 bytes: the helper binds
# $D/helper/state/sbx-<16hex>/.vsock.sock_10241.bind-<pid>, which a deep
# TMPDIR (halo-toolchain/tmp) overflows; /tmp does not.
D="$(TMPDIR=/tmp mktemp -d -t gas-vm-XXXXXX)"
probe="$D/helper/state/sbx-0000000000000000/.vsock.sock_10241.bind-9999999"
[ "${#probe}" -le 107 ] || die "socket path $probe is longer than a unix socket allows"
mkdir -p "$D/helper" "$D/channel"
chmod 0700 "$D" "$D/channel"

HELPER_PID="" GW_PID=""
stop(){
  trap - EXIT INT TERM
  [ -z "$GW_PID" ] || kill "$GW_PID" 2>/dev/null || true
  [ -z "$GW_PID" ] || wait "$GW_PID" 2>/dev/null || true
  [ -z "$HELPER_PID" ] || kill "$HELPER_PID" 2>/dev/null || true
  [ -z "$HELPER_PID" ] || wait "$HELPER_PID" 2>/dev/null || true
  rm -rf "$D"
}
trap stop EXIT
trap 'exit 130' INT TERM

AUDIT_DB="$(readlink -f "${AUDIT_DB:-./audit.db}")"
STATE_ROOT="${AXIS_STATE_ROOT:-${AUDIT_DB%.db}.state}"
mkdir -p "$STATE_ROOT"
AXIS_STATE_ROOT="$(readlink -f "$STATE_ROOT")"
export AUDIT_DB AXIS_STATE_ROOT

TREE="$(readlink -f "$ART/claude-harness")"
TREE_MIB="$(du -sm "$TREE" | awk '{print $1}')"
HARNESS_MIB=$((TREE_MIB + 128)); [ "$HARNESS_MIB" -ge 512 ] || HARNESS_MIB=512
MEM_MIB=1024; [ "$TREE_MIB" -le 200 ] || MEM_MIB=2048
cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$AXIS_STATE_ROOT"],
  "require_enforcement": true,
  "harness_http_unix": "$D/channel/http.sock",
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ART/firecracker",
    "kernel": "$ART/vmlinux",
    "rootfs": "$ART/rootfs.ext4",
    "snapshot_template": true,
    "harness_source": "$TREE",
    "harness_size_mib": $HARNESS_MIB,
    "mem_mib": $MEM_MIB
  }
}
EOF
RUST_LOG="${RUST_LOG:-info}" "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
wait_s="${HELPER_WAIT_S:-60}"
for _ in $(seq 1 $((wait_s * 10))); do
  [ -S "$D/helper/helper.sock" ] && break
  kill -0 "$HELPER_PID" 2>/dev/null || break
  sleep 0.1
done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${wait_s}s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
if [ ! -S "$D/helper/helper.sock" ]; then
  cat "$D/helper.log" >&2
  die "the sandbox helper $HELPER_WHY"
fi

# shellcheck source=../../scripts/tool_gating.env.sh
source "$STACK/scripts/tool_gating.env.sh"
export HARNESS_IN_VM=1 GATEWAY_CHANNEL=1
export SANDBOX_SOCKET="$D/helper/helper.sock" SANDBOX_PROFILE="${SANDBOX_PROFILE:-high_assurance}" SANDBOX_PREWARM=1
export AXIS_CHANNEL_DIR="$D/channel" AXIS_CHANNEL_BIN="$BIN/axis-channel"
if [ -n "$PROMPT" ]; then
  unset HARNESS_TTY
  axis_guest_claude_argv "$PROMPT" || die "axis_guest_claude_argv"
else
  unset HARNESS_WAIT
  export HARNESS_TTY=1 GAS_UNGOVERNED_TOOLS=refuse
  axis_guest_claude_tty_argv "${HARNESS_PERMISSION_MODE:-default}" || die "axis_guest_claude_tty_argv"
fi

echo "[vm-gateway] helper log: $D/helper.log; ledger: $AUDIT_DB" >&2
if [ -z "$PROMPT" ]; then
  echo "[vm-gateway] once the gateway logs \"guest harness pid ... on a terminal\", attach from another shell:" >&2
  echo "  SANDBOX_SOCKET=$SANDBOX_SOCKET $(command -v node) $STACK/scripts/gas_terminal.mjs attach" >&2
fi
bash "$STACK/gateway/run_unified.sh" </dev/null &
GW_PID=$!
if [ -z "$PROMPT" ]; then
  wait "$GW_PID"
  exit
fi

# Every probe asks the session's own VM: with GAS_DELEGATE=on a subagent's VM
# joins it on the same helper, so the session's is pinned (SANDBOX_ID) while
# it is still the only one.
sandbox_ids(){ node "$STACK/scripts/guest_sandbox_ctl.mjs" list 2>/dev/null \
  | node -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>{try{for(const h of JSON.parse(s).handles||[])console.log(h.sandbox_id)}catch{}})'; }
pin_sandbox(){
  local ids; ids="$(sandbox_ids)"
  [ -n "$ids" ] && [ "$(wc -l <<<"$ids")" = 1 ] || return 1
  export SANDBOX_ID="$ids"
}
unset SANDBOX_ID
# The harness user's view of the VM: claude in its processes, and its log.
probe(){ HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=15000 node "$STACK/scripts/guest_sandbox_ctl.mjs" harness /usr/local/bin/axis-channel harness-probe "$@" 2>/dev/null; }
# claude_runs: 0 it runs, 1 it does not, 2 the VM did not answer. A Node
# harness is named node until Claude Code renames its process claude.
claude_runs(){ local p; p="$(probe procs)" || return 2; grep -qwE 'claude|node' <<<"$p"; }
# The runner creates harness.log as it starts claude, so it is there even
# after a claude that wrote nothing has ended.
launched(){ probe cat /home/harness/harness.log >/dev/null; }
# The runner takes one request at a time, so a probe waits behind a running
# tool call; the helper drops a VM whose runner fails, so one it lists is alive.
listed(){ sandbox_ids | grep -qxF "$SANDBOX_ID"; }
gw_alive(){ kill -0 "$GW_PID" 2>/dev/null || die "the gateway exited before claude -p finished; see its output above"; }
start_s="${PROMPT_START_S:-300}" started=0
start_by=$((SECONDS + start_s))
while [ "$SECONDS" -lt "$start_by" ]; do
  gw_alive
  if [ -n "${SANDBOX_ID:-}" ] || pin_sandbox; then
    if claude_runs || launched; then started=1; break; fi
  fi
  sleep 2
done
[ "$started" = 1 ] || die "claude -p did not start in the VM within ${start_s}s (PROMPT_START_S)"
unanswered=0
while :; do
  gw_alive
  rc=0; claude_runs || rc=$?
  [ "$rc" = 1 ] && break
  if [ "$rc" = 2 ] && ! listed; then
    unanswered=$((unanswered + 1))
    [ "$unanswered" -lt 3 ] || die "the VM stopped answering whether claude -p still runs"
  else unanswered=0; fi
  sleep 2
done
out="$(probe cat /home/harness/harness.log)" || die "claude -p ended, and its /home/harness/harness.log could not be read"
echo "[vm-gateway] claude -p ended; its output (the VM's /home/harness/harness.log):" >&2
if [ -n "$out" ]; then printf '%s\n' "$out"; else echo "[vm-gateway] (it wrote nothing)" >&2; fi
