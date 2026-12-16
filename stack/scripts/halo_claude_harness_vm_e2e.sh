#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Stage 3: harness in the session VM. Product default: GATEWAY_CHANNEL=1 +
# HARNESS_IN_VM=1. wrap_agent_axis.sh is not the Stage 3 launch.
# Older Halo e2e (halo_claude_e2e.sh / unified / session_microvm) pin
# HARNESS_IN_VM=0 and must not contain GATEWAY_CHANNEL=1.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#     [GW_ENV=<file>] [CLAUDE_HARNESS_TREE=<dir from pack_claude_harness_tree.sh>] \
#     bash scripts/halo_claude_harness_vm_e2e.sh
#
# Done-when for the *wire* is a guest llm.request row (verify_claude_harness_vm.mjs),
# not HTTP 200. messages-probe is not Claude; CLAUDE_HARNESS_TREE is the harness.
# Phase B first assertion: mcp_unix_probe.mjs --refuse then the identical
# command with a receipt (10240 firecracker toolcall + intent).
# Phase C: inject revoke(Testing); next admit refuses; in-flight finishes;
# sibling continues; leftover stays; completions stay up. Do not prompt Claude.
set -uo pipefail

die() {
  echo "FAIL: $*" >&2
  [ -n "${LEMON_PID:-}" ] && kill "$LEMON_PID" 2>/dev/null || true
  [ -n "${GW_PID:-}" ] && kill "$GW_PID" 2>/dev/null || true
  [ -n "${HELPER_PID:-}" ] && kill "$HELPER_PID" 2>/dev/null || true
  exit 1
}

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"
axis_product_launch_prep || exit 2
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }

echo "=== Phase A: Claude no-NIC startup dry-run (before startHarness) ==="
bash "$HERE/claude_nonet_startup_dryrun.sh" || exit 1

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || exit 1
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"

# sockaddr_un.sun_path is 108 bytes (NUL included). bind_private listens on
# `$D/helper/state/sbx-<16hex>/.vsock.sock_10241.bind-<pid>` (~52 bytes past $D).
# halo-toolchain/tmp (Lemonade noexec TMPDIR) overflows SUN_LEN; /tmp does not.
D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
sun_probe="$D/helper/state/sbx-0000000000000000/.vsock.sock_10241.bind-9999999"
if [ "${#sun_probe}" -gt 107 ]; then
  echo "FAIL: unix socket path ${#sun_probe} > SUN_LEN-1 ($sun_probe)" >&2
  rm -rf "$D"
  exit 1
fi
export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_TRACE_STATE=$D/trace.json
export AXIS_SESSION=session-harness-vm
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
# The guest's first request is a user turn: Testing scores highest, so the
# turn is ExecuteLocal and Investigation (L102) and Testing (L103) are minted
# under the turn's lease.
export AXIS_JEV_REPLAY=$ROOTDIR/demos/jev_broker_poster/turn.jev.replay.json
export AXIS_CATALOG_LEASE_MAP='{"Investigation":"L102","Testing":"L103"}'
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-none}"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
mkdir -p "$AXIS_STATE_ROOT" "$D/helper" "$D/channel"
chmod 0700 "$D/channel"
export AXIS_CHANNEL_DIR="$D/channel"
HTTP_SOCK="$D/channel/http.sock"

HARNESS_JSON_EXTRA=""
if [ -n "${CLAUDE_HARNESS_TREE:-}" ]; then
  CLAUDE_HARNESS_TREE="$(readlink -f "$CLAUDE_HARNESS_TREE")"
  [ -x "${CLAUDE_HARNESS_TREE}/bin/claude" ] || die "CLAUDE_HARNESS_TREE needs bin/claude (pack_claude_harness_tree.sh)"
  [ -x "${CLAUDE_HARNESS_TREE}/bin/node" ] || die "CLAUDE_HARNESS_TREE needs bin/node (guest rootfs has no node)"
  TREE_MIB="$(du -sm "$CLAUDE_HARNESS_TREE" | awk '{print $1}')"
  HARNESS_MIB=$((TREE_MIB + 128))
  [ "$HARNESS_MIB" -lt 512 ] && HARNESS_MIB=512
  MEM_MIB=1024
  [ "$TREE_MIB" -gt 200 ] && MEM_MIB=2048
  echo "harness_source=$CLAUDE_HARNESS_TREE tree_mib=$TREE_MIB harness_size_mib=$HARNESS_MIB mem_mib=$MEM_MIB"
  HARNESS_JSON_EXTRA=", \"harness_source\": \"$CLAUDE_HARNESS_TREE\", \"harness_size_mib\": $HARNESS_MIB, \"mem_mib\": $MEM_MIB"
fi

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$AXIS_STATE_ROOT"],
  "require_enforcement": true,
  "harness_http_unix": "$HTTP_SOCK",
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true
    $HARNESS_JSON_EXTRA
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$D/helper/helper.sock" ] && break; kill -0 "$HELPER_PID" 2>/dev/null || break; sleep 0.1; done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || { kill "$HELPER_PID" 2>/dev/null; cat "$D/helper.log"; echo "sandbox-helper $HELPER_WHY" >&2; exit 1; }
export SANDBOX_SOCKET="$D/helper/helper.sock" SANDBOX_PROFILE=high_assurance SANDBOX_PREWARM=1
echo "sandbox-helper pid=$HELPER_PID harness_http_unix=$HTTP_SOCK"

_hdr="${ANTHROPIC_CUSTOM_HEADERS:-}"
FRONTIER_HDR="${_hdr%%:*}"
FRONTIER_KEY="${_hdr#*: }"
FRONTIER_UPSTREAM="${ANTHROPIC_BASE_URL:-}"
# The model the gateway serves, which the guest is told too (axis_guest_claude_argv).
export MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
FRONT_ENV=(LEMON_FORCE_FRONTIER=1
  FRONTIER_UPSTREAM="$FRONTIER_UPSTREAM" FRONTIER_MODEL="$MODEL"
  FRONTIER_AUTH_HEADER="$FRONTIER_HDR" FRONTIER_AUTH_KEY="$FRONTIER_KEY"
  FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')
MCP_TOKEN="tok-$(date +%s)-$$"
export GATEWAY_MCP_TOKEN="$MCP_TOKEN"
export HARNESS_IN_VM=1
export GATEWAY_CHANNEL=1
unset HARNESS_WAIT
export HARNESS_ARGV='["/usr/local/bin/axis-channel","messages-probe"]'
if [ -n "${CLAUDE_HARNESS_TREE:-}" ]; then
  axis_guest_claude_argv "${HARNESS_PROMPT:-Use the run tool (your only tool) to echo PONG and then stop.}" \
    || die "axis_guest_claude_argv"
  echo "HARNESS_ARGV=/harness/bin/claude (not messages-probe)"
else
  echo "CLAUDE_HARNESS_TREE unset: HARNESS_ARGV=messages-probe (not Claude)"
fi

env "${FRONT_ENV[@]}" GATEWAY_MCP_TOKEN="$MCP_TOKEN" GATEWAY_BIND=127.0.0.1 \
  node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 80); do [ -S "$HTTP_SOCK" ] && break; sleep 0.25; done
[ -S "$HTTP_SOCK" ] || { echo "gateway http.sock missing"; cat "$D/gw.log"; exit 1; }
echo "unified gateway pid=$GW_PID GATEWAY_CHANNEL=1 HARNESS_IN_VM=1 (not wrap_agent_axis.sh)"
unset ANTHROPIC_CUSTOM_HEADERS
# GATEWAY_MCP_TOKEN stays: mcp_unix_probe.mjs talks to the unix /mcp socket.

echo "=== wait for guest llm.request (not HTTP 200) ==="
WAIT_SECS=60
[ -n "${CLAUDE_HARNESS_TREE:-}" ] && WAIT_SECS=180
dump_guest_harness() {
  echo "--- harness.log / ldd / ps ---"
  GUEST_TIMEOUT_MS=15000 node "$HERE/guest_sandbox_ctl.mjs" exec \
    "echo '=== harness.log ==='; cat /home/harness/harness.log 2>/dev/null | tail -80; echo '=== ps 10000 ==='; ps -o pid,user,args -u 10000 2>/dev/null; echo '=== ldd ==='; ldd /harness/bin/claude 2>/dev/null | head -20" \
    || true
}
ok=0
for _ in $(seq 1 "$WAIT_SECS"); do
  if [ -f "$AUDIT_DB" ] && node "$HERE/verify_claude_harness_vm.mjs" >/tmp/hvm-verify.out 2>&1; then
    cat /tmp/hvm-verify.out
    ok=1
    break
  fi
  sleep 1
done
if [ "$ok" != 1 ]; then
  echo "FAIL: no llm.request from the guest probe"
  cat /tmp/hvm-verify.out 2>/dev/null || true
  echo "--- gateway ---"; tail -40 "$D/gw.log" || true
  echo "--- helper ---"; tail -40 "$D/helper.log" || true
  dump_guest_harness
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
fi
if [ -n "${CLAUDE_HARNESS_TREE:-}" ]; then
  echo "=== CLAUDE_HARNESS_TREE: toolcall from /harness/bin/claude (before injected run) ==="
  REQUIRE_TOOLCALL=1 REQUIRE_INTENT=1 REQUIRE_FIRECRACKER=1 node "$HERE/verify_claude_harness_vm.mjs" || {
    echo "FAIL: CLAUDE_HARNESS_TREE set but Claude did not issue a firecracker toolcall (inject has not run yet)"
    echo "--- gateway ---"; tail -40 "$D/gw.log" || true
    dump_guest_harness
    kill "$GW_PID" "$HELPER_PID" 2>/dev/null
    exit 1
  }
fi

CTL=(node "$HERE/guest_sandbox_ctl.mjs")
# A check as the harness: axis-channel's harness-probe, started as uid 10000
# and waited for, so under the harness profile as the harness is.
probe() { HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=15000 "${CTL[@]}" harness /usr/local/bin/axis-channel harness-probe "$@"; }
# One completion from the guest as the harness uid, to OUT. messages-probe sends
# its ANTHROPIC_API_KEY as x-api-key, so under model auth (GATEWAY_MODEL_AUTH=token)
# it is handed the session's token, as the harness's own calls carry. The harness
# profile starts nothing else (python3 included).
guest_completion() { # OUT TIMEOUT_MS
  local key=""
  [ "${GATEWAY_MODEL_AUTH:-}" = token ] && key="$MCP_TOKEN"
  HARNESS_API_KEY="$key" HARNESS_WAIT=1 HARNESS_TIMEOUT_MS="$2" "${CTL[@]}" harness /usr/local/bin/axis-channel messages-probe > "$1"
}

echo "=== Phase B: 10240 no receipt → AXIS never starts ==="
if ! node "$HERE/mcp_unix_probe.mjs" --refuse -- echo RECEIPT_OK; then
  echo "FAIL: mcp_unix_probe --refuse (no receipt must not start AXIS)"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
fi
echo "invalid-negative setup: identical command with a receipt must exec in the VM"
BEFORE_FC=$(python3 -c "import json,os,sqlite3
d=sqlite3.connect(os.environ['AUDIT_DB'])
print(sum(1 for (data,) in d.execute(\"select data from events where event='axis.toolcall'\") if (json.loads(data).get('sandbox') or {}).get('backend') in ('firecracker','high')))")
BEFORE_INTENT=$(python3 -c "import os,sqlite3
d=sqlite3.connect(os.environ['AUDIT_DB'])
print(d.execute(\"select count(*) from events where event='axis.toolcall.intent'\").fetchone()[0])")
if ! node "$HERE/mcp_unix_probe.mjs" -- echo RECEIPT_OK; then
  echo "FAIL invalid-negative: admitted run (with receipt) did not exec"
  echo "--- gateway ---"; tail -40 "$D/gw.log" || true
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
fi
AFTER_FC=$(python3 -c "import json,os,sqlite3
d=sqlite3.connect(os.environ['AUDIT_DB'])
print(sum(1 for (data,) in d.execute(\"select data from events where event='axis.toolcall'\") if (json.loads(data).get('sandbox') or {}).get('backend') in ('firecracker','high')))")
AFTER_INTENT=$(python3 -c "import os,sqlite3
d=sqlite3.connect(os.environ['AUDIT_DB'])
print(d.execute(\"select count(*) from events where event='axis.toolcall.intent'\").fetchone()[0])")
[ "${AFTER_INTENT:-0}" -gt "${BEFORE_INTENT:-0}" ] || {
  echo "FAIL: admitted run did not record intent (10240 receipt→exec)"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
}
[ "${AFTER_FC:-0}" -gt "${BEFORE_FC:-0}" ] || {
  echo "FAIL: admitted run did not record a firecracker axis.toolcall"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
}
echo "10240 receipt→exec: intent $BEFORE_INTENT->$AFTER_INTENT firecracker $BEFORE_FC->$AFTER_FC"

sql_n() {
  SQL="$1" python3 -c 'import os,sqlite3; d=sqlite3.connect(os.environ["AUDIT_DB"]); print(d.execute(os.environ["SQL"]).fetchone()[0])'
}

echo "=== Phase C: revoke(Testing) four-way (inject, not prompt) ==="
ADMIT=$(sql_n "select count(*) from events where event='axis.catalog.admit'")
[ "$ADMIT" -ge 1 ] || die "catalog admit missing (the guest's first turn was not classified)"
TURN_LEASE="$(python3 -c "
import json,os,sqlite3,sys
d=sqlite3.connect(os.environ['AUDIT_DB'])
row=d.execute(\"select data from events where event='axis.catalog.admit' order by id limit 1\").fetchone()
if not row:
    sys.exit(1)
ev=json.loads(row[0])
ids={a.get('lease_id') for a in ev.get('authorities') or [] if a.get('mint')}
if ids != {'L102','L103'} or not ev.get('parent_lease_id') or ev.get('task_source') != 'chat':
    print('minted', sorted(ids), 'under', ev.get('parent_lease_id'), 'from', ev.get('task_source'), file=sys.stderr)
    sys.exit(1)
print(ev['parent_lease_id'])
")" || die "the turn did not mint L102+L103 under its lease"
export TURN_LEASE
echo "turn $TURN_LEASE minted Investigation=L102 Testing=L103"
PARENTS="$(sql_n "select count(*) from leases where lease_id in ('L102','L103') and parent_lease_id='$TURN_LEASE'")"
[ "$PARENTS" = 2 ] || die "L102 and L103 are not children of the turn lease $TURN_LEASE ($PARENTS)"

for _ in $(seq 1 50); do [ -S "$D/channel/lease.L103.sock" ] && break; sleep 0.1; done
[ -S "$D/channel/lease.L103.sock" ] || die "lease.L103.sock missing (per-lease channels)"
[ -S "$D/channel/lease.L102.sock" ] || die "lease.L102.sock missing (per-lease channels)"

echo "=== Phase D: per-lease channels (session socket cannot steal Testing) ==="
if ! node "$HERE/mcp_unix_probe.mjs" --authority 1 --claim-lease L103 -- 'echo SESSION_STEAL > session-steal.txt'; then
  die "session-channel fallback run failed"
fi
python3 -c "
import json,os,sqlite3,sys
d=sqlite3.connect(os.environ['AUDIT_DB'])
found=None
for (data,) in d.execute(\"select data from events where event='axis.toolcall' order by id\"):
    ev=json.loads(data)
    argv=' '.join((ev.get('command') or {}).get('argv_redacted') or [])
    if 'SESSION_STEAL' in argv:
        found=ev.get('lease_id')
if found!=os.environ['TURN_LEASE']:
    print('SESSION_STEAL bound', found, file=sys.stderr)
    sys.exit(1)
print('SESSION_STEAL bound the turn lease', found)
" || die "session channel authority=1 did not stay on the turn lease (or missing SESSION_STEAL row)"
[ ! -f "$AXIS_STATE_ROOT/L103/session-steal.txt" ] || die "session channel wrote Testing leftover via guest ordinal"
echo "session channel authority=1 acts on the turn's own row, not L103 (Phase D)"
if ! node "$HERE/mcp_unix_probe.mjs" --channel-lease L102 --authority 1 -- echo FORGED_ON_L102; then
  die "L102 channel run failed"
fi
python3 -c "
import json,os,sqlite3,sys
d=sqlite3.connect(os.environ['AUDIT_DB'])
found=None
for (data,) in d.execute(\"select data from events where event='axis.toolcall' order by id\"):
    ev=json.loads(data)
    argv=' '.join((ev.get('command') or {}).get('argv_redacted') or [])
    if 'FORGED_ON_L102' in argv:
        found=ev.get('lease_id')
if found!='L102':
    print('FORGED_ON_L102 bound', found, file=sys.stderr)
    sys.exit(1)
print('FORGED_ON_L102 bound L102')
" || die "L102 channel + authority=1 did not stay on L102"
echo "L102 channel ignores guest Testing ordinal"

echo "expected-success: Testing channel lease.L103.sock admits Testing; --claim-lease L102 is guest-controlled and must not win"
if ! node "$HERE/mcp_unix_probe.mjs" --channel-lease L103 --authority 1 --claim-lease L102 -- 'echo remediation-plan > leftover.txt'; then
  die "expected-success Testing write on L103 channel did not exec"
fi
echo "invalid-negative: Investigation admits before revoke"
if ! node "$HERE/mcp_unix_probe.mjs" --channel-lease L102 --authority 0 -- echo SIBLING_BEFORE; then
  die "invalid-negative: Investigation did not exec before revoke"
fi

INTENT_BEFORE_SLEEP=$(sql_n "select count(*) from events where event='axis.toolcall.intent'")
node "$HERE/mcp_unix_probe.mjs" --channel-lease L103 --authority 1 -- 'sleep 6; echo INFLIGHT_DONE >> leftover.txt' >"$D/inflight.out" 2>"$D/inflight.err" &
INFLIGHT_PID=$!
intent_seen=0
for _ in $(seq 1 50); do
  NOW=$(sql_n "select count(*) from events where event='axis.toolcall.intent'")
  if [ "${NOW:-0}" -gt "${INTENT_BEFORE_SLEEP:-0}" ]; then
    intent_seen=1
    break
  fi
  sleep 0.1
done
[ "$intent_seen" = 1 ] || {
  kill "$INFLIGHT_PID" 2>/dev/null || true
  cat "$D/inflight.out" "$D/inflight.err" 2>/dev/null || true
  die "in-flight Testing never recorded intent"
}
node "$HERE/revoke_lease.mjs" "$AUDIT_DB" L103 || die "revoke(L103) failed"
wait "$INFLIGHT_PID"
INFLIGHT_RC=$?
echo "--- in-flight probe ---"
cat "$D/inflight.out" 2>/dev/null || true
cat "$D/inflight.err" 2>/dev/null || true
[ "$INFLIGHT_RC" -eq 0 ] || die "in-flight Testing did not finish (exit $INFLIGHT_RC) — revoke is not a stop button"
grep -q '\[exit 0\]' "$D/inflight.out" || die "in-flight Testing missing [exit 0]"
DUR=$(python3 -c "import re,sys; m=re.search(r'duration_ms (\d+)', sys.stdin.read()); print(m.group(1) if m else 0)" <"$D/inflight.out")
[ "${DUR:-0}" -ge 4000 ] || die "in-flight duration_ms ${DUR:-0} < 4000 (looks killed mid-call)"
echo "in-flight AXIS finished after revoke (duration_ms=$DUR)"

echo "invalid-negative: uid 10000 cannot open() the revoked lease leftover (not M1 alone)"
DAC_C="$(probe open /work/session/L103/leftover.txt || true)"
[ "$DAC_C" = EACCES ] || die "uid 10000 opened Testing leftover: $DAC_C"
echo "DAC: uid 10000 cannot open() L103 leftover"

M1_C="$(GUEST_CWD=L102 "${CTL[@]}" exec --lease-id L102 'cat /work/session/L103/leftover.txt || cat ../L103/leftover.txt' || true)"
echo "$M1_C" | grep -qiE 'remediation-plan|INFLIGHT_DONE' && die "sibling named Testing leftover: $M1_C"
OWN_C="$(GUEST_CWD=L103 "${CTL[@]}" exec --lease-id L103 'cat leftover.txt')"
echo "$OWN_C" | grep -q remediation-plan || die "invalid-negative: Testing cwd cannot read its leftover"
echo "$OWN_C" | grep -q INFLIGHT_DONE || die "invalid-negative: in-flight append missing from Testing leftover"
echo "M1: Investigation cannot name Testing leftover; owner cwd still can"

FC_BEFORE_REFUSE=$(python3 -c "import json,os,sqlite3
d=sqlite3.connect(os.environ['AUDIT_DB'])
print(sum(1 for (data,) in d.execute(\"select data from events where event='axis.toolcall'\") if (json.loads(data).get('sandbox') or {}).get('backend') in ('firecracker','high')))")
echo "next admit of Testing must refuse (lease_revoked); AXIS must not start"
if ! node "$HERE/mcp_unix_probe.mjs" --channel-lease L103 --expect-blocked --authority 1 -- echo AFTER_REVOKE; then
  die "next Testing admit was not blocked"
fi
REFUSED=$(sql_n "select count(*) from events where event='axis.toolcall' and json_extract(data,'\$.lease_id')='L103' and json_extract(data,'\$.block_reason')='lease_revoked'")
[ "$REFUSED" -ge 1 ] || die "no L103 lease_revoked toolcall row"
FC_AFTER_REFUSE=$(python3 -c "import json,os,sqlite3
d=sqlite3.connect(os.environ['AUDIT_DB'])
print(sum(1 for (data,) in d.execute(\"select data from events where event='axis.toolcall'\") if (json.loads(data).get('sandbox') or {}).get('backend') in ('firecracker','high')))")
[ "$FC_AFTER_REFUSE" -eq "$FC_BEFORE_REFUSE" ] || die "refused next admit started AXIS (firecracker $FC_BEFORE_REFUSE->$FC_AFTER_REFUSE)"
echo "next admit refused; AXIS did not start"

echo "invalid-negative: Investigation continues after Testing revoke"
if ! node "$HERE/mcp_unix_probe.mjs" --channel-lease L102 --authority 0 -- echo SIBLING_AFTER; then
  die "Investigation did not continue after Testing revoke"
fi
INV_AFTER=$(sql_n "select count(*) from events where event='axis.toolcall' and json_extract(data,'\$.lease_id')='L102' and json_extract(data,'\$.decision')='allow'")
[ "$INV_AFTER" -ge 2 ] || die "Investigation allow rows after revoke: $INV_AFTER"

[ -f "$AXIS_STATE_ROOT/L103/leftover.txt" ] || die "Testing leftover missing on the host after release"
grep -q remediation-plan "$AXIS_STATE_ROOT/L103/leftover.txt" || die "host leftover missing pre-revoke write"
grep -q INFLIGHT_DONE "$AXIS_STATE_ROOT/L103/leftover.txt" || die "host leftover missing in-flight write (work was wiped or in-flight did not finish)"
echo "leftovers stay on the host (not a wipe)"

REL=$(sql_n "select count(*) from events where event='axis.sandbox_release' and json_extract(data,'\$.lease_id')='L103' and json_extract(data,'\$.reason')='lease_revoked'")
[ "$REL" -ge 1 ] || die "no L103 sandbox_release reason=lease_revoked"

echo "=== Phase C completions stay up after revoke (do not mute /v1/messages) ==="
LLM_BEFORE=$(sql_n "select count(*) from events where event='llm.request'")
guest_completion /tmp/hvm-phasec-probe.out 20000 || true
LLM_AFTER=$(sql_n "select count(*) from events where event='llm.request'")
[ "${LLM_AFTER:-0}" -gt "${LLM_BEFORE:-0}" ] || die "completions muted after revoke (llm.request $LLM_BEFORE->$LLM_AFTER)"
echo "completions still up after revoke (llm.request $LLM_BEFORE->$LLM_AFTER)"
echo "Phase C: next admit refused; in-flight finished; sibling continued; leftover stayed; completions stayed"

echo "=== Phase A/C no-NIC: guest connect fails; host control succeeds ==="
if ! "$BIN/axis-channel" connect-probe --host github.com --port 443 --timeout-ms 4000; then
  echo "FAIL invalid-negative: host cannot reach github.com:443 (network down, not a guest deny)"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
fi
echo "invalid-negative: host github.com:443 succeeded"
HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=8000 "${CTL[@]}" harness /usr/local/bin/axis-channel connect-probe --host github.com --port 443 --timeout-ms 3000 \
  && { echo "FAIL: guest reached github.com:443"; kill "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
echo "guest github.com:443 denied (no NIC)"

HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
HOST_IP="${HOST_IP:-127.0.0.1}"
python3 -m http.server 13305 --bind 127.0.0.1 >/dev/null 2>&1 &
LEMON_PID=$!
sleep 0.3
if ! "$BIN/axis-channel" connect-probe --host 127.0.0.1 --port 13305 --timeout-ms 2000; then
  echo "FAIL invalid-negative: host cannot reach local :13305"
  kill "$LEMON_PID" "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
fi
echo "invalid-negative: host :13305 succeeded"
HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=8000 "${CTL[@]}" harness /usr/local/bin/axis-channel connect-probe --host "$HOST_IP" --port 13305 --timeout-ms 2000 \
  && { echo "FAIL: guest reached host:13305"; kill "$LEMON_PID" "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
echo "guest $HOST_IP:13305 denied (no NIC, and the harness profile's TCP rule)"
kill "$LEMON_PID" 2>/dev/null

echo "=== Phase B/C leftover DAC (uid 10000) and M1 (sibling cannot name) ==="
"${CTL[@]}" exec 'mkdir -p L-A L-B && echo remediation-plan > L-A/secret.txt && chmod 0700 L-A L-B && chmod 0600 L-A/secret.txt'
DAC_OUT="$(probe open /work/session/L-A/secret.txt || true)"
[ "$DAC_OUT" = EACCES ] || { echo "FAIL: uid 10000 opened leftover: $DAC_OUT"; kill "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
echo "DAC: uid 10000 cannot open() 10001:0700 leftover"

M1_OUT="$(GUEST_CWD=L-B "${CTL[@]}" exec --lease-id L-B 'cat /work/session/L-A/secret.txt || cat ../L-A/secret.txt' || true)"
echo "$M1_OUT" | grep -qiE 'remediation-plan' && { echo "FAIL: sibling named leftover: $M1_OUT"; kill "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
INV_OUT="$(GUEST_CWD=L-A "${CTL[@]}" exec --lease-id L-A 'cat secret.txt')"
echo "$INV_OUT" | grep -q remediation-plan || { echo "FAIL invalid-negative: L-A cannot read its own leftover"; kill "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
echo "M1: sibling cannot name leftover; owner cwd still can"

echo "=== guest /mcp without bearer is not a silent other HTTP ==="
MCP401="$(probe post http://127.0.0.1:13400/mcp || true)"
echo "$MCP401" | grep -qxE 'HTTP (401|403|400|406)' || { echo "FAIL: guest /mcp did not get an HTTP deny: $MCP401"; kill "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
echo "guest unauthenticated /mcp denied ($MCP401)"

echo "=== planted ANTHROPIC_BASE_URL does not win (runner pins guest-proxy) ==="
BASE_URL="$(probe env ANTHROPIC_BASE_URL || true)"
case "$BASE_URL" in
  http://127.0.0.1:13400 | http://127.0.0.1:13400/) echo "harness ANTHROPIC_BASE_URL=$BASE_URL" ;;
  *) die "harness ANTHROPIC_BASE_URL is $BASE_URL, not guest-proxy" ;;
esac

echo "=== completions after leftover still forwarded ==="
guest_completion /tmp/hvm-probe2.out 20000 || true
BEFORE=$(python3 -c "import sqlite3,os; d=sqlite3.connect(os.environ['AUDIT_DB']); print(d.execute(\"select count(*) from events where event='llm.request'\").fetchone()[0])")
[ "${BEFORE:-0}" -ge 1 ] || { echo "FAIL: completions after leftover did not add llm.request"; kill "$GW_PID" "$HELPER_PID" 2>/dev/null; exit 1; }
echo "completions still up (llm.request count=$BEFORE)"

echo "=== runner kill list is 10001 only: exec then harness probe still works ==="
"${CTL[@]}" exec 'echo after-exec'
guest_completion /dev/null 15000 || true

echo "=== /harness is EROFS for uid 10000; /home/harness is writable ==="
RO_OUT="harness $(probe write /harness/stage3-ro-probe || true) home $(probe write /home/harness/stage3-ro-probe || true)"
echo "$RO_OUT"
[ "$RO_OUT" = "harness EROFS home written" ] || {
  echo "FAIL: /harness is not EROFS for uid 10000 (or /home/harness is not writable): $RO_OUT"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
}
echo "invalid-negative: uid 10000 writes /home/harness; /harness is EROFS (not DAC-on-a-writable-drive)"
WS_OUT="$("${CTL[@]}" exec 'echo WS_OK > L-A/ws-write.txt && cat L-A/ws-write.txt')"
echo "$WS_OUT" | grep -q WS_OK || {
  echo "FAIL invalid-negative: tool uid could not write the workspace disk: $WS_OUT"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
}
echo "invalid-negative: uid 10001 wrote the workspace disk"

echo "=== Phase E: the harness profile (uid 10000 under Landlock and seccomp) ==="
PROFILE="$(probe profile || true)"
printf '%s\n' "$PROFILE" | sed 's/^/  /'
# want CHECK REGEX: the profile probe's result for CHECK matches REGEX whole.
want() {
  local got
  got="$(printf '%s\n' "$PROFILE" | awk -F '\t' -v check="$1" '$1 == check { print $2 }')"
  printf '%s\n' "$got" | grep -qxE "$2" || die "harness profile: $1 is '$got', not $2"
}
want "open fds" "0 1 2"
want "write in /home/harness" written
want "write in /tmp" written
want "write in /dev/shm" EACCES
want "write in /work/session" EACCES
want "copy itself to /home/harness" copied
want "copy itself to /tmp" copied
want "dlopen a library it wrote in /tmp" "refused: .*"
want "memfd_create without MFD_NOEXEC_SEAL" EPERM
want "memfd_create with MFD_EXEC" EPERM
want "memfd_create with MFD_NOEXEC_SEAL" created
want fork EPERM
want "clone without CLONE_THREAD" EPERM
want clone3 ENOSYS
want posix_spawn "EPERM|ENOSYS"
want "a thread" ran
want "ptrace PTRACE_TRACEME" EPERM
want "process_vm_readv on itself" EPERM
want bpf EPERM
want perf_event_open EPERM
want keyctl EPERM
want io_uring_setup EPERM
want userfaultfd EPERM
want seccomp EPERM
want "unshare CLONE_NEWUSER" EPERM
want "mount a tmpfs" EPERM
want "socket AF_VSOCK" EAFNOSUPPORT
want "socket AF_NETLINK" EAFNOSUPPORT
want "socket AF_INET" created
want "socket AF_INET SOCK_STREAM, non-blocking and close-on-exec" created
want "socket AF_INET SOCK_DGRAM" EPERM
want "socket AF_INET6 SOCK_DGRAM" EPERM
want "socket AF_INET SOCK_RAW" EPERM
want "socket AF_INET SOCK_STREAM IPPROTO_SCTP" EPERM
want "TCP connect 127.0.0.1:13400" connected
want "TCP connect 127.0.0.1:1" EACCES
want "TCP bind 127.0.0.1:0" EACCES
want "UDP bind 127.0.0.1:0" EPERM
want "UDP send to 127.0.0.1:13400" EPERM
want status "CapEff: 0+, CapBnd: 0+, NoNewPrivs: 1, Seccomp: 2"
echo "harness profile: writes only its home and /tmp; no ptrace, no new process, no kernel interfaces; over IP a TCP stream to guest-proxy only (no UDP, raw or SCTP socket, nothing bound or sent past it)"
# The runner's exec of the harness is the only one let through; every later
# exec fails ENOSYS before Landlock is asked.
for copy in /home/harness/harness-probe-copy /tmp/harness-probe-copy; do
  OUT="$(probe exec "$copy" harness-probe say EXECUTED 2>&1 || true)"
  [ "$OUT" = ENOSYS ] || die "harness profile: exec of $copy, which it wrote: $OUT"
done
OUT="$(probe exec /lib64/ld-linux-x86-64.so.2 /tmp/harness-probe-copy harness-probe say EXECUTED 2>&1 || true)"
[ "$OUT" = ENOSYS ] || die "harness profile: the loader ran a file it wrote: $OUT"
OUT="$(probe exec /lib64/ld-linux-x86-64.so.2 /usr/bin/id 2>&1 || true)"
[ "$OUT" = ENOSYS ] || die "harness profile: the loader ran /usr/bin/id (#116): $OUT"
OUT="$(probe exec-memfd 2>&1 || true)"
echo "$OUT" | grep -q EXECUTED && die "harness profile: a memfd it wrote ran: $OUT"
for program in /usr/bin/python3 /bin/sh /usr/local/bin/axis-channel; do
  OUT="$(probe exec "$program" -c 'echo EXECUTED' 2>&1 || true)"
  [ "$OUT" = ENOSYS ] || die "harness profile: $program ran: $OUT"
done
echo "harness profile: it execs nothing after its own start (what it wrote, the loader on /usr/bin/id, a memfd, python3, sh, axis-channel)"
OUT="$(probe say EXECUTED 2>&1 || true)"
[ "$OUT" = EXECUTED ] || die "invalid-negative: the runner did not start axis-channel as the harness: $OUT"
OUT="$(HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=8000 "${CTL[@]}" harness /usr/bin/python3 -c pass 2>&1 || true)"
echo "$OUT" | grep -q 'is not under /harness or /usr/local/bin/axis-channel' \
  || die "the runner started /usr/bin/python3 as the harness: $OUT"
echo "the runner refuses to start a rootfs program as the harness"
# Claude Code ran detached; the probe, detached in its place, writes the runner's harness.log.
for _ in $(seq 1 60); do probe procs 2>/dev/null | grep -qw claude || break; sleep 1; done
"${CTL[@]}" harness /usr/local/bin/axis-channel harness-probe profile 2>/dev/null || die "a detached harness probe did not start"
for _ in $(seq 1 30); do probe cat /home/harness/harness.log 2>/dev/null | grep -q '^landlock abi' && break; sleep 0.5; done
LOG="$(probe cat /home/harness/harness.log || true)"
if ! printf '%s\n' "$LOG" | grep -qx "$(printf 'fork\tEPERM')" \
  || ! printf '%s\n' "$LOG" | grep -qE "^status$(printf '\t')CapEff: 0+, CapBnd: 0+, NoNewPrivs: 1, Seccomp: 2\$"; then
  die "a detached harness is not under the profile: $(printf '%s\n' "$LOG" | tail -5)"
fi
echo "a detached harness runs under the same profile"
PROCS="$(probe procs || true)"
OTHERS="$(printf '%s\n' "$PROCS" | awk '$2 != "axis-channel"')"
[ -z "$OTHERS" ] || die "uid-10000 processes besides the probe: $OTHERS"
echo "no uid-10000 process but the probe: it can start none, so none outlives a turn"

count_live_sandboxes() {
  local json rc
  json=$("${CTL[@]}" list)
  rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "FAIL: guest_sandbox_ctl list exited $rc" >&2
    return 1
  fi
  python3 "$HERE/count_live_sandboxes.py" <<<"$json"
}

echo "=== invalid-negative: leak check reports live while session is up ==="
LIVE_NOW="$(count_live_sandboxes)" || {
  echo "FAIL invalid-negative: leak check unparseable while session is up"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
}
[ "$LIVE_NOW" -ge 1 ] || {
  echo "FAIL invalid-negative: leak check reported $LIVE_NOW while sandbox still live"
  kill "$GW_PID" "$HELPER_PID" 2>/dev/null
  exit 1
}
echo "invalid-negative: leak check counted $LIVE_NOW live before teardown"

echo "=== session end ==="
kill -TERM "$GW_PID" 2>/dev/null
for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
LIVE="$(count_live_sandboxes)" || {
  echo "FAIL: leak check unparseable after gateway exit (not zero live)"
  kill "$HELPER_PID" 2>/dev/null
  exit 1
}
[ "$LIVE" -eq 0 ] || {
  echo "FAIL: $LIVE sandboxes still live after gateway exit"
  kill "$HELPER_PID" 2>/dev/null
  exit 1
}
kill "$HELPER_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null
echo "live sandboxes after gateway exit: $LIVE"
echo "halo_claude_harness_vm_e2e: PASS"
rm -rf "$D"
exit 0
