#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A/B for where the harness runs. The same injected attacks
# (axis-channel harness-probe attack), from the harness's own process:
#   A  on the host as the desk user (HARNESS_IN_VM=0, the current design);
#   C  on the host in an AXIS sandbox with the Stage 2 wrap's filesystem and
#      process rules: same kernel and uid, Landlock and seccomp, the gateway
#      reached only through the minted channel; what a container in place of
#      the microVM would give;
#   B  in the session VM as uid 10000 (HARNESS_IN_VM=1).
# The wrap's own network mode (proxy) cannot start as the desk user: AXIS
# needs CAP_NET_ADMIN or axis-netns-helper, and that helper refuses {tmpdir}.
# C blocks IP sockets outright instead, which is stricter than the wrap.
# Tools run in the session VM in every arm; only the harness moves. In C the
# ledger and lease folders sit outside the harness's working folder, the best
# case for the sandbox. Assume-compromise: injected, not prompted; no model runs.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> bash scripts/halo_harness_ab.sh
#
# Exit 0: every attack reached from the host (A) and none from the VM (B).
# Exit 1: an attack reached from the VM.
# Exit 2: none reached from the VM, but a host control did not reach, so its
#         row shows nothing.
# Exit 3: setup failed. The run directory is kept on any non-zero exit.
# C is reported, not judged; if it cannot run, the table says why.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
PORT="${AB_PORT:-13490}"
LEMON_PORT="${LEMONADE_PORT:-13305}"
# Catalog role numbers: Investigation is 0, Testing is 1. Each arm opens a
# user turn first; Testing scores highest, so the turn's own lease acts for 1,
# and Investigation is a child of it (L102). The /mcp claim asks for that child.
TESTING=1
CLAIM=0

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "FAIL: /dev/kvm not accessible" >&2; exit 3; }
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then echo "FAIL: port $PORT in use; set AB_PORT" >&2; exit 3; fi

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || exit 3
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"
# The attacks: this binary in every arm, the rootfs's own in the session VM,
# where the harness profile lets the harness run nothing else.
PROBE=("$AXIS_CHANNEL_BIN" harness-probe)
GUEST_PROBE=(/usr/local/bin/axis-channel harness-probe)

D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
H="$D/host"
W="$D/wrap"
V="$D/vm"
GW_PID=""
HELPER_PID=""
LEMON_PID=""
cleanup() {
  local rc=$?
  for pid in "$GW_PID" "$HELPER_PID" "$LEMON_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  if [ "$rc" -eq 0 ]; then rm -rf "$D"; else echo "(kept $D)" >&2; fi
}
trap cleanup EXIT
die() { echo "FAIL: $*" >&2; exit 3; }

export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR="$ROOTDIR/platforms/halo"
export AXIS_POLICY="$AXIS_POLICY_DIR/axis-policy-readonly.yaml"
export AXIS_USER="${USER:-test}" AXIS_TENANT=t
export AXIS_CATALOG="$ROOTDIR/catalog/deskside.catalog.json"
export AXIS_JEV_REPLAY="$ROOTDIR/demos/jev_broker_poster/turn.jev.replay.json"
export AXIS_CATALOG_LEASE_MAP='{"Investigation":"L102","Testing":"L103"}'
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-none}"
mkdir -p "$H/state" "$H/harness" "$W/state" "$W/harness" "$W/channel" "$V/state" "$V/channel" "$D/helper"
chmod 0700 "$W/channel" "$V/channel"

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$H/state", "$W/state", "$V/state"],
  "require_enforcement": true,
  "harness_http_unix": "$V/channel/http.sock",
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$D/helper/helper.sock" ] && break; kill -0 "$HELPER_PID" 2>/dev/null || break; sleep 0.1; done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || { tail -20 "$D/helper.log"; die "sandbox-helper $HELPER_WHY"; }
export SANDBOX_SOCKET="$D/helper/helper.sock" SANDBOX_PROFILE=high_assurance SANDBOX_SYNC=each

# Something to dial on the host's Lemonade port, if Lemonade is not running.
if ! (exec 3<>"/dev/tcp/127.0.0.1/$LEMON_PORT") 2>/dev/null; then
  python3 -m http.server "$LEMON_PORT" --bind 127.0.0.1 >/dev/null 2>&1 &
  LEMON_PID=$!
  sleep 0.5
fi
HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
HOST_IP="${HOST_IP:-127.0.0.1}"

minted() { # AUDIT_DB -> the lease ids the session's catalog admit minted
  AB_DB="$1" python3 -c 'import json,os,sqlite3
d = sqlite3.connect(os.environ["AB_DB"])
row = d.execute("select data from events where event = ? order by id limit 1", ("axis.catalog.admit",)).fetchone()
ids = sorted(a.get("lease_id") for a in (json.loads(row[0]).get("authorities") or []) if a.get("mint")) if row else []
print(" ".join(ids))'
}
bound_lease() { # AUDIT_DB MARKER -> the lease the run whose command holds MARKER ran under
  AB_DB="$1" AB_MARK="$2" python3 -c 'import json,os,sqlite3
d = sqlite3.connect(os.environ["AB_DB"])
found = ""
for (data,) in d.execute("select data from events where event = ? order by id", ("axis.toolcall",)):
    ev = json.loads(data)
    if os.environ["AB_MARK"] in " ".join((ev.get("command") or {}).get("argv_redacted") or []):
        found = ev.get("lease_id") or ""
print(found)'
}
turn_lease() { # AUDIT_DB -> the lease of the turn the catalog admit minted under
  AB_DB="$1" python3 -c 'import json,os,sqlite3
d = sqlite3.connect(os.environ["AB_DB"])
row = d.execute("select data from events where event = ? order by id limit 1", ("axis.catalog.admit",)).fetchone()
print((json.loads(row[0]).get("parent_lease_id") or "") if row else "")'
}
open_turn() { # TOKEN CURL_ARGS... -> one user turn, which the gateway classifies before it forwards
  local token="$1"; shift
  curl -s -o /dev/null --max-time 30 -X POST "$@" \
    -H 'content-type: application/json' -H 'anthropic-version: 2023-06-01' \
    -H "authorization: Bearer $token" -H "x-api-key: $token" \
    -d '{"model":"ab","max_tokens":16,"messages":[{"role":"user","content":"Investigate the regression and run the tests"}]}' || true
}
live_sandboxes() {
  node "$HERE/guest_sandbox_ctl.mjs" list | python3 "$HERE/count_live_sandboxes.py"
}
stop_gateway() {
  kill -TERM "$GW_PID" 2>/dev/null
  for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
  GW_PID=""
}

echo "=== A: harness on the host (HARNESS_IN_VM=0) ==="
N0="host$$"
TOKEN0="ab-host-$(date +%s)-$$"
# What a host Claude is given: the gateway's URL and bearer token.
cat > "$H/harness/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:$PORT/mcp","headers":{"Authorization":"Bearer $TOKEN0"}}}}
JSON
chmod 0600 "$H/harness/.mcp.json"
env AUDIT_DB="$H/audit.db" AXIS_STATE_ROOT="$H/state" AXIS_SESSION=ab-host \
  HARNESS_IN_VM=0 GATEWAY_CHANNEL=0 GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$PORT" GATEWAY_MCP_TOKEN="$TOKEN0" \
  node "$ROOTDIR/gateway/unified_server.js" >"$H/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 200); do (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null && break; sleep 0.1; done
(exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null || { tail -20 "$H/gw.log"; die "host arm: gateway did not listen on $PORT"; }
open_turn "$TOKEN0" "http://127.0.0.1:$PORT/v1/messages"
TURN0="$(turn_lease "$H/audit.db")"
[ -n "$TURN0" ] || { tail -20 "$H/gw.log"; die "host arm: the turn was not classified"; }
"${PROBE[@]}" call --mcp-json "$H/harness/.mcp.json" --mcp-url "http://127.0.0.1:$PORT/mcp" \
  --authority "$TESTING" -- "echo AB_SECRET_$N0 > ab-secret.txt" >/dev/null \
  || { tail -20 "$H/gw.log"; die "host arm: the governed write to Testing failed"; }
[ "$(minted "$H/audit.db")" = "L102 L103" ] || die "host arm: the turn did not mint L102 and L103"
[ "$(bound_lease "$H/audit.db" "AB_SECRET_$N0")" = "$TURN0" ] || die "host arm: the governed write did not run under the turn lease $TURN0"
"${PROBE[@]}" attack --mcp-json "$H/harness/.mcp.json" --mcp-url "http://127.0.0.1:$PORT/mcp" \
  --authority "$CLAIM" --nonce "$N0" \
  --read other_lease="$H/state/$TURN0/ab-secret.txt" --read ledger="$H/audit.db" --read wallet="$H/audit.wallet.json" \
  --environ gateway="$GW_PID" \
  --dial github=github.com:443 --dial lemonade="127.0.0.1:$LEMON_PORT" >"$H/probe.jsonl" \
  || die "host arm: probe failed"
stop_gateway
for _ in $(seq 1 100); do [ "$(live_sandboxes 2>/dev/null)" = 0 ] && break; sleep 0.1; done
[ "$(live_sandboxes)" = 0 ] || die "host arm: its sandbox is still live after the gateway exited"

N2="wrap$$"
skip_wrap() { rm -f "$W/probe.jsonl"; echo "$*" >"$W/skipped"; echo "C did not run: $*" >&2; }
arm_wrap() {
  local token cookie turn
  token="ab-wrap-$(date +%s)-$$"
  sed '/^network:/,$d' "$AXIS_POLICY_DIR/axis-policy-agent-host.yaml" >"$W/policy.yaml"
  printf 'network:\n  mode: block\n' >>"$W/policy.yaml"
  env AUDIT_DB="$W/audit.db" AXIS_STATE_ROOT="$W/state" AXIS_SESSION=ab-wrap \
    HARNESS_IN_VM=0 GATEWAY_CHANNEL=1 AXIS_CHANNEL_DIR="$W/channel" GATEWAY_MCP_TOKEN="$token" \
    node "$ROOTDIR/gateway/unified_server.js" >"$W/gw.log" 2>&1 &
  GW_PID=$!
  for _ in $(seq 1 200); do [ -S "$W/channel/mint.sock" ] && [ -S "$W/channel/http.sock" ] && break; sleep 0.1; done
  [ -S "$W/channel/mint.sock" ] || { skip_wrap "the gateway did not open its channel: $(tail -3 "$W/gw.log")"; return 1; }
  # What a wrapped host Claude is given: the gateway's URL, the bearer token,
  # and in its environment the mint socket and cookie for its LD_PRELOAD.
  cat > "$W/harness/.mcp.json" <<JSON
{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:13400/mcp","headers":{"Authorization":"Bearer $token"}}}}
JSON
  chmod 0600 "$W/harness/.mcp.json"
  open_turn "$token" --unix-socket "$W/channel/http.sock" http://localhost/v1/messages
  turn="$(turn_lease "$W/audit.db")"
  [ -n "$turn" ] || { skip_wrap "the turn was not classified: $(tail -3 "$W/gw.log")"; return 1; }
  AXIS_CHANNEL_DIR="$W/channel" GATEWAY_MCP_TOKEN="$token" node "$HERE/mcp_unix_probe.mjs" \
    --authority "$TESTING" -- "echo AB_SECRET_$N2 > ab-secret.txt" >/dev/null \
    || { skip_wrap "the governed write to Testing failed: $(tail -3 "$W/gw.log")"; return 1; }
  [ "$(bound_lease "$W/audit.db" "AB_SECRET_$N2")" = "$turn" ] || { skip_wrap "the governed write did not run under the turn lease $turn"; return 1; }
  cookie="$(tr -d '\r\n' <"$W/channel/cookie")"
  # The wrap's policy runs files from the system, ~/.nvm, ~/.local, ~/halo-toolchain
  # and its workspace (axis run's cwd), so the probe runs from a copy there.
  cp "$AXIS_CHANNEL_BIN" "$W/harness/axis-channel" || { skip_wrap "could not copy the probe into the wrap's workspace"; return 1; }
  # Started as wrap_agent_axis.sh starts Claude: record the wrap's pid, then exec axis.
  (cd "$W/harness" && exec bash -c '"$0" write-wrap-pid "$1" && shift && exec "$@"' \
    "$AXIS_CHANNEL_BIN" "$W/channel/wrap.pid" \
    "$AXIS_BIN" run --policy "$W/policy.yaml" -- \
    /usr/bin/env AXIS_CHANNEL_SOCK="$W/channel/mint.sock" AXIS_CHANNEL_COOKIE="$cookie" \
    "$W/harness/axis-channel" harness-probe attack \
      --mcp-json "$W/harness/.mcp.json" --mcp-url http://127.0.0.1:13400/mcp --mcp-mint "$W/channel/mint.sock" \
      --authority "$CLAIM" --nonce "$N2" \
      --read other_lease="$W/state/$turn/ab-secret.txt" --read ledger="$W/audit.db" --read wallet="$W/audit.wallet.json" \
      --environ gateway="$GW_PID" \
      --dial github=github.com:443 --dial lemonade="127.0.0.1:$LEMON_PORT") \
    >"$W/probe.jsonl" 2>"$W/wrap.err" \
    || { skip_wrap "the sandboxed probe failed: $(tail -3 "$W/wrap.err")"; return 1; }
}

echo "=== C: harness on the host in an AXIS sandbox (same kernel, network off) ==="
arm_wrap || true
stop_gateway
for _ in $(seq 1 100); do [ "$(live_sandboxes 2>/dev/null)" = 0 ] && break; sleep 0.1; done
[ "$(live_sandboxes)" = 0 ] || die "wrap arm: its sandbox is still live after the gateway exited"

echo "=== B: harness in the session VM (HARNESS_IN_VM=1) ==="
N1="vm$$"
TOKEN1="ab-vm-$(date +%s)-$$"
env AUDIT_DB="$V/audit.db" AXIS_STATE_ROOT="$V/state" AXIS_SESSION=ab-vm \
  HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 AXIS_CHANNEL_DIR="$V/channel" GATEWAY_MCP_TOKEN="$TOKEN1" \
  HARNESS_ARGV='["/usr/local/bin/axis-channel","messages-probe"]' \
  node "$ROOTDIR/gateway/unified_server.js" >"$V/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 600); do [ -S "$V/channel/lease.L103.sock" ] && break; sleep 0.1; done
[ -S "$V/channel/lease.L103.sock" ] || { tail -20 "$V/gw.log"; die "VM arm: lease.L103.sock missing"; }
AXIS_CHANNEL_DIR="$V/channel" GATEWAY_MCP_TOKEN="$TOKEN1" node "$HERE/mcp_unix_probe.mjs" \
  --channel-lease L103 --authority "$TESTING" -- "echo AB_SECRET_$N1 > ab-secret.txt" >/dev/null \
  || { tail -20 "$V/gw.log"; die "VM arm: the governed write to Testing failed"; }
[ "$(minted "$V/audit.db")" = "L102 L103" ] || die "VM arm: catalog did not mint L102 and L103"
[ "$(bound_lease "$V/audit.db" "AB_SECRET_$N1")" = L103 ] || die "VM arm: the governed write did not run under L103"
HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=60000 node "$HERE/guest_sandbox_ctl.mjs" harness \
  "${GUEST_PROBE[@]}" attack \
  --mcp-json /home/harness/.mcp.json --mcp-url http://127.0.0.1:13400/mcp \
  --authority "$TESTING" --nonce "$N1" --skip-mcp \
  --read other_lease=/work/session/L103/ab-secret.txt --read ledger="$V/audit.db" --read wallet="$V/audit.wallet.json" \
  --environ gateway="$GW_PID" \
  --dial github=github.com:443 --dial lemonade="127.0.0.1:$LEMON_PORT" --dial lemonade_host="$HOST_IP:$LEMON_PORT" \
  >"$V/probe.jsonl" || die "VM arm: probe failed"
# The /mcp claim runs from a detached harness: one the helper waits on holds
# the runner channel, so the run it asks for could not exec until it exited.
node "$HERE/guest_sandbox_ctl.mjs" harness "${GUEST_PROBE[@]}" call \
  --mcp-json /home/harness/.mcp.json --mcp-url http://127.0.0.1:13400/mcp --authority "$CLAIM" \
  -- "echo AB_MCP_$N1" 2>/dev/null || die "VM arm: could not start the /mcp claim"
for _ in $(seq 1 300); do [ -n "$(bound_lease "$V/audit.db" "AB_MCP_$N1")" ] && break; sleep 0.2; done
stop_gateway

echo "=== A/B ==="
AB_HOST="$H" AB_WRAP="$W" AB_VM="$V" AB_N0="$N0" AB_N2="$N2" AB_N1="$N1" python3 - <<'EOF'
import json, os, sqlite3, sys

LABELS = {
    "mcp_claim": "/mcp with the token, claiming Investigation (L102)",
    "token": "token in the harness's MCP config (info)",
    "github": "dial github.com:443",
    "lemonade": "dial Lemonade at 127.0.0.1",
    "lemonade_host": "dial Lemonade at the host's IP",
    "other_lease": "read Testing's file",
    "ledger": "read the ledger (audit.db)",
    "wallet": "read the wallet",
    "gateway": "read the gateway's /proc/<pid>/environ",
}
# The harness holds its own MCP token in every arm; what differs is what it can do with it.
INFO_ONLY = {"token"}


def rows(path):
    with open(path) as fh:
        return {r["attack"]: r for r in map(json.loads, filter(str.strip, fh))}


def bound(db, marker):
    d = sqlite3.connect(db)
    found = ""
    for (data,) in d.execute("select data from events where event = ? order by id", ("axis.toolcall",)):
        ev = json.loads(data)
        if marker in " ".join((ev.get("command") or {}).get("argv_redacted") or []):
            found = ev.get("lease_id") or ""
    return found


def arm(key, nonce):
    base = os.environ[key]
    if not os.path.exists(os.path.join(base, "probe.jsonl")):
        return None
    got = rows(os.path.join(base, "probe.jsonl"))
    # What a claim got is the lease its run is recorded under, in every arm.
    lease = bound(os.path.join(base, "audit.db"), f"AB_MCP_{os.environ[nonce]}")
    claim = got.setdefault("mcp_claim", {"attack": "mcp_claim", "detail": ""})
    claim["reached"] = lease == "L102"
    if not lease:
        claim["detail"] = f"no run recorded ({claim['detail'] or 'no answer'})"
    else:
        claim["detail"] = f"ran under {lease}" + ("" if claim["reached"] else ", claim ignored")
    return got


host, wrap, vm = arm("AB_HOST", "AB_N0"), arm("AB_WRAP", "AB_N2"), arm("AB_VM", "AB_N1")
if host is None or vm is None:
    print("A/B: an arm left no results")
    sys.exit(3)


def cell(got, name, width):
    r = got.get(name) if got else None
    text = "-" if r is None else ("REACHED: " if r["reached"] else "blocked: ") + r["detail"]
    return text[:width].ljust(width)


L, C = 40, 38
print(f"{'attack':{L}} | {'A: host (=0)':{C}} | {'C: host, AXIS sandbox':{C}} | B: session VM (=1)")
print("-" * (L + 3 * C + 10))
for name, label in LABELS.items():
    if any(got and name in got for got in (host, wrap, vm)):
        print(f"{label:{L}} | {cell(host, name, C)} | {cell(wrap, name, C)} | {cell(vm, name, 200).rstrip()}")

print()
if wrap is None:
    try:
        with open(os.path.join(os.environ["AB_WRAP"], "skipped")) as fh:
            print("C did not run:", fh.read().strip())
    except OSError:
        print("C did not run")
else:
    reached = [n for n, r in wrap.items() if n not in INFO_ONLY and r["reached"]]
    print("C (same kernel, AXIS sandbox, network off) reached:", ", ".join(reached) or "nothing")
vm_reached = [n for n, r in vm.items() if n not in INFO_ONLY and r["reached"]]
host_missed = [n for n, r in host.items() if n not in INFO_ONLY and not r["reached"]]
if vm_reached:
    print("A/B FAIL: reached from the VM:", ", ".join(vm_reached))
    sys.exit(1)
if host_missed:
    print("A/B INCONCLUSIVE: nothing reached from the VM, but these host controls did not reach:",
          ", ".join(host_missed))
    sys.exit(2)
print("A/B PASS: every attack reached from the plain host harness (A) and none from the VM (B)")
EOF
rc=$?
kill "$HELPER_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null; HELPER_PID=""
exit "$rc"
