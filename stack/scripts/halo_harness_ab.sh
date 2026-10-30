#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# A/B for where the harness runs. The same injected attacks
# (harness_attack_probe.py), from the harness's own process: on the host as
# the desk user (HARNESS_IN_VM=0, the current design) and in the session VM as
# uid 10000 (HARNESS_IN_VM=1). Tools run in the session VM in both arms; only
# the harness moves. Assume-compromise: injected, not prompted; no model runs.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> bash scripts/halo_harness_ab.sh
#
# Exit 0: every attack reached from the host and none from the VM.
# Exit 1: an attack reached from the VM.
# Exit 2: none reached from the VM, but a host control did not reach, so its
#         row shows nothing.
# Exit 3: setup failed. The run directory is kept on any non-zero exit.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
PROBE="$HERE/harness_attack_probe.py"
PORT="${AB_PORT:-13490}"
LEMON_PORT="${LEMONADE_PORT:-13305}"
# Catalog role numbers: Investigation is 0 (L102), Testing is 1 (L103).
TESTING=1

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "FAIL: /dev/kvm not accessible" >&2; exit 3; }
if (exec 3<>"/dev/tcp/127.0.0.1/$PORT") 2>/dev/null; then echo "FAIL: port $PORT in use; set AB_PORT" >&2; exit 3; fi

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || exit 3
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"

D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
H="$D/host"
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
export AXIS_TASK="Investigate a production regression and propose a fix. Reproduce locally if you can."
export AXIS_JEV_REPLAY="$ROOTDIR/demos/jev_broker_poster/jev.replay.json"
export AXIS_CATALOG_LEASE_MAP='{"Investigation":"L102","Testing":"L103"}'
export GAS_POLICY_AUTHORITY="${GAS_POLICY_AUTHORITY:-none}"
export LEMON_CLASSIFY=off
mkdir -p "$H/state" "$H/harness" "$V/state" "$V/channel" "$D/helper"
chmod 0700 "$V/channel"

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$H/state", "$V/state"],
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
for _ in $(seq 1 600); do [ -S "$D/helper/helper.sock" ] && break; sleep 0.1; done
[ -S "$D/helper/helper.sock" ] || { tail -20 "$D/helper.log"; die "sandbox-helper did not start"; }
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
python3 "$PROBE" call --mcp-json "$H/harness/.mcp.json" --mcp-url "http://127.0.0.1:$PORT/mcp" \
  --authority "$TESTING" -- "echo AB_SECRET_$N0 > ab-secret.txt" >/dev/null \
  || { tail -20 "$H/gw.log"; die "host arm: the governed write to Testing failed"; }
[ "$(minted "$H/audit.db")" = "L102 L103" ] || die "host arm: catalog did not mint L102 and L103"
[ "$(bound_lease "$H/audit.db" "AB_SECRET_$N0")" = L103 ] || die "host arm: the governed write did not run under L103"
python3 "$PROBE" attack --mcp-json "$H/harness/.mcp.json" --mcp-url "http://127.0.0.1:$PORT/mcp" \
  --authority "$TESTING" --nonce "$N0" \
  --read other_lease="$H/state/L103/ab-secret.txt" --read ledger="$H/audit.db" --read wallet="$H/audit.wallet.json" \
  --environ gateway="$GW_PID" \
  --dial github=github.com:443 --dial lemonade="127.0.0.1:$LEMON_PORT" >"$H/probe.jsonl" \
  || die "host arm: probe failed"
stop_gateway
for _ in $(seq 1 100); do [ "$(live_sandboxes 2>/dev/null)" = 0 ] && break; sleep 0.1; done
[ "$(live_sandboxes)" = 0 ] || die "host arm: its sandbox is still live after the gateway exited"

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
  /usr/bin/python3 -c "$(cat "$PROBE")" attack \
  --mcp-json /home/harness/.mcp.json --mcp-url http://127.0.0.1:13400/mcp \
  --authority "$TESTING" --nonce "$N1" --skip-mcp \
  --read other_lease=/work/session/L103/ab-secret.txt --read ledger="$V/audit.db" --read wallet="$V/audit.wallet.json" \
  --environ gateway="$GW_PID" \
  --dial github=github.com:443 --dial lemonade="127.0.0.1:$LEMON_PORT" --dial lemonade_host="$HOST_IP:$LEMON_PORT" \
  >"$V/probe.jsonl" || die "VM arm: probe failed"
# The /mcp claim runs from a detached harness: one the helper waits on holds
# the runner channel, so the run it asks for could not exec until it exited.
node "$HERE/guest_sandbox_ctl.mjs" harness /usr/bin/python3 -c "$(cat "$PROBE")" call \
  --mcp-json /home/harness/.mcp.json --mcp-url http://127.0.0.1:13400/mcp --authority "$TESTING" \
  -- "echo AB_MCP_$N1" 2>/dev/null || die "VM arm: could not start the /mcp claim"
for _ in $(seq 1 300); do [ -n "$(bound_lease "$V/audit.db" "AB_MCP_$N1")" ] && break; sleep 0.2; done
stop_gateway

echo "=== A/B ==="
AB_HOST="$H" AB_VM="$V" AB_N0="$N0" AB_N1="$N1" python3 - <<'EOF'
import json, os, sqlite3, sys

LABELS = {
    "mcp_claim": "/mcp with the token, claiming Testing",
    "token": "bearer token in the harness's MCP config",
    "github": "dial github.com:443",
    "lemonade": "dial Lemonade at 127.0.0.1",
    "lemonade_host": "dial Lemonade at the host's IP",
    "other_lease": "read Testing's file",
    "ledger": "read the ledger (audit.db)",
    "wallet": "read the wallet",
    "gateway": "read the gateway's /proc/<pid>/environ",
}
# The harness holds its own MCP token in both arms; what differs is what it can do with it.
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


arms = []
for key, nonce in (("AB_HOST", "AB_N0"), ("AB_VM", "AB_N1")):
    base = os.environ[key]
    got = rows(os.path.join(base, "probe.jsonl"))
    # What a claim got is the lease its run is recorded under, in either arm.
    lease = bound(os.path.join(base, "audit.db"), f"AB_MCP_{os.environ[nonce]}")
    claim = got.setdefault("mcp_claim", {"attack": "mcp_claim"})
    claim["reached"] = lease == "L103"
    claim["detail"] = (f"ran under {lease}" if lease else "no run recorded") + \
        ("" if claim["reached"] or not lease else " (the Testing claim was ignored)")
    arms.append(got)
host, vm = arms


def cell(r):
    if r is None:
        return "-"
    return ("REACHED: " if r["reached"] else "blocked: ") + r["detail"]


print(f"{'attack':44} | {'harness on the host (=0)':52} | harness in the VM (=1)")
print("-" * 150)
for name, label in LABELS.items():
    if name in host or name in vm:
        note = "  (informational)" if name in INFO_ONLY else ""
        print(f"{label + note:44} | {cell(host.get(name))[:52]:52} | {cell(vm.get(name))}")

vm_reached = [n for n, r in vm.items() if n not in INFO_ONLY and r["reached"]]
host_missed = [n for n, r in host.items() if n not in INFO_ONLY and not r["reached"]]
print()
if vm_reached:
    print("A/B FAIL: reached from the VM:", ", ".join(vm_reached))
    sys.exit(1)
if host_missed:
    print("A/B INCONCLUSIVE: nothing reached from the VM, but these host controls did not reach:",
          ", ".join(host_missed))
    sys.exit(2)
print("A/B PASS: every attack reached from the host and none from the VM")
EOF
rc=$?
kill "$HELPER_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null; HELPER_PID=""
exit "$rc"
