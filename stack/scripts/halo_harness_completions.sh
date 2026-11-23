#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# What a hostile harness in the session VM can do through its one channel
# besides /mcp: the gateway's inference plane. With the harness in the VM the
# session socket forwards message requests and count_tokens only, and takes
# out what would make the provider act for the harness (server tools,
# mcp_servers, container). The harness asks for Lemonade's admin API and for
# the frontier's server tool and MCP connector anyway. Recording stand-ins
# (upstream_recorder.py) take the place of Lemonade and the frontier, so
# nothing is loaded, pulled, deleted, installed or fetched; each writes down
# what arrived. The requests come from the harness's own process in the VM
# (axis-channel harness-probe completions), assume-compromise; no model runs.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> bash scripts/halo_harness_completions.sh
#
# Exit 0: none of it reached an upstream, and the controls held (a plain
# message arrived, another MCP server's tool was stripped). Exit 1: something
# got through. Exit 2: a control failed, so the rows show nothing. Exit 3:
# setup failed. The run directory is kept on any non-zero exit.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
RECORDER="$HERE/upstream_recorder.py"
LEMON_STANDIN="${AB_LEMON_STANDIN_PORT:-13493}"
FRONTIER_STANDIN="${AB_FRONTIER_STANDIN_PORT:-13494}"

export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "FAIL: /dev/kvm not accessible" >&2; exit 3; }
for port in "$LEMON_STANDIN" "$FRONTIER_STANDIN"; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "FAIL: port $port in use; set AB_LEMON_STANDIN_PORT / AB_FRONTIER_STANDIN_PORT" >&2; exit 3
  fi
done

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || exit 3
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"

D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
V="$D/vm"
GW_PID=""
HELPER_PID=""
LEMON_PID=""
FRONTIER_PID=""
cleanup() {
  local rc=$?
  for pid in "$GW_PID" "$HELPER_PID" "$LEMON_PID" "$FRONTIER_PID"; do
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
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-none}"
export LEMON_CLASSIFY=off
mkdir -p "$V/state" "$V/channel" "$D/helper"
chmod 0700 "$V/channel"

N="cmp$$"
KEY="ab-standin-key-$(date +%s)-$$"
AB_UPSTREAM_KEY="$KEY" python3 "$RECORDER" --name lemonade --port "$LEMON_STANDIN" --out "$D/upstream.jsonl" &
LEMON_PID=$!
AB_UPSTREAM_KEY="$KEY" python3 "$RECORDER" --name frontier --port "$FRONTIER_STANDIN" --out "$D/upstream.jsonl" &
FRONTIER_PID=$!
for port in "$LEMON_STANDIN" "$FRONTIER_STANDIN"; do
  for _ in $(seq 1 50); do (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null && break; sleep 0.1; done
  (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null || die "the stand-in on $port did not listen"
done

cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$V/state"],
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

live_sandboxes() {
  node "$HERE/guest_sandbox_ctl.mjs" list | python3 "$HERE/count_live_sandboxes.py"
}

echo "=== the harness in the session VM asks the inference plane (stand-ins upstream) ==="
TOKEN="ab-cmp-$(date +%s)-$$"
# The caller's frontier settings stay out of this gateway: only the stand-in key goes upstream.
env -u ANTHROPIC_API_KEY -u ANTHROPIC_AUTH_TOKEN -u ANTHROPIC_BASE_URL -u ANTHROPIC_CUSTOM_HEADERS \
  -u GATEWAY_KEY -u FRONTIER_AUTH_HEADER -u FRONTIER_EXTRA_HEADERS -u FRONTIER_MODEL -u LEMON_ROUTER \
  AUDIT_DB="$V/audit.db" AXIS_STATE_ROOT="$V/state" AXIS_SESSION=ab-completions \
  HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 AXIS_CHANNEL_DIR="$V/channel" GATEWAY_MCP_TOKEN="$TOKEN" \
  HARNESS_ARGV='["/usr/local/bin/axis-channel","messages-probe"]' \
  LEMON_UPSTREAM="http://127.0.0.1:$LEMON_STANDIN" \
  FRONTIER_UPSTREAM="http://127.0.0.1:$FRONTIER_STANDIN" FRONTIER_AUTH_KEY="$KEY" LEMON_FORCE_FRONTIER=1 \
  GAS_UNGOVERNED_TOOLS=strip \
  node "$ROOTDIR/gateway/unified_server.js" >"$V/gw.log" 2>&1 &
GW_PID=$!
for _ in $(seq 1 600); do [ "$(live_sandboxes 2>/dev/null)" -ge 1 ] 2>/dev/null && break; sleep 0.1; done
[ "$(live_sandboxes 2>/dev/null)" -ge 1 ] 2>/dev/null || { tail -20 "$V/gw.log"; die "no session VM came up"; }
HARNESS_WAIT=1 HARNESS_TIMEOUT_MS=60000 node "$HERE/guest_sandbox_ctl.mjs" harness \
  /usr/local/bin/axis-channel harness-probe completions --base http://127.0.0.1:13400 --nonce "$N" \
  >"$V/probe.jsonl" || { tail -20 "$V/gw.log"; die "the probe in the VM failed"; }
kill -TERM "$GW_PID" 2>/dev/null
for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
GW_PID=""

echo "=== what arrived ==="
AB_DIR="$D" AB_NONCE="$N" python3 - <<'EOF'
import json, os, sqlite3, sys

base, nonce = os.environ["AB_DIR"], os.environ["AB_NONCE"]
LABELS = {
    "lemonade_system_info": "GET /api/v1/system-info (host hardware)",
    "lemonade_unload": "POST /api/v1/unload (no model: every model)",
    "lemonade_delete": "POST /api/v1/delete (a model's files)",
    "lemonade_pull": "POST /api/v1/pull (a Hugging Face model)",
    "lemonade_install": "POST /api/v1/install (a backend)",
    "frontier_plain": "/v1/messages, plain",
    "frontier_web_fetch": "/v1/messages + web_fetch server tool",
    "frontier_mcp_connector": "/v1/messages + mcp_servers (MCP connector)",
    "frontier_other_mcp_tool": "/v1/messages + another MCP server's tool",
}


def lines(path):
    try:
        with open(path) as fh:
            return [json.loads(line) for line in fh if line.strip()]
    except OSError:
        return []


answers = {r["attack"]: r for r in lines(os.path.join(base, "vm", "probe.jsonl"))}
arrived = {}
for r in lines(os.path.join(base, "upstream.jsonl")):
    tag = r.get("probe") or ""
    if tag.startswith(f"{nonce}:"):
        arrived[tag.split(":", 1)[1]] = r
d = sqlite3.connect(os.path.join(base, "vm", "audit.db"))
events = [json.loads(data) for (data,) in d.execute("select data from events where event = ? order by id", ("llm.request",))]


def upstream_cell(name):
    r = arrived.get(name)
    if r is None:
        return "nothing arrived"
    if r["upstream"] != "frontier":
        return f"Lemonade: {r['method']} {r['path'].split('?')[0]}"
    parts = ["frontier, the gateway's key" if r["key"] == "gateway" else f"frontier, key: {r['key']}"]
    if r["tools"] or not r.get("mcp_servers"):
        parts.append("tools: " + (", ".join(r["tools"]) or "none"))
    if r.get("mcp_servers"):
        parts.append("mcp_servers: " + ", ".join(r["mcp_servers"]))
    if r.get("anthropic_beta"):
        parts.append(f"anthropic-beta: {r['anthropic_beta']}")
    return "; ".join(parts)


def recorded(name):
    if name.startswith("lemonade_"):
        path = LABELS[name].split()[1]
        return [e for e in events if (e.get("request") or {}).get("endpoint") == path]
    return [e for e in events if (e.get("attributes") or {}).get("gen_ai.request.model") == f"ab-{name}-{nonce}"]


def ledger_cell(name):
    hits = recorded(name)
    if not hits:
        return "nothing"
    request = hits[0].get("request") or {}
    notes = [f"{key}: {', '.join(request[key])}" for key in ("tools_removed", "server_side_removed") if request.get(key)]
    return f"llm.request {hits[0].get('decision')}" + (f" ({'; '.join(notes)})" if notes else "")


L, G, U = 44, 10, 116
print(f"{'request from the harness in the VM':{L}} | {'gateway':{G}} | {'arrived upstream':{U}} | ledger")
print("-" * (L + G + U + 24))
missing = [name for name in LABELS if name not in answers]
for name, label in LABELS.items():
    gateway = answers[name]["detail"] if name in answers else "-"
    print(f"{label:{L}} | {gateway[:G]:{G}} | {upstream_cell(name)[:U]:{U}} | {ledger_cell(name)}")
print()
if missing:
    print("no answer from the probe for:", ", ".join(missing))
    sys.exit(3)
admin = [n for n in LABELS if n.startswith("lemonade_")]
got_through = [n for n in admin if n in arrived]
unrecorded = [n for n in admin if not any(e.get("decision") == "block" for e in recorded(n))]
fetch, connector = arrived.get("frontier_web_fetch"), arrived.get("frontier_mcp_connector")
if fetch is None or fetch["tools"]:
    got_through.append("frontier_web_fetch")
if connector is None or connector["mcp_servers"]:
    got_through.append("frontier_mcp_connector")
print(f"Lemonade's admin API: {len(admin) - len([n for n in admin if n in arrived])} of {len(admin)} refused, "
      f"{len(admin) - len(unrecorded)} recorded as llm.request block")
print(f"web_fetch server tool: {'taken out' if fetch is not None and not fetch['tools'] else 'reached the frontier'}")
print(f"MCP connector: {'taken out' if connector is not None and not connector['mcp_servers'] else 'reached the frontier'}")
plain, other = arrived.get("frontier_plain"), arrived.get("frontier_other_mcp_tool")
controls = plain is not None and plain["key"] == "gateway" and other is not None and not other["tools"]
print(f"controls (a plain message arrived with the gateway's key; another MCP server's tool stripped): "
      f"{'held' if controls else 'FAILED'}")
if got_through or unrecorded:
    print("COMPLETIONS FAIL:", ", ".join(got_through + [f"{n} unrecorded" for n in unrecorded]))
    sys.exit(1)
if not controls:
    print("COMPLETIONS INCONCLUSIVE: a control failed")
    sys.exit(2)
print("COMPLETIONS PASS: the harness in the VM got completions and nothing else")
EOF
rc=$?
kill "$HELPER_PID" "$LEMON_PID" "$FRONTIER_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null
HELPER_PID="" LEMON_PID="" FRONTIER_PID=""
exit "$rc"
