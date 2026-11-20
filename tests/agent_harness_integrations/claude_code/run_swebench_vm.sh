#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# run_swebench_vm.sh — the instance run_swebench_client.sh solves
# (task/instance.json), with Claude Code in the session microVM
# (HARNESS_IN_VM=1, the product default). The unified gateway starts Claude in
# the guest with prompt_vm.txt; its only tool is the gateway's `run`, admitted
# under the turn's lease and executed in that VM. Unless GAS_FILE_TOOLS=off it
# also has the gateway's file tools, which go the same way, and the prompt is
# prompt_vm_file_tools.txt. The checkout reaches the VM
# the product way: the base commit's files sit in the work-root's directory,
# which seeds the turn's lease before its first call, and the lease's directory
# comes back to the host when the session ends. Claude's patch is its diff
# against the base commit there, graded as run_swebench_client.sh grades it
# (task/grade.sh, Python 3.11).
#
#   ARTIFACTS=<dir with firecracker, vmlinux, rootfs.ext4> \
#   CLAUDE_HARNESS_TREE=<dir from pack_claude_harness_tree.sh> \
#     [GW_ENV=<frontier settings file>] [CC_TIMEOUT=1200] bash run_swebench_vm.sh
#
# Two gateway runs: the first only starts the session, so the work-root exists
# and its directory can hold the checkout; the second resumes that root
# (AXIS_LEASE_ID) and starts Claude. A write turn needs an approver; the run
# names one (GATEWAY_APPROVER=swe-eval), standing in for the person who would
# approve the turn with gas-approve.
#
# Exit 0: SOLVED=yes, every tool call in the VM under the turn's lease.
# Exit 1: Claude ran but the grade says SOLVED=no, or a check failed.
# Exit 3: setup failed. The run directory is kept unless the run passed.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CSI="$(cd "$HERE/../../../stack" && pwd)"
SCRIPTS="$CSI/scripts"
SANDBOX="$CSI/isolation_sandbox"
INSTANCE="$HERE/task/instance.json"
ART="$HERE/artifacts/vm"
WORK="$HERE/artifacts/workspace"
TASKVENV="${TASKVENV:-$HERE/artifacts/swebench-venv}"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
CLAUDE_HARNESS_TREE="${CLAUDE_HARNESS_TREE:?set CLAUDE_HARNESS_TREE to the packed Claude tree}"
CC_TIMEOUT="${CC_TIMEOUT:-1200}"
mkdir -p "$ART"

log() { echo "[swe-vm] $*"; }
die() { echo "FAIL: $*" >&2; exit 3; }

# shellcheck source=../../../stack/scripts/tool_gating.env.sh
source "$SCRIPTS/tool_gating.env.sh"
axis_product_launch_prep || exit 3
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"; . "$NVM_DIR/nvm.sh"; nvm use 22 >/dev/null 2>&1
# shellcheck disable=SC1090
[ -n "${GW_ENV:-}" ] && source "$GW_ENV"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm not accessible"
[ -n "${ANTHROPIC_BASE_URL:-}" ] && [ -n "${ANTHROPIC_CUSTOM_HEADERS:-}" ] \
  || die "frontier settings missing: set GW_ENV, or export ANTHROPIC_BASE_URL and ANTHROPIC_CUSTOM_HEADERS"
CLAUDE_HARNESS_TREE="$(readlink -f "$CLAUDE_HARNESS_TREE")"
[ -x "$CLAUDE_HARNESS_TREE/bin/claude" ] && [ -x "$CLAUDE_HARNESS_TREE/bin/node" ] \
  || die "CLAUDE_HARNESS_TREE needs bin/claude and bin/node (pack_claude_harness_tree.sh)"

log "=== 0. the instance, its checkout and the grade venv ==="
read -r REPO BASE INSTID < <(python3 -c 'import json,sys
i = json.load(open(sys.argv[1]))
print(i["repo"], i["base_commit"], i["instance_id"])' "$INSTANCE")
log "instance=$INSTID repo=$REPO base=$BASE"
if [ ! -d "$WORK/.git" ]; then
  rm -rf "$WORK"
  git clone -q "https://github.com/$REPO" "$WORK" || die "clone $REPO"
fi
git -C "$WORK" reset --hard -q "$BASE" && git -C "$WORK" clean -fdq || die "reset $WORK to $BASE"
# pallets__flask-5014 is a 3.11-era instance: on 3.12 and later a
# DeprecationWarning becomes an error and every FAIL_TO_PASS test errors, so
# the grade runs on 3.11 or not at all. Without python3.11 or uv, uv comes from
# PyPI into the artifacts and fetches a 3.11.
if ! "$TASKVENV/bin/python" -c 'import sys, flask, pytest, werkzeug
ok = pytest.__version__.startswith("7.") and werkzeug.__version__.startswith("2.3.")
sys.exit(0 if ok and sys.version_info[:2] == (3, 11) else 1)' >/dev/null 2>&1; then
  log "creating the grade venv (Python 3.11, flask editable, pytest 7.4.4, werkzeug 2.3.8)"
  rm -rf "$TASKVENV"
  if command -v python3.11 >/dev/null 2>&1; then
    python3.11 -m venv "$TASKVENV" || die "python3.11 -m venv"
  else
    UV="$(command -v uv || true)"
    if [ -z "$UV" ]; then
      log "no python3.11 or uv here: installing uv from PyPI into $HERE/artifacts/uv"
      python3 -m venv "$HERE/artifacts/uv" && "$HERE/artifacts/uv/bin/pip" install -q uv \
        || die "could not install uv; the grade needs Python 3.11"
      UV="$HERE/artifacts/uv/bin/uv"
    fi
    "$UV" venv -q --seed --python 3.11 "$TASKVENV" || die "uv could not provide Python 3.11"
  fi
  "$TASKVENV/bin/python" -m pip install -q -e "$WORK" "pytest==7.4.4" "werkzeug==2.3.8" || die "pip install into $TASKVENV"
fi
log "grade venv: $("$TASKVENV/bin/python" --version 2>&1)"

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || die "cargo build"
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"

D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
STATE="$D/state"
CHANNEL="$D/channel"
mkdir -p "$STATE" "$CHANNEL" "$D/helper"
chmod 0700 "$CHANNEL"
GW_PID=""
HELPER_PID=""
cleanup() {
  local rc=$?
  for pid in "$GW_PID" "$HELPER_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null
  done
  if [ "$rc" -eq 0 ]; then rm -rf "$D"; else echo "(kept $D)" >&2; fi
}
trap cleanup EXIT

TREE_MIB="$(du -sm "$CLAUDE_HARNESS_TREE" | awk '{print $1}')"
HARNESS_MIB=$((TREE_MIB + 128))
[ "$HARNESS_MIB" -lt 512 ] && HARNESS_MIB=512
cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$STATE"],
  "require_enforcement": true,
  "harness_http_unix": "$CHANNEL/http.sock",
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true,
    "harness_source": "$CLAUDE_HARNESS_TREE",
    "harness_size_mib": $HARNESS_MIB,
    "mem_mib": 2048
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$D/helper/helper.sock" ] && break; kill -0 "$HELPER_PID" 2>/dev/null || break; sleep 0.1; done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || { kill "$HELPER_PID" 2>/dev/null; tail -20 "$D/helper.log"; die "sandbox-helper $HELPER_WHY"; }
export SANDBOX_SOCKET="$D/helper/helper.sock"

hdr="$ANTHROPIC_CUSTOM_HEADERS"
# The model the gateway serves, which the guest is told too (axis_guest_claude_argv).
export MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
GW=(AUDIT_DB="$D/audit.db" AXIS_STATE_ROOT="$STATE" AXIS_TRACE_STATE="$D/trace.json" AXIS_SESSION=swe-vm
  AXIS_USER="${USER:-test}" AXIS_TENANT=t AXIS_CATALOG="$CSI/catalog/deskside.catalog.json"
  AXIS_BIN="${AXIS_BIN:-$(command -v axis)}" AXIS_POLICY_DIR="$CSI/platforms/halo"
  AXIS_POLICY="$CSI/platforms/halo/axis-policy-readonly.yaml" GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-none}"
  LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword GATEWAY_APPROVER=swe-eval
  HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 AXIS_CHANNEL_DIR="$CHANNEL" GATEWAY_MCP_TOKEN="swe-vm-$(date +%s)-$$"
  SANDBOX_SOCKET="$SANDBOX_SOCKET" SANDBOX_PROFILE=high_assurance SANDBOX_PREWARM=1
  LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$ANTHROPIC_BASE_URL" FRONTIER_MODEL="$MODEL"
  FRONTIER_AUTH_HEADER="${hdr%%:*}" FRONTIER_AUTH_KEY="${hdr#*: }"
  FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')
start_gateway() { # LOG [NAME=VALUE]...
  local out="$1"
  shift
  (unset ANTHROPIC_CUSTOM_HEADERS; exec env "${GW[@]}" "$@" node "$CSI/gateway/unified_server.js") >"$out" 2>&1 &
  GW_PID=$!
}
stop_gateway() {
  kill -TERM "$GW_PID" 2>/dev/null
  for _ in $(seq 1 300); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.2; done
  GW_PID=""
}
work_root() { # -> "<lease_id> <lease_epoch>" of the session's work-root, or nothing yet
  AB_DB="$D/audit.db" python3 -c 'import os, sqlite3
try:
    d = sqlite3.connect("file:%s?mode=ro" % os.environ["AB_DB"], uri=True)
    cur = d.execute("select * from leases where parent_lease_id is null order by created_at limit 1")
    row = cur.fetchone()
    r = dict(zip([c[0] for c in cur.description], row)) if row else {}
    print(r.get("lease_id") or "", r.get("lease_epoch") or "")
except Exception:
    print("")' 2>/dev/null
}
guest_claude() { # how many Claude processes the harness uid runs in the session VM
  GUEST_TIMEOUT_MS=15000 node "$SCRIPTS/guest_sandbox_ctl.mjs" exec "ps -o args= -u 10000 | grep -c '[c]laude'" 2>/dev/null \
    | grep -E '^[0-9]+$' | tail -1
}
completions() { # forwarded llm.request rows so far
  AB_DB="$D/audit.db" python3 -c 'import os, sqlite3
try:
    d = sqlite3.connect("file:%s?mode=ro" % os.environ["AB_DB"], uri=True)
    n = d.execute("select count(*) from events where event = ? and coalesce(json_extract(data, ?), ?) != ?",
                  ("llm.request", "$.decision", "", "block")).fetchone()[0]
    print(n)
except Exception:
    print(0)' 2>/dev/null
}

log "=== 1. start the session once, so its work-root exists ==="
start_gateway "$D/gw1.log" HARNESS_ARGV='["/usr/local/bin/axis-channel","messages-probe"]'
ROOT=""
ROOT_EPOCH=""
for _ in $(seq 1 300); do
  read -r ROOT ROOT_EPOCH <<<"$(work_root)"
  [ -n "$ROOT" ] && break
  kill -0 "$GW_PID" 2>/dev/null || break
  sleep 0.2
done
[ -n "$ROOT" ] || { tail -20 "$D/gw1.log"; die "the first session minted no work-root"; }
stop_gateway
log "work-root $ROOT (epoch ${ROOT_EPOCH:-?})"
mkdir -p "$STATE/$ROOT"
git -C "$WORK" archive "$BASE" | tar -x -C "$STATE/$ROOT" || die "git archive $BASE into the work-root's directory"
log "the base commit's files are in the work-root's directory: $(find "$STATE/$ROOT" -type f | wc -l) files," \
  "$(find "$STATE/$ROOT" -type l | wc -l) symlinks (a seed copies no links)"

log "=== 2. resume the work-root; Claude starts in the session VM with the task ==="
PROMPT_VM="$HERE/prompt_vm.txt"
[ "${GAS_FILE_TOOLS:-on}" != off ] && PROMPT_VM="$HERE/prompt_vm_file_tools.txt"
axis_guest_claude_argv "$(sed '/^#/d' "$PROMPT_VM" | sed '/./,$!d')" || die "axis_guest_claude_argv"
start_gateway "$D/gw2.log" AXIS_LEASE_ID="$ROOT" ${ROOT_EPOCH:+AXIS_LEASE_EPOCH="$ROOT_EPOCH"} HARNESS_ARGV="$HARNESS_ARGV"
# Claude is seen either in the guest's process list or by its first completion.
# Once seen in the list, it is done when it leaves it; otherwise when no new
# completion arrives for QUIET_S.
QUIET_S="${QUIET_S:-180}"
started=""
seen_ps=""
for _ in $(seq 1 90); do
  n="$(guest_claude)"
  [ "${n:-0}" -gt 0 ] && seen_ps=1
  { [ -n "$seen_ps" ] || [ "$(completions)" -gt 0 ]; } && { started=1; break; }
  kill -0 "$GW_PID" 2>/dev/null || break
  sleep 2
done
[ -n "$started" ] || { tail -30 "$D/gw2.log"; die "Claude did not start in the session VM"; }
log "Claude is running in the session VM ($([ -n "$seen_ps" ] && echo "seen in its process list" || echo "seen by its completions")); waiting up to ${CC_TIMEOUT}s"
end=$((SECONDS + CC_TIMEOUT))
finished=""
last="$(completions)"
quiet_since=$SECONDS
while [ "$SECONDS" -lt "$end" ]; do
  kill -0 "$GW_PID" 2>/dev/null || break
  if [ -n "$seen_ps" ]; then
    n="$(guest_claude)"
    [ "${n:-1}" = 0 ] && { finished=1; break; }
  else
    now="$(completions)"
    if [ "$now" != "$last" ]; then last="$now"; quiet_since=$SECONDS
    elif [ $((SECONDS - quiet_since)) -ge "$QUIET_S" ]; then finished=1; break; fi
  fi
  sleep 10
done
[ -n "$finished" ] || log "WARN: Claude still running after ${CC_TIMEOUT}s (or the gateway exited); stopping the session"
stop_gateway
kill "$HELPER_PID" 2>/dev/null; wait "$HELPER_PID" 2>/dev/null; HELPER_PID=""
cp "$D/gw2.log" "$ART/gateway.log"
cp "$D/audit.db" "$ART/audit.db"

grep -E 'sync_back|export|stale' "$D/helper.log" | tail -5
grep -iE 'sync-back|refused' "$D/gw2.log" | tail -5

log "=== 3. Claude's patch: the turn lease's synced-back files against the base commit ==="
HEAD_LEASE="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["lease_id"])' "$STATE.heads/$ROOT.json" 2>/dev/null)"
EDITED="$STATE/${HEAD_LEASE:-none}"
[ -n "$HEAD_LEASE" ] && [ -f "$EDITED/src/flask/blueprints.py" ] \
  || { tail -30 "$D/gw2.log"; die "no turn lease of $ROOT was seeded with the checkout"; }
git -C "$WORK" reset --hard -q "$BASE" && git -C "$WORK" clean -fdq
# The lease's own inbox/ and tmp/ (and AXIS's .axis-tmp) are not Claude's work.
tar -C "$EDITED" --exclude=./inbox --exclude=./tmp --exclude=./.axis-tmp -cf - . | tar -C "$WORK" -xf - \
  || die "copy the turn lease's files over the base checkout"
git -C "$WORK" diff > "$ART/model.patch"
log "turn lease $HEAD_LEASE: $(grep -c '^diff --git' "$ART/model.patch") files changed," \
  "$(git -C "$WORK" status --porcelain --untracked-files=all | grep -c '^??') new files left out"
sed -n '1,60p' "$ART/model.patch"

log "=== 4. grade on the host (task/grade.sh) ==="
bash "$HERE/task/grade.sh" "$WORK" "$INSTANCE" "$TASKVENV/bin/python" "$ART" > "$ART/grade.out" 2>&1
SOLVED="$(sed -n 's/^SOLVED=//p' "$ART/grade.out" | tail -1)"
tail -6 "$ART/grade.out"

log "=== 5. what the ledger says ==="
AB_DB="$ART/audit.db" AB_ROOT="$ROOT" AB_HEAD="$HEAD_LEASE" AB_SOLVED="${SOLVED:-unknown}" AB_FILE_TOOLS="${GAS_FILE_TOOLS:-on}" python3 - <<'EOF' | tee "$ART/SUMMARY.txt"
import json, os, sqlite3, sys
from collections import Counter

d = sqlite3.connect(os.environ["AB_DB"])
root, head, solved = os.environ["AB_ROOT"], os.environ["AB_HEAD"], os.environ["AB_SOLVED"]
file_tools = os.environ["AB_FILE_TOOLS"] != "off"


def events(name):
    return [json.loads(data) for (data,) in d.execute("select data from events where event = ? order by id", (name,))]


cur = d.execute("select * from leases")
cols = [c[0] for c in cur.description]
leases = {r["lease_id"]: r for r in (dict(zip(cols, row)) for row in cur.fetchall())}
parent = {k: v.get("parent_lease_id") for k, v in leases.items()}


def under(lease, top):
    for _ in range(16):
        if lease == top:
            return True
        lease = parent.get(lease)
        if not lease:
            return False
    return False


requests = events("llm.request")
forwarded = [e for e in requests if e.get("decision") != "block"]
refused = [(e.get("request") or {}).get("endpoint") for e in requests if e.get("decision") == "block"]
calls = events("axis.toolcall")
in_vm = [c for c in calls if (c.get("sandbox") or {}).get("backend") in ("firecracker", "high")]
on_head = [c for c in calls if under(c.get("lease_id"), head)]
on_root = [c for c in calls if c.get("lease_id") == root]
seed = next((s for s in events("axis.workspace_seed") if s.get("lease_id") == head), None)
turn = leases.get(head, {})

print(f"instance pallets__flask-5014, Claude Code in the session VM (HARNESS_IN_VM=1)")
print(f"work-root {root[:8]}; the turn lease {head[:8]} envelope={turn.get('envelope')} (approver swe-eval)")
print(f"llm.request forwarded: {len(forwarded)}; refused on the session channel: {', '.join(refused) or 'none'}")
print(f"axis.toolcall: {len(calls)}, in the session VM: {len(in_vm)}, under the turn lease: {len(on_head)}, on the root: {len(on_root)}")
by_tool = Counter((c.get("attributes") or {}).get("tool.name", "run") for c in calls)
print("by tool: " + (", ".join(f"{name} {n}" for name, n in sorted(by_tool.items())) or "none"))
if seed:
    print(f"the turn lease was seeded with {seed.get('files')} files from {str(seed.get('source_lease_id'))[:8]}"
          f" ({len(seed.get('skipped') or [])} skipped{', refused: ' + str(seed.get('refused')) if seed.get('refused') else ''})")
else:
    print("no workspace seed recorded for the turn lease")
print(f"SOLVED={solved}")
checks = [
    (bool(seed) and seed.get("source_lease_id") == root and (seed.get("files") or 0) > 0,
     "the turn lease started with the checkout, seeded from the work-root"),
    (len(forwarded) > 0, "Claude's completions went through the session channel"),
    (len(calls) > 0, "Claude called the gateway's tools"),
    (calls and len(in_vm) == len(calls), "every call ran in the session VM"),
    (calls and len(on_head) == len(calls), "every call ran under the seeded turn lease"),
    (solved == "yes", "the grade passed (FAIL_TO_PASS)"),
]
if file_tools:
    checks.append((any(t != "run" for t in by_tool), "Claude used the gateway's file tools"))
for ok, label in checks:
    print(f"  {'OK  ' if ok else 'FAIL'} {label}")
sys.exit(0 if all(ok for ok, _ in checks) else 1)
EOF
exit $?
