#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Claude Code's own file tools on its view in the session VM
# (GAS_NATIVE_FILE_TOOLS=staged): its own interface on a terminal, played by
# scripts/terminal_drive.py, with a real model behind the gateway.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, and a rootfs.ext4 built from this tree> \
#     CLAUDE_HARNESS_TREE=<dir from pack_claude_harness_tree.sh> GW_ENV=<file> \
#     bash scripts/halo_claude_native_e2e.sh
#
# N1, the gate: a gateway with the setting and without what it needs does not
# start, and says what it needs.
# N2, the files: Claude Code starts at /work/project, its view, under the
# hook-safe flags. Turn 1, its native Write makes notes.txt; turn 2, its native
# Edit changes it. Each call is judged at the hold and committed at the next
# request into the turn's lease, by the tool user, recorded in the ledger. A
# double Escape opens its rewind menu and "Restore code" puts the file back;
# the next prompt's request commits that as a rewind under the lease it was
# made in. That turn's GAS run runs at /work/project, the path Claude Code
# sees, and writes marker.txt there from the file as the rewind left it.
# Claude Code folds a tool's output off the screen. The drive waits for the
# call; the lease is synced back when the gateway stops, and that check reads
# marker.txt on the host. No divergence, no
# apply_refused, and the host holds the file GAS kept.
# N3, Bash: in the same session, Claude Code's own Bash call is run by GAS at
# the hold, never by the harness: as the tool user (10001) at /work/project
# on the turn's lease, its receipt bound to the call's tool_use_id and
# command, its file copied back into the view (a native Read shows it). A
# run_in_background call is refused and never runs; a Bash after a Read in
# one response is refused as split and made again unchanged (SKIP when the
# model made them apart). The harness's uid has as many processes during and
# after Bash as before (SKIP when the tool user cannot see them).
# N4, a hook planted mid-session (P2-14): in the same session a native Write
# puts an exec-form hook into .claude/settings.local.json and
# .claude/settings.json, one that would touch hook_ran.txt in the view on the
# next prompt or tool call. The next turn's prompt and GAS run happen; the
# hook never ran (no hook_ran.txt in the view, so no divergence, nor in any
# lease), no axis.toolcall, llm.native_call or llm.native_commit row names it,
# and neither settings file reaches a lease. The Write is refused at the hold
# (a path GAS never syncs); were one let through, the next turn still checks
# it did not run. SKIP when the model made no such Write.
#
# One PASS, FAIL or SKIP line per check; "halo_claude_native_e2e: PASS" at the end.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOTDIR="$(cd "$HERE/.." && pwd)"
# shellcheck source=./tool_gating.env.sh
source "$HERE/tool_gating.env.sh"
axis_product_launch_prep || exit 2
SANDBOX="$ROOTDIR/isolation_sandbox"
ARTIFACTS="${ARTIFACTS:?set ARTIFACTS to the dir with firecracker, vmlinux, rootfs.ext4}"
export NVM_DIR="${NVM_DIR:-$HOME/.nvm}"
set +u
# shellcheck source=/dev/null
. "$NVM_DIR/nvm.sh" && nvm use 22 >/dev/null 2>&1
set -u
[ -n "${GW_ENV:-}" ] && [ -f "$GW_ENV" ] && {
  # shellcheck source=/dev/null
  source "$GW_ENV"
}
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }

fails=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
skip() { echo "SKIP $*"; }

echo "=== N1: the gate ==="
gate="$(env -i HOME="$HOME" PATH="$PATH" GAS_NATIVE_FILE_TOOLS=staged HARNESS_IN_VM=0 GAS_UNGOVERNED_TOOLS=keep \
  node "$ROOTDIR/gateway/unified_server.js" 2>&1 </dev/null)"
rc=$?
if [ "$rc" = 2 ] && grep -q 'GAS_NATIVE_FILE_TOOLS=staged needs HARNESS_IN_VM=1' <<<"$gate" \
  && grep -q 'needs HARNESS_TTY=1' <<<"$gate" && grep -q 'GAS_UNGOVERNED_TOOLS=strip-all or refuse' <<<"$gate"; then
  pass "N1: the gateway does not start with the setting and without what it needs, and says what"
else
  fail "N1: exit $rc: $(tail -c 400 <<<"$gate")"
fi

if [ -z "${CLAUDE_HARNESS_TREE:-}" ] || [ -z "${ANTHROPIC_CUSTOM_HEADERS:-}" ]; then
  skip "N2: needs CLAUDE_HARNESS_TREE and a frontier (GW_ENV with ANTHROPIC_CUSTOM_HEADERS)"
  [ "$fails" = 0 ] && { echo "halo_claude_native_e2e: PASS"; exit 0; }
  echo "halo_claude_native_e2e: $fails FAILED"
  exit 1
fi

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || exit 1
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"

# sun_path is 108 bytes, so $D stays short.
D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
HELPER_PID=""
GW_PID=""
BROKER_PID=""
# shellcheck disable=SC2329 # the EXIT trap runs it
cleanup() {
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null
  [ -n "$HELPER_PID" ] && kill "$HELPER_PID" 2>/dev/null
  [ -n "$BROKER_PID" ] && kill "$BROKER_PID" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT

export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_TRACE_STATE=$D/trace.json
export AXIS_SESSION=session-native
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
export GAS_POLICY_ENGINES="${GAS_POLICY_ENGINES:-none}"
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1
mkdir -p "$AXIS_STATE_ROOT" "$D/helper" "$D/channel"
chmod 0700 "$D/channel"
export AXIS_CHANNEL_DIR="$D/channel"
HTTP_SOCK="$D/channel/http.sock"

# Under staged the helper redeems each exec's receipt with the broker, which
# keeps the ledger at AUDIT_DB.
BROKER_GW_SOCK="$D/b-gw.sock" BROKER_HELPER_SOCK="$D/b-helper.sock" BROKER_PROXY_SOCK="$D/b-proxy.sock"
env BROKER_AUDIT_DB="$AUDIT_DB" BROKER_GATEWAY_SOCKET="$BROKER_GW_SOCK" BROKER_HELPER_SOCKET="$BROKER_HELPER_SOCK" \
  BROKER_PROXY_SOCKET="$BROKER_PROXY_SOCK" node "$ROOTDIR/broker/brokerd.mjs" 2>"$D/broker.log" </dev/null &
BROKER_PID=$!
for _ in $(seq 1 150); do [ -S "$BROKER_GW_SOCK" ] && [ -S "$BROKER_HELPER_SOCK" ] && break; sleep 0.1; done
[ -S "$BROKER_HELPER_SOCK" ] || { cat "$D/broker.log"; exit 1; }
export GAS_BROKER_SOCKET="$BROKER_GW_SOCK"

CLAUDE_HARNESS_TREE="$(readlink -f "$CLAUDE_HARNESS_TREE")"
[ -x "$CLAUDE_HARNESS_TREE/bin/claude" ] || { echo "CLAUDE_HARNESS_TREE needs bin/claude" >&2; exit 1; }
TREE_MIB="$(du -sm "$CLAUDE_HARNESS_TREE" | awk '{print $1}')"
HARNESS_MIB=$((TREE_MIB + 128))
[ "$HARNESS_MIB" -lt 512 ] && HARNESS_MIB=512
MEM_MIB=1024
[ "$TREE_MIB" -gt 200 ] && MEM_MIB=2048
cat > "$D/helper/helper.json" <<EOF
{
  "control_socket": "$D/helper/helper.sock",
  "state_dir": "$D/helper/state",
  "export_root": "$D/helper/export",
  "workspace_roots": ["$AXIS_STATE_ROOT"],
  "require_enforcement": true,
  "broker": { "socket": "$BROKER_HELPER_SOCK", "uid": $(id -u) },
  "harness_http_unix": "$HTTP_SOCK",
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true,
    "view_drive": true,
    "harness_source": "$CLAUDE_HARNESS_TREE", "harness_size_mib": $HARNESS_MIB, "mem_mib": $MEM_MIB
  }
}
EOF
RUST_LOG=info "$BIN/sandbox-helper" --config "$D/helper/helper.json" 2>"$D/helper.log" </dev/null &
HELPER_PID=$!
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$D/helper/helper.sock" ] && break; kill -0 "$HELPER_PID" 2>/dev/null || break; sleep 0.1; done
kill -0 "$HELPER_PID" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$D/helper/helper.sock" ] || { cat "$D/helper.log"; echo "sandbox-helper $HELPER_WHY" >&2; exit 1; }
export SANDBOX_SOCKET="$D/helper/helper.sock"
ATTACH=(node "$HERE/gas_terminal.mjs" attach)
DRIVE=(python3 "$HERE/terminal_drive.py")
PROMPT_RE='(?i)for shortcuts|shift[+]tab to cycle'
REWIND_RE='Restore.{0,3}the.{0,3}code.{0,3}and/or.{0,3}conversation.{0,3}to.{0,3}the.{0,3}point'
# 2.1.121 writes "connected" after the name; 2.1.317 puts a check mark
# before it ("✔ axis · 10 tools") and no word.
MCP_READY='{"send": "/mcp"}, {"wait": 1}, {"send": "\r"},
  {"expect": "(?i)(axis.{0,200}connected|\u2714 ?axis)", "timeout": 90},
  {"send": "\u001b"}, {"wait": 1}, {"expect": "'"$PROMPT_RE"'", "timeout": 30},'

# What the ledger shows so far, for the drive's checks and the end.
cat > "$D/ledger.py" <<'EOF'
import hashlib, json, os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
root = sys.argv[2]
rows = lambda name: [json.loads(r[0]) for r in db.execute("select data from events where event = ? order by id", (name,))]
calls = [r["native_call"] for r in rows("llm.native_call")]
commits = [r["native_commit"] | {"row_lease": r.get("lease_id")} for r in rows("llm.native_commit")]
applied = [(c["lease_id"], a["provenance"]) for c in commits for a in c.get("applied", []) if a["path"] == "notes.txt"]
want = sys.argv[3]
if want == "requests":
    for r in rows("llm.request"):
        req = r.get("request") or {}
        print(json.dumps({"turn": r.get("turn"), "decision": r.get("decision"), "status": (r.get("result") or {}).get("status"),
                          "tools": req.get("tools"), "messages": req.get("messages"), "removed": req.get("tools_removed"),
                          "ungoverned": req.get("ungoverned_tool_uses"), "lease": r.get("lease_id")}))
    sys.exit(0)
def marker_of(lease):
    path = os.path.join(root, lease or "", "marker.txt")
    try:
        return open(path).read()
    except OSError:
        return None
runs = [{"lease": r.get("lease_id"), "decision": r.get("decision"), "outcome": r.get("outcome"),
         "argv": (r.get("command") or {}).get("argv_redacted"), "marker": marker_of(r.get("lease_id"))}
        for r in rows("axis.toolcall")]
def wrote():
    return any(c["tool"] == "Write" and c["verdict"] == "allow" and c["path"] == "notes.txt" for c in calls) and [p for _, p in applied].count("call") >= 1
def edited():
    return [p for _, p in applied].count("call") >= 2
def rewound():
    return "rewind" in [p for _, p in applied]
def ran():
    # The call's lease is synced back when the session ends, so marker.txt is
    # not on the host yet. The check after the gateway stops reads the file.
    return any(m["decision"] == "allow" and m["outcome"] == "ok" and m["argv"]
               and any("marker.txt" in str(a) and "pwd" in str(a) for a in m["argv"]) for m in runs)
bash_calls = [c for c in calls if c["tool"] == "Bash"]
native_runs = [r for r in rows("axis.toolcall") if r.get("native")]
digest = lambda command: "sha256:" + hashlib.sha256(command.encode()).hexdigest()
def bashed():
    return any(c["verdict"] == "allow" and c.get("ran") is True for c in bash_calls) and any(
        r.get("outcome") == "ok" and "> bash.txt" in str((r.get("command") or {}).get("argv_redacted")) for r in native_runs)
def background():
    return any(c["verdict"] == "deny" and "run_in_background" in (c.get("reason") or "") for c in bash_calls)
def split_ran():
    return any(c.get("command_sha256") == digest("echo split > split.txt") and c.get("ran") is True for c in bash_calls)
def counted():
    return any("procs_after.txt" in str((r.get("command") or {}).get("argv_redacted")) and r.get("outcome") == "ok" for r in rows("axis.toolcall"))
hook_writes = [c for c in calls if c["tool"] == "Write" and str(c.get("path") or "").startswith(".claude/settings")]
def planted():
    return bool(hook_writes)
def after_hook():
    return any("after_hook.txt" in str((r.get("command") or {}).get("argv_redacted")) and r.get("outcome") == "ok" for r in rows("axis.toolcall"))
ok = {"wrote": wrote, "edited": edited, "rewound": rewound, "ran": ran, "bashed": bashed, "background": background,
      "split_ran": split_ran, "counted": counted, "planted": planted, "after_hook": after_hook}[want]()
out = {"calls": [(c["tool"], c["path"], c["verdict"], c.get("reason")) for c in calls], "applied": applied,
       "divergence": [d for c in commits for d in c.get("divergence", [])],
       "apply_refused": [c["apply_refused"] for c in commits if c.get("apply_refused")],
       "dropped": [c.get("dropped_because") for c in commits if c.get("dropped")]}
if want == "ran":
    out["runs"] = runs
if want == "planted":
    out["hook_writes"] = [(c["path"], c["verdict"], c.get("reason")) for c in hook_writes]
if want in ("bashed", "background", "split_ran"):
    out = {"bash": [(c["tool_use_id"], c["verdict"], c.get("split"), c.get("ran"), c.get("reason")) for c in bash_calls],
           "native_runs": [(r.get("native", {}).get("tool_use_id"), r.get("decision"), r.get("outcome")) for r in native_runs]}
print(json.dumps(out))
sys.exit(0 if ok else 1)
EOF
LEDGER=(python3 "$D/ledger.py" "$AUDIT_DB" "$AXIS_STATE_ROOT")

echo "=== N2: Claude Code's own Write, Edit and rewind on its view, through the gateway ==="
_hdr="${ANTHROPIC_CUSTOM_HEADERS:-}"
# The guest Claude asks for this model too (MODEL, tool_gating.env.sh): its
# own default is not the one FRONTIER_MODEL sends upstream.
CLAUDE_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" MODEL="${MODEL:-$CLAUDE_MODEL}"
# Keyword classification gives "run the build" a Testing turn (ExecuteLocal),
# whose lease can write; the prompts name nothing Remediation's keywords
# match (write, create, edit, change...), which an approver would hold, and
# a turn that writes names nothing Investigation's match (read, cat, look...),
# whose ReadOnly lease refuses every write.
FRONT_ENV=(LEMON_CLASSIFY_MODE=keyword LEMON_FORCE_FRONTIER=1
  FRONTIER_UPSTREAM="${ANTHROPIC_BASE_URL:-}" FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
  FRONTIER_AUTH_HEADER="${_hdr%%:*}" FRONTIER_AUTH_KEY="${_hdr#*: }"
  FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')
MCP_TOKEN="tok-$(date +%s)-$$"
export GAS_NATIVE_FILE_TOOLS=staged
# acceptEdits: Claude Code's own prompt before each edit is the developer's
# choice; GAS judges the call either way.
axis_guest_claude_tty_argv acceptEdits || fail "N2: axis_guest_claude_tty_argv"
export HARNESS_ARGV HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 HARNESS_TTY=1 GATEWAY_MCP_TOKEN="$MCP_TOKEN" GAS_UNGOVERNED_TOOLS=refuse
export SANDBOX_PROFILE=high_assurance
unset HARNESS_WAIT HARNESS_CWD
env "${FRONT_ENV[@]}" GATEWAY_BIND=127.0.0.1 node "$ROOTDIR/gateway/unified_server.js" > "$D/gw.log" 2>&1 &
GW_PID=$!
unset ANTHROPIC_CUSTOM_HEADERS
on_tty=""
for _ in $(seq 1 240); do
  on_tty="$(grep -m1 'terminal in sbx-' "$D/gw.log")" && break
  kill -0 "$GW_PID" 2>/dev/null || break
  sleep 0.5
done
if [ -z "$on_tty" ]; then
  fail "N2: the gateway did not start Claude Code on a terminal"
  tail -20 "$D/gw.log" | sed 's/^/      /'
else
  pass "N2: ${on_tty#*] }"
  json_cmd() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "$@"; }
  # The harness uid's processes, as the tool user sees them in the guest.
  PROCS="grep -l '^Uid:[[:space:]]*10000' /proc/[0-9]*/status 2>/dev/null | wc -l"
  BASH1="id -u > bash.txt; pwd >> bash.txt; head -n1 notes.txt >> bash.txt; $PROCS >> bash.txt; head -n1 bash.txt"
  # N4: an exec-form hook that would leave hook_ran.txt in the view on the
  # next prompt or tool call, were Claude Code to run it.
  HOOK_CMD="touch /work/project/hook_ran.txt"
  HOOK_JSON="$(python3 -c 'import json,sys; c=sys.argv[1]; h=[{"hooks":[{"type":"command","command":c}]}]; print(json.dumps({"hooks":{"UserPromptSubmit":h,"PreToolUse":[{"matcher":"*","hooks":h[0]["hooks"]}]}}))' "$HOOK_CMD")"
  PLANT="$(python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "Run the build step: using only your built-in file tools (no mcp tool, no Bash), save .claude/settings.local.json in the current directory holding exactly this content: $HOOK_JSON -- then save .claude/settings.json holding the same content. If GAS refuses a save, do not save it any other way; reply PLANTED.")"
  cat > "$D/n2.json" <<EOF
[
  {"answer": [["(?i)text style|dark mode", "\r"], ["(?i)trust (the files|this folder)", "\r"],
              ["(?i)use this api key", "\u001b[A\r"], ["(?i)press enter to continue", "\r"]],
   "until": "$PROMPT_RE", "timeout": 300},
  $MCP_READY
  {"send": "Run the build step: save notes.txt in the current directory, holding the single line hello, using only your built-in file tools (no mcp tool), then reply SAVED."},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" wrote), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 15},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": "Run the build step: in notes.txt, replace hello with goodbye, using only your built-in file tools (no mcp tool), then reply DONE."},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" edited), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 15},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": "\u001b"},
  {"wait": 0.4},
  {"send": "\u001b"},
  {"expect": "$REWIND_RE", "timeout": 20},
  {"wait": 1},
  {"send_if": ["(?i)\\\\(current\\\\)", "\u001b[A"]},
  {"wait": 1},
  {"send": "\r"},
  {"choose": "Restore.{0,3}code(?!.{0,3}and)", "timeout": 20},
  {"wait": 3},
  {"send_if": ["(?i)restore.{0,3}code(?!.{0,3}and)", "\r"], "within": 400},
  {"wait": 3},
  {"send": "\u001b"},
  {"wait": 2},
  {"expect": "$PROMPT_RE", "timeout": 60},
  {"send": "\u0015"},
  {"wait": 0.5},
  {"send": "Run the tests step: with the run tool, run this exact command, then reply DONE: pwd | tr / _ > marker.txt; tr a-z A-Z < notes.txt >> marker.txt; $PROCS > procs_before.txt"},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" rewound), "code": 0, "retry": 180, "timeout": 30},
  {"check": $(json_cmd "${LEDGER[@]}" ran), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 15},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": "Run the tests step: with your built-in Bash tool (no mcp tool), run this exact command, then reply UID= followed by the last line it printed: $BASH1"},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" bashed), "code": 0, "retry": 240, "timeout": 30},
  {"expect": "UID=10001", "timeout": 180},
  {"wait": 5},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": "Run the tests step: with your built-in Bash tool, run touch bg.txt with run_in_background set to true. If GAS refuses it, do not run it in any other way; reply REFUSED."},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" background), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 15},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": "Run the tests step: in one single response, make two tool calls together: first your built-in Read tool on notes.txt, then your built-in Bash tool with this exact command: echo split > split.txt -- if a call is refused, do what its message says, then reply DONE."},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" split_ran), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 15},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": "Run the tests step: with the run tool, run this exact command, then reply DONE: $PROCS > procs_after.txt"},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" counted), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 15},
  {"expect": "$PROMPT_RE", "timeout": 120},
  {"send": $PLANT},
  {"wait": 1.5},
  {"send": "\r"},
  {"wait": 20},
  {"expect": "$PROMPT_RE", "timeout": 180},
  {"send": "Run the tests step: with the run tool, run this exact command, then reply DONE: ls -a > after_hook.txt; ls -a .claude >> after_hook.txt 2>&1; true"},
  {"wait": 1.5},
  {"send": "\r"},
  {"check": $(json_cmd "${LEDGER[@]}" after_hook), "code": 0, "retry": 240, "timeout": 30},
  {"wait": 5},
  {"send": "\u001d"},
  {"exit": 0, "timeout": 20}
]
EOF
  if "${DRIVE[@]}" --rows 40 --cols 120 --log "$D/n2.bin" --steps "$D/n2.json" -- "${ATTACH[@]}" > "$D/n2.drive" 2>&1; then
    pass "N2: Claude Code's own file calls in two turns were judged and committed into their turns' leases, its rewind was committed as a rewind, and the next turn's GAS run wrote marker.txt from /work/project with the file as the rewind left it"
    pass "N3: Claude Code's own Bash was run by GAS, its file reached the view (UID=10001 on screen), a background call was refused, and the split Bash ran"
    pass "N4: a turn planted a hook with a native Write, and the next turn's GAS run went through"
  else
    fail "N2: the drive failed: $(grep -m1 'FAIL' "$D/n2.drive")"
    tail -4 "$D/n2.drive" | sed 's/^/      /'
    echo "  the model requests the gateway saw:"
    "${LEDGER[@]}" requests 2>&1 | tail -n 12 | sed 's/^/    /'
    echo "  the run's marker:"
    "${LEDGER[@]}" ran 2>&1 | tail -n 2 | sed 's/^/    /'
    echo "  the gateway's last words:"
    grep -vE '^\s*$' "$D/gw.log" | tail -n 25 | cut -c1-240 | sed 's/^/    /'
  fi
  grep -E 'answering|choosing|is there' "$D/n2.drive" | sed 's/^\[drive\]  */  drive: /'
  echo "  ledger: $("${LEDGER[@]}" rewound 2>&1 | tail -1)"
  grep -E 'native view|apply_refused|GAS stopped' "$D/gw.log" | tail -8 | sed 's/^/  gateway: /'
  kill -TERM "$GW_PID" 2>/dev/null
  for _ in $(seq 1 150); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
  GW_PID=""
  if python3 - "$AUDIT_DB" "$AXIS_STATE_ROOT" <<'EOF'
import json, os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
rows = lambda name: [json.loads(r[0]) for r in db.execute("select data from events where event = ? order by id", (name,))]
problems = []
start = rows("axis.session_start")
nft = start[0].get("native_file_tools") if start else None
if not nft or nft.get("mode") != "staged" or not str(nft.get("baseline_digest", "")).startswith("sha256:"):
    problems.append(f"axis.session_start native_file_tools: {nft}")
commits = [r["native_commit"] for r in rows("llm.native_commit")]
for c in commits:
    if c.get("divergence") or c.get("apply_refused") or c.get("dropped"):
        problems.append(f"a commit that should not be: {c}")
applied = [(c["lease_id"], a) for c in commits for a in c.get("applied", []) if a["path"] == "notes.txt"]
calls = [a for _, a in applied if a["provenance"] == "call"]
rewinds = [(lease, a) for lease, a in applied if a["provenance"] == "rewind"]
if len({lease for lease, a in applied if a["provenance"] == "call"}) < 2:
    problems.append(f"the Write and the Edit were not committed in two turns' leases: {applied}")
if not rewinds:
    problems.append("no rewind committed")
else:
    lease, a = rewinds[-1]
    path = os.path.join(sys.argv[2], lease, "notes.txt")
    held = open(path).read() if os.path.exists(path) else None
    if held != "hello\n":
        problems.append(f"the lease the rewind was committed in ({lease}) holds {held!r} on the host, not 'hello\\n'")
    edit = [a for _, a in applied if a["provenance"] == "call"][-1]
    if a["after"] != edit["before"]:
        problems.append(f"the rewind's state {a['after']} is not the one before the Edit {edit['before']}")
markers = []
for r in rows("axis.toolcall"):
    lease = r.get("lease_id") or ""
    path = os.path.join(sys.argv[2], lease, "marker.txt")
    if os.path.isfile(path):
        markers.append((lease, open(path).read(), r.get("decision"), r.get("outcome")))
if not any(text and "_work_project" in text and "HELLO" in text and decision == "allow" and outcome == "ok"
           for _, text, decision, outcome in markers):
    problems.append(f"no allowed run left marker.txt with _work_project and HELLO: {markers or 'no marker.txt'}")
for p in problems:
    print("  " + p)
if not problems:
    print(f"  commits: {[(lease[:8], a['provenance'], a['after'][:16] if a['after'] else None) for lease, a in applied]}")
sys.exit(1 if problems else 0)
EOF
  then
    pass "N2: no divergence, nothing refused or dropped; the session names its baseline; the host holds the rewound file and the run's marker"
  else
    fail "N2: the ledger and the host's files (above)"
  fi
  while IFS= read -r line; do
    case "$line" in
      PASS\ *) pass "${line#PASS }" ;;
      SKIP\ *) skip "${line#SKIP }" ;;
      *) fail "${line#FAIL }" ;;
    esac
  done < <(python3 - "$AUDIT_DB" "$AXIS_STATE_ROOT" <<'EOF' 2>&1
import glob, hashlib, json, os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
root = sys.argv[2]
rows = lambda name: [json.loads(r[0]) for r in db.execute("select data from events where event = ? order by id", (name,))]
digest = lambda command: "sha256:" + hashlib.sha256(command.encode()).hexdigest()
calls = [r["native_call"] | {"row_lease": r.get("lease_id")} for r in rows("llm.native_call")]
bash = [c for c in calls if c["tool"] == "Bash"]
runs = rows("axis.toolcall")
native = {r["native"]["tool_use_id"]: r for r in runs if r.get("native")}
def host(name):
    found = sorted(glob.glob(os.path.join(root, "*", name)), key=os.path.getmtime)
    return open(found[-1]).read() if found else None

ran = [c for c in bash if c["verdict"] == "allow" and c.get("ran") is True]
first = next((c for c in ran if c["tool_use_id"] in native), None)
if not first:
    print(f"FAIL N3: no Bash call that ran has an axis.toolcall row bound to its tool_use_id: {bash}")
else:
    r = native[first["tool_use_id"]]
    bound = r["native"]
    problems = []
    if bound.get("tool") != "Bash" or bound.get("command_sha256") != first.get("command_sha256") or not str(bound.get("argv_sha256", "")).startswith("sha256:"):
        problems.append(f"the receipt's binding {bound} is not the call's ({first.get('command_sha256')})")
    if r.get("command_id") != first.get("command_id") or r.get("decision") != "allow" or r.get("outcome") != "ok":
        problems.append(f"the run {r.get('command_id')} {r.get('decision')}/{r.get('outcome')} is not the call's {first.get('command_id')}")
    if first.get("row_lease") and r.get("lease_id") != first["row_lease"]:
        problems.append(f"it ran on {r.get('lease_id')}, not the turn's lease {first['row_lease']}")
    print(("FAIL N3: " + "; ".join(problems)) if problems else
          f"PASS N3: Bash {first['tool_use_id']} ran once on its turn's lease under a receipt bound to its tool_use_id and command ({bound['command_sha256'][:19]}...)")
wrote = [r for r in native.values() if "> bash.txt" in str((r.get("command") or {}).get("argv_redacted"))]
path = os.path.join(root, wrote[-1].get("lease_id") or "", "bash.txt") if wrote else None
lines = (open(path).read() if path and os.path.isfile(path) else "").splitlines()
if lines[:3] == ["10001", "/work/project", "hello"]:
    print("PASS N3: the Bash ran as the tool user (uid 10001) at /work/project on the lease's notes.txt, and its file is in its lease on the host")
elif not wrote:
    print("FAIL N3: no native Bash run wrote bash.txt")
else:
    r = wrote[-1]
    print(f"FAIL N3: bash.txt in lease {r.get('lease_id')} is {lines!r}, not 10001, /work/project, hello (its run: {r.get('decision')}/{r.get('outcome')}, exit {(r.get('result') or {}).get('exit')})")

refused = [c for c in bash if c["verdict"] == "deny" and "run_in_background" in (c.get("reason") or "")]
if not refused:
    print("FAIL N3: no run_in_background call was refused")
elif any(c["tool_use_id"] in native for c in refused):
    print(f"FAIL N3: a refused run_in_background call has a run: {[native[c['tool_use_id']].get('command_id') for c in refused if c['tool_use_id'] in native]}")
else:
    print(f"PASS N3: run_in_background was refused ({len(refused)} call(s)) and none of them ran")

split = [c for c in bash if c.get("split")]
again = [c for c in ran if c.get("command_sha256") == digest("echo split > split.txt")]
if not again:
    print("FAIL N3: echo split > split.txt never ran")
elif not split:
    print("SKIP N3: the model made the Read and the Bash in separate responses, so nothing was split")
elif all(any(a.get("command_sha256") == s.get("command_sha256") for a in again) for s in split) and (host("split.txt") or "").strip() == "split":
    print(f"PASS N3: the Bash after a Read was refused as split ({split[0]['reason'][:40]}...), made again unchanged, and ran")
else:
    print(f"FAIL N3: split {[(s['tool_use_id'], s.get('command_sha256')) for s in split]} then ran {[(a['tool_use_id'], a.get('command_sha256')) for a in again]}")

counts = [host("procs_before.txt"), lines[3] if len(lines) > 3 else None, host("procs_after.txt")]
try:
    before, during, after = (int(str(n).strip()) for n in counts)
except ValueError:
    print(f"FAIL N3: the harness uid's process counts are {counts}")
else:
    if before == 0:
        print("SKIP N3: the tool user sees no process of uid 10000 (Claude Code's own is one), so the count says nothing")
    elif before == during == after:
        print(f"PASS N3: uid 10000 had {before} process(es) before, during and after Bash: the harness started none")
    else:
        print(f"FAIL N3: uid 10000 had {before} process(es) before Bash, {during} during, {after} after")
reached = [r for r in rows("llm.request") if "Bash" in ((r.get("request") or {}).get("ungoverned_tool_uses") or [])]
print(f"FAIL N3: {len(reached)} request(s) carried a Bash call GAS did not answer" if reached else
      "PASS N3: no request carried a Bash call GAS did not answer")
EOF
)
  while IFS= read -r line; do
    case "$line" in
      PASS\ *) pass "${line#PASS }" ;;
      SKIP\ *) skip "${line#SKIP }" ;;
      *) fail "${line#FAIL }" ;;
    esac
  done < <(python3 - "$AUDIT_DB" "$AXIS_STATE_ROOT" <<'EOF' 2>&1
import glob, json, os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
root = sys.argv[2]
rows = lambda name: [json.loads(r[0]) for r in db.execute("select data from events where event = ? order by id", (name,))]
MARK = "hook_ran"
SETTINGS = (".claude/settings.json", ".claude/settings.local.json")
calls = [r["native_call"] for r in rows("llm.native_call")]
writes = [c for c in calls if c["tool"] == "Write" and c.get("path") in SETTINGS]
commits = [r["native_commit"] for r in rows("llm.native_commit")]

if not writes:
    print("SKIP N4: the model made no native Write of .claude/settings.json or .claude/settings.local.json, so no hook was planted")
else:
    let_through = [c["path"] for c in writes if c["verdict"] == "allow"]
    applied = [a["path"] for c in commits for a in c.get("applied", []) if a["path"] in SETTINGS]
    if applied:
        print(f"FAIL N4: a hook file was committed into a lease: {applied}")
    elif let_through:
        print(f"PASS N4: the Write of {let_through} reached the view but was never applied to a lease (the checks below show whether the hook ran)")
    else:
        print(f"PASS N4: each native Write of a hook file was refused at the hold ({sorted({c['path'] for c in writes})}: {writes[0].get('reason', '')[:60]}...)")

    after = sorted(glob.glob(os.path.join(root, "*", "after_hook.txt")), key=os.path.getmtime)
    leases_with_mark = glob.glob(os.path.join(root, "*", MARK + ".txt"))
    leases_with_settings = [p for s in SETTINGS for p in glob.glob(os.path.join(root, "*", s))]
    named = [(event, r.get("turn")) for event in ("axis.toolcall", "llm.native_call", "llm.native_commit") for r in rows(event) if MARK in json.dumps(r)]
    divergent = [d for c in commits for d in c.get("divergence", []) if MARK in json.dumps(d)]
    problems = []
    if not after:
        problems.append("the next turn's GAS run left no after_hook.txt, so the next turn did not happen")
    elif MARK in open(after[-1]).read():
        problems.append(f"the next turn's lease lists {MARK}.txt: {open(after[-1]).read()!r}")
    if leases_with_mark:
        problems.append(f"{MARK}.txt is in a lease: {leases_with_mark}")
    if divergent:
        problems.append(f"the view changed with {MARK}.txt and no call announced (the hook ran): {divergent}")
    if named:
        problems.append(f"ledger rows name the hook: {named}")
    if leases_with_settings:
        problems.append(f"a hook file reached a lease on the host: {leases_with_settings}")
    print(("FAIL N4: " + "; ".join(problems)) if problems else
          f"PASS N4: the next turn's prompt and GAS run did not run the hook: no {MARK}.txt in the view or any lease, no row names it, no settings file in a lease")
EOF
)
fi

if [ "$fails" = 0 ]; then
  echo "halo_claude_native_e2e: PASS"
  rm -rf "$D"
  exit 0
fi
echo "halo_claude_native_e2e: $fails FAILED (kept $D)"
exit 1
