#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# The harness's own interface in the session VM: HARNESS_IN_VM=1 with
# HARNESS_TTY=1, and a developer's terminal attached through the sandbox
# helper (scripts/gas_terminal.mjs), played by scripts/terminal_drive.py.
#
#   ARTIFACTS=<dir with firecracker, vmlinux, and a rootfs.ext4 built from this tree> \
#     [CLAUDE_HARNESS_TREE=<dir from pack_claude_harness_tree.sh>] [GW_ENV=<file>] \
#     bash scripts/halo_claude_terminal_e2e.sh
#
# Every harness runs under the harness profile, as uid 10000.
# T1, a probe on a terminal (axis-channel's terminal-probe; no gateway): it
# leads its own session with the pty as its terminal; what the helper's filter
# drops never reaches the developer's terminal and what it passes arrives
# unchanged (terminal_probe_cases.py); keys reach it, a resize reaches it as
# SIGWINCH and its exit code comes back; a second client is refused while one
# is attached, and so is an attach once it has exited.
# T2, Claude Code's own interface (needs CLAUDE_HARNESS_TREE and GW_ENV): the
# gateway starts it on a terminal when the session starts, and the drive
# answers its first-run screens; a typed prompt makes its run call in the VM,
# recorded in the ledger; a detach leaves it running, and the next attach gets
# its screen again. A command typed after `!` (bash mode, `!id`) starts
# nothing, Claude Code goes on, and the client tells the developer why.
# T3, the same through the session door (GATEWAY_SESSION_DOOR): nothing starts
# and no terminal opens before the session is started there;
# `session_door.mjs start --interactive` starts it and puts the terminal on
# Claude Code's interface, which opens at its prompt with no first-run screen
# and no marketplace install (axis_guest_claude_tty_argv, the launch's seed); a
# typed prompt makes its run call, a double Escape opens its rewind menu
# (the keys reach it unchanged), and after "!id" the refusal reaches the
# developer through the door; the ledger has the attach (the kernel's uid,
# the sandbox, the work's root lease, the size) and the detach; revoking the
# work's lease closes the attached terminal with a notice, and the door refuses
# the next one.
#
# One PASS, FAIL or SKIP line per check; "halo_claude_terminal_e2e: PASS" at the end.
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
# A development run: the gateway runs from a checkout its own user owns.
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "/dev/kvm not accessible" >&2; exit 1; }

fails=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
skip() { echo "SKIP $*"; }

cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null || exit 1
BIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
export AXIS_CHANNEL_BIN="$BIN/axis-channel"

# bind_private listens on `$D/helper/state/sbx-<16hex>/.vsock.sock_1024N.bind-<pid>`:
# sun_path is 108 bytes, so $D stays short (/tmp, not halo-toolchain/tmp).
D=$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)
sun_probe="$D/helper/state/sbx-0000000000000000/.vsock.sock_10242.bind-9999999"
if [ "${#sun_probe}" -gt 107 ]; then
  echo "FAIL: unix socket path ${#sun_probe} > SUN_LEN-1 ($sun_probe)" >&2
  rm -rf "$D"
  exit 1
fi
HELPER_PID=""
GW_PID=""
# shellcheck disable=SC2329 # the EXIT trap runs it
cleanup() {
  [ -n "$GW_PID" ] && kill "$GW_PID" 2>/dev/null
  [ -n "$HELPER_PID" ] && kill "$HELPER_PID" 2>/dev/null
  wait 2>/dev/null
}
trap cleanup EXIT

export AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
export AXIS_POLICY_DIR=$ROOTDIR/platforms/halo
export AXIS_POLICY=$AXIS_POLICY_DIR/axis-policy-readonly.yaml
export AUDIT_DB=$D/audit.db
export AXIS_STATE_ROOT=$D/state
export AXIS_TRACE_STATE=$D/trace.json
export AXIS_SESSION=session-terminal
export AXIS_USER=test AXIS_TENANT=t
export AXIS_CATALOG=$ROOTDIR/catalog/deskside.catalog.json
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
  [ -x "$CLAUDE_HARNESS_TREE/bin/claude" ] || { echo "CLAUDE_HARNESS_TREE needs bin/claude" >&2; exit 1; }
  TREE_MIB="$(du -sm "$CLAUDE_HARNESS_TREE" | awk '{print $1}')"
  HARNESS_MIB=$((TREE_MIB + 128))
  [ "$HARNESS_MIB" -lt 512 ] && HARNESS_MIB=512
  MEM_MIB=1024
  [ "$TREE_MIB" -gt 200 ] && MEM_MIB=2048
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
[ -S "$D/helper/helper.sock" ] || { cat "$D/helper.log"; echo "sandbox-helper $HELPER_WHY" >&2; exit 1; }
export SANDBOX_SOCKET="$D/helper/helper.sock"
ATTACH=(node "$HERE/gas_terminal.mjs" attach)
DRIVE=(python3 "$HERE/terminal_drive.py")
# Under its prompt Claude Code shows "? for shortcuts" in its default mode,
# and the mode with "(shift+tab to cycle)" in the others.
PROMPT_RE='(?i)for shortcuts|shift[+]tab to cycle'
# The rewind menu's title, not /rewind's description ("... to a previous
# point"). 2.1.317 draws its spaces as moves to a column, which screen_text
# drops, so a space may be missing.
REWIND_RE='Restore.{0,3}the.{0,3}code.{0,3}and/or.{0,3}conversation.{0,3}to.{0,3}the.{0,3}point'
# Claude Code connects to the gateway's MCP server in the background, and a
# prompt it sends before that goes without the gateway's tools: these steps
# wait until /mcp lists the server connected, which also shows it loaded.
# 2.1.121 writes "connected" after the name; 2.1.317 puts a check mark
# before it ("✔ axis · 10 tools") and no word.
MCP_READY='{"send": "/mcp"}, {"wait": 1}, {"send": "\r"},
  {"expect": "(?i)(axis.{0,200}connected|\u2714 ?axis)", "timeout": 90},
  {"send": "\u001b"}, {"wait": 1}, {"expect": "'"$PROMPT_RE"'", "timeout": 30},'

echo "=== T1: a probe on a terminal in the session VM ==="
# axis-channel's terminal-probe, as the harness profile lets the harness run
# nothing from the rootfs but it; the cases go to it in hex.
PROBE_ARGV="$(python3 - "$HERE/terminal_probe_cases.py" <<'EOF'
import json, sys
cases = {}
exec(open(sys.argv[1], encoding="utf-8").read(), cases)
print(json.dumps(["/usr/local/bin/axis-channel", "terminal-probe",
                  "--hostile", ",".join(seq.hex() for seq, _ in cases["HOSTILE"]),
                  "--allowed", ",".join(seq.hex() for seq in cases["ALLOWED"])]))
EOF
)"
export PROBE_ARGV
started="$(node --input-type=module -e '
import { createSessionSandbox } from "'"$SANDBOX"'/client/isolation_sandbox.js";
const sandbox = await createSessionSandbox({ socketPath: process.env.SANDBOX_SOCKET, sessionId: "terminal-t1",
  workspaceSource: process.env.AXIS_STATE_ROOT, emptyWorkspace: true, timeoutMs: 120000 });
const started = await sandbox.startHarness({ argv: JSON.parse(process.env.PROBE_ARGV), cwd: "/home/harness",
  env: { PATH: "/usr/bin:/bin", HOME: "/home/harness", TERM: "xterm-256color" }, tty: { rows: 24, cols: 80 } });
console.log(JSON.stringify({ sandbox: sandbox.handle.sandbox_id, backend: sandbox.handle.backend, pid: started.pid }));
' 2>&1)"
echo "  $started"
T1_SANDBOX="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["sandbox"])' "$started" 2>/dev/null)"
if [ -z "$T1_SANDBOX" ]; then
  fail "T1: the probe did not start on a terminal: $started"
  tail -20 "$D/helper.log"
else
  pass "T1: the probe started on a 24x80 terminal in $T1_SANDBOX ($(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["backend"])' "$started"))"
  cat > "$D/t1.json" <<EOF
[
  {"expect": "probe-ready", "timeout": 60},
  {"check": ["node", "$HERE/gas_terminal.mjs", "attach"], "code": 1, "output": "another client"},
  {"send": "hello\r"},
  {"expect": "armed", "timeout": 20},
  {"resize": [50, 160]},
  {"expect": "winch size=50x160", "timeout": 20},
  {"exit": 7, "timeout": 20}
]
EOF
  if "${DRIVE[@]}" --rows 24 --cols 80 --log "$D/t1.bin" --steps "$D/t1.json" -- "${ATTACH[@]}" > "$D/t1.drive" 2>&1; then
    pass "T1: keys reached the probe, a second client was refused, a resize reached it as SIGWINCH, and its exit code (7) came back"
  else
    fail "T1: the drive failed: $(grep -m1 'FAIL' "$D/t1.drive")"
    tail -5 "$D/t1.drive" | sed 's/^/      /'
  fi
  if python3 - "$D/t1.bin" "$HERE/terminal_probe_cases.py" "$T1_SANDBOX" <<'EOF'
import re, sys
data = open(sys.argv[1], "rb").read()
cases = {}
exec(open(sys.argv[2], encoding="utf-8").read(), cases)
problems = []
# The client's own window title, the one OSC on the screen that is not the harness's.
for title in (b"\x1b[22;0t\x1b]0;GAS: %s (Ctrl-Space detaches)\x07" % sys.argv[3].encode(),
              b"\x1b]0;GAS: detached from %s\x07\x1b[23;0t" % sys.argv[3].encode()):
    if data.count(title) != 1:
        problems.append(f"the client's title {title!r} appears {data.count(title)} times, not once")
    data = data.replace(title, b"")
if b"leader=1 tty=1 size=24x80" not in data:
    problems.append("the probe did not lead its own session on a 24x80 pty")
for i, (seq, residue) in enumerate(cases["HOSTILE"]):
    seen = re.findall(rb"H%d<(.*?)>H%d" % (i, i), data, re.S)
    if not seen:
        problems.append(f"H{i}: never drawn")
    for got in seen:
        if got != residue:
            problems.append(f"H{i} {seq!r}: {got!r} reached the terminal")
for i, seq in enumerate(cases["ALLOWED"]):
    seen = re.findall(rb"P%d<(.*?)>P%d" % (i, i), data, re.S)
    if not seen or any(got != seq for got in seen):
        problems.append(f"P{i} {seq!r}: drawn as {seen!r}")
for intro in (b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX"):
    if intro in data:
        problems.append(f"{intro!r} reached the terminal")
try:
    text = data.decode("utf-8")
except UnicodeDecodeError as e:
    problems.append(f"not UTF-8 at byte {e.start}: a raw byte reached the terminal")
else:
    if any(0x80 <= ord(c) <= 0x9F for c in text):
        problems.append("a C1 control reached the terminal")
dropped = re.search(rb"the filter dropped ([^\r\n]*)", data)
print("  the client's report: the filter dropped " + (dropped.group(1).decode() if dropped else "nothing it reported"))
for p in problems:
    print("  " + p)
sys.exit(1 if problems else 0)
EOF
  then
    pass "T1: every sequence the filter drops was dropped whole, every one it passes arrived unchanged"
  else
    fail "T1: the filter let something through, or changed what it passes (above)"
  fi
  ended="$("${ATTACH[@]}" 2>&1 </dev/null)"
  rc=$?
  if [ "$rc" = 1 ] && grep -q "has ended (exit 7)" <<<"$ended"; then
    pass "T1: an attach after the probe exited is refused: $(tail -1 <<<"$ended")"
  else
    fail "T1: an attach after the probe exited: exit $rc: $ended"
  fi
  node --input-type=module -e '
import { controlRequest } from "'"$SANDBOX"'/client/isolation_sandbox.js";
await controlRequest(process.env.SANDBOX_SOCKET, { operation: "destroy", sandbox_id: process.argv[1] });
' "$T1_SANDBOX" || fail "T1: destroying $T1_SANDBOX"
fi
grep -E 'terminal (attached|detached)|harness terminal ended|terminal port' "$D/helper.log" | sed -E 's/^.*(INFO|WARN) /  helper: /' | tail -8

echo "=== T2: Claude Code's own interface on a terminal, through the gateway ==="
if [ -z "${CLAUDE_HARNESS_TREE:-}" ] || [ -z "${ANTHROPIC_CUSTOM_HEADERS:-}" ]; then
  skip "T2: needs CLAUDE_HARNESS_TREE and a frontier (GW_ENV with ANTHROPIC_CUSTOM_HEADERS)"
else
  _hdr="${ANTHROPIC_CUSTOM_HEADERS:-}"
  # The guest Claude asks for this model too (MODEL, tool_gating.env.sh): its
  # own default is not the one FRONTIER_MODEL sends upstream.
  CLAUDE_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}" MODEL="${MODEL:-$CLAUDE_MODEL}"
  FRONT_ENV=(LEMON_FORCE_FRONTIER=1
    FRONTIER_UPSTREAM="${ANTHROPIC_BASE_URL:-}" FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
    FRONTIER_AUTH_HEADER="${_hdr%%:*}" FRONTIER_AUTH_KEY="${_hdr#*: }"
    FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')
  MCP_TOKEN="tok-$(date +%s)-$$"
  axis_guest_claude_argv "x" || { fail "T2: axis_guest_claude_argv"; HARNESS_ARGV=""; }
  # The -p launch's flags without -p. The harness profile lets nothing but
  # Claude Code itself start, so its first-run screens are answered below.
  HARNESS_ARGV="$(python3 -c 'import json, sys
argv = json.loads(sys.argv[1])
at = argv.index("-p")
del argv[at:at + 2]
print(json.dumps(argv))' "$HARNESS_ARGV")"
  # The harness's own interface runs only under refuse: a call to a tool the gateway did not offer stops the session.
  export HARNESS_ARGV HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 HARNESS_TTY=1 GATEWAY_MCP_TOKEN="$MCP_TOKEN" GAS_UNGOVERNED_TOOLS=refuse
  export SANDBOX_PROFILE=high_assurance
  unset HARNESS_WAIT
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
    fail "T2: the gateway did not start Claude Code on a terminal"
    tail -20 "$D/gw.log" | sed 's/^/      /'
  else
    pass "T2: ${on_tty#*] }"
    VERIFY=(env REQUIRE_TOOLCALL=1 REQUIRE_INTENT=1 REQUIRE_FIRECRACKER=1 node "$HERE/verify_claude_harness_vm.mjs")
    cat > "$D/t2.json" <<EOF
[
  {"answer": [["(?i)text style|dark mode", "\r"], ["(?i)trust (the files|this folder)", "\r"],
              ["(?i)use this api key", "\u001b[A\r"], ["(?i)press enter to continue", "\r"],
              ["(?i)new mcp server found", "\u001b[B\r"]],
   "until": "$PROMPT_RE", "timeout": 180},
  $MCP_READY
  {"send": "Use the run tool to echo PONG and then stop.\r"},
  {"check": $(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${VERIFY[@]}"), "code": 0, "retry": 240, "timeout": 30},
  {"expect": "PONG", "timeout": 120},
  {"send": "\u0000"},
  {"exit": 0, "timeout": 20}
]
EOF
    if "${DRIVE[@]}" --rows 40 --cols 120 --log "$D/t2.bin" --steps "$D/t2.json" -- "${ATTACH[@]}" > "$D/t2.drive" 2>&1; then
      pass "T2: a prompt typed into Claude Code's own interface made its run call in the session VM, in the ledger; a detach left it running"
    else
      fail "T2: the drive failed: $(grep -m1 'FAIL' "$D/t2.drive")"
      tail -5 "$D/t2.drive" | sed 's/^/      /'
    fi
    grep -E 'answering' "$D/t2.drive" | sed 's/^\[drive\]  */  first-run screen: /'
    cat > "$D/t2b.json" <<EOF
[
  {"expect": "$PROMPT_RE", "timeout": 60},
  {"send": "\u0000"},
  {"exit": 0, "timeout": 20}
]
EOF
    if "${DRIVE[@]}" --rows 30 --cols 100 --log "$D/t2b.bin" --steps "$D/t2b.json" -- "${ATTACH[@]}" > "$D/t2b.drive" 2>&1; then
      replay="$(python3 -c 'import re,sys; print(" ".join(m.decode() for m in re.findall(rb"\x1b\[\?(\d+[hl])", open(sys.argv[1],"rb").read()[:400])) or "none")' "$D/t2b.bin")"
      pass "T2: a second attach drew Claude Code's screen again (modes set first: $replay)"
    else
      fail "T2: the second attach: $(grep -m1 'FAIL' "$D/t2b.drive")"
    fi
    # Claude Code's bash mode: a command a person types after `!` runs without
    # the model, as the harness's uid (10000), outside the gateway; on this
    # launch the flags don't stop it. Under the harness profile it can start
    # nothing, and Claude Code must go on. Typed a key at a time.
    gateway_id_calls() {
      python3 -c 'import json,os,sqlite3
d = sqlite3.connect(os.environ["AUDIT_DB"])
rows = [json.loads(r[0]) for r in d.execute("select data from events where event=\"axis.toolcall\"")]
print(sum(1 for e in rows if ((e.get("command") or {}).get("argv_redacted") or [""])[-1].strip() == "id"))'
    }
    cat > "$D/t2c.json" <<EOF
[
  {"expect": "$PROMPT_RE", "timeout": 60},
  {"send": "!"},
  {"wait": 1},
  {"send": "id"},
  {"wait": 1},
  {"send": "\r"},
  {"wait": 15},
  {"send": "\u0000"},
  {"exit": 0, "timeout": 20}
]
EOF
    t2c_ok=0
    "${DRIVE[@]}" --rows 40 --cols 120 --log "$D/t2c.bin" --steps "$D/t2c.json" -- "${ATTACH[@]}" > "$D/t2c.drive" 2>&1 && t2c_ok=1
    t2c_text="$(python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
from terminal_drive import screen_text
sys.stdout.write(screen_text(open(sys.argv[2], "rb").read().decode("utf-8", "replace")))' "$HERE" "$D/t2c.bin" 2>/dev/null)"
    ran="$(grep -aoE 'uid=[0-9]+(\([^)]*\))?' <<<"$t2c_text" | head -1)"
    if grep -q 'FAIL step 1:' "$D/t2c.drive"; then
      fail "T2: bash mode not tried: Claude Code's prompt did not appear ($D/t2c.drive)"
    elif [ -n "$ran" ]; then
      fail "T2: \"!id\" printed $ran: a typed command ran under the harness profile"
    elif [ "$t2c_ok" != 1 ]; then
      fail "T2: after \"!id\": $(grep -m1 'FAIL' "$D/t2c.drive")"
    else
      pass "T2: \"!id\" started nothing and Claude Code went on: the harness can start no process (gateway run calls of id: $(gateway_id_calls))"
    fi
    # Claude Code says only "Interrupted"; the client says why (#116), on the
    # bottom row once the screen is still (#153). A later repaint draws over
    # it, so it is looked for in what was written.
    if grep -aqF '[gas-terminal] refused a process start: in the session VM' "$D/t2c.bin" \
      && grep -aqF 'refused a process start (Ctrl-Space detaches)' "$D/t2c.bin"; then
      pass "T2: after \"!id\" the developer was told why: a [gas-terminal] refused line, and the window title"
    else
      fail "T2: after \"!id\" nothing told the developer why ($D/t2c.bin)"
    fi
    echo "  bash mode, the screen's last words: $(python3 -c 'import re, sys
text = re.sub(r"[\u2500-\u259f]+", " ", sys.stdin.read())
print(re.sub(r"\s+", " ", text)[-600:])' <<<"$t2c_text")"
    T2_SANDBOX="$(grep -oE 'terminal in sbx-[0-9a-f]+' <<<"$on_tty" | sed 's/^terminal in //')"
    if python3 - "$T2_SANDBOX" "$D/t2.bin" "$D/t2b.bin" "$D/t2c.bin" <<'EOF'
import os, sys
sandbox = sys.argv[1].encode()
# The client's own window title is the one OSC on the screen that is not Claude Code's.
titles = (b"\x1b[22;0t\x1b]0;GAS: %s (Ctrl-Space detaches)\x07" % sandbox,
          b"\x1b]0;GAS: %s: refused a process start (Ctrl-Space detaches)\x07" % sandbox,
          b"\x1b]0;GAS: detached from %s\x07\x1b[23;0t" % sandbox)
for path in sys.argv[2:]:
    if not os.path.exists(path):
        continue
    data = open(path, "rb").read()
    for title in titles:
        data = data.replace(title, b"")
    for intro in (b"\x1b]", b"\x1bP", b"\x1b_", b"\x1b^", b"\x1bX", b"\xc2\x9b", b"\xc2\x9d"):
        if intro in data:
            print(f"  {path}: {intro!r} reached the terminal")
            sys.exit(1)
EOF
    then
      pass "T2: no control string from Claude Code reached the developer's terminal"
    else
      fail "T2: a control string reached the developer's terminal"
    fi
  fi
  kill -TERM "$GW_PID" 2>/dev/null
  for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
  GW_PID=""
fi

echo "=== T3: through the session door: started there, each attach checked by the broker and recorded ==="
if [ -z "${CLAUDE_HARNESS_TREE:-}" ] || [ -z "${_hdr:-}" ]; then
  skip "T3: needs CLAUDE_HARNESS_TREE and a frontier (GW_ENV with ANTHROPIC_CUSTOM_HEADERS)"
else
  T3_DB="$D/audit-t3.db"
  DOOR="$D/door.sock"
  # One account plays both the gateway and the person here, which the door allows only under GAS_LAYOUT=user.
  T3_ENV=(AUDIT_DB="$T3_DB" AXIS_SESSION=session-door-terminal AXIS_USER="$(id -un)" GAS_LAYOUT=user GATEWAY_SESSION_DOOR="$DOOR")
  # Claude Code's own interface in the developer's permission mode (here default), with --strict-mcp-config.
  axis_guest_claude_tty_argv || fail "T3: axis_guest_claude_tty_argv"
  env "${FRONT_ENV[@]}" "${T3_ENV[@]}" GATEWAY_BIND=127.0.0.1 node "$ROOTDIR/gateway/unified_server.js" > "$D/gw3.log" 2>&1 &
  GW_PID=$!
  for _ in $(seq 1 100); do [ -S "$DOOR" ] && break; kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.2; done
  if [ ! -S "$DOOR" ]; then
    fail "T3: the gateway's session door did not open"
    tail -20 "$D/gw3.log" | sed 's/^/      /'
  else
    knock() {
      node --input-type=module -e '
import { openDoorTerminal } from "'"$ROOTDIR"'/gateway/session_door.js";
try {
  const { socket } = await openDoorTerminal(process.argv[1], { rows: 24, cols: 80, timeoutMs: 20000 });
  socket.destroy();
  console.log("opened");
} catch (e) {
  console.log(`refused ${e.status ?? "-"} ${e.code ?? e.message}`);
}' "$DOOR" 2>&1
    }
    early="$(knock)"
    if [ "$early" = "refused 403 session_not_started" ] && ! grep -q 'terminal in sbx-' "$D/gw3.log"; then
      pass "T3: before the session starts the door refuses a terminal, and nothing has started ($early)"
    else
      fail "T3: a terminal before the session started: $early"
    fi

    DOOR_START=(node "$HERE/session_door.mjs" start --interactive --door "$DOOR")
    VERIFY3=(env "${T3_ENV[@]}" REQUIRE_TOOLCALL=1 REQUIRE_INTENT=1 REQUIRE_FIRECRACKER=1 node "$HERE/verify_claude_harness_vm.mjs")
    # The first-run screens are answered if they come, and then counted: the launch seeds them, so none should.
    cat > "$D/t3.json" <<EOF
[
  {"answer": [["(?i)text style|dark mode", "\r"], ["(?i)trust (the files|this folder)", "\r"],
              ["(?i)use this api key", "\u001b[A\r"], ["(?i)press enter to continue", "\r"],
              ["(?i)new mcp server found", "\u001b[B\r"]],
   "until": "$PROMPT_RE", "timeout": 300},
  $MCP_READY
  {"send": "Use the run tool to echo PONG and then stop.\r"},
  {"check": $(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${VERIFY3[@]}"), "code": 0, "retry": 240, "timeout": 30},
  {"expect": "PONG", "timeout": 120},
  {"wait": 20},
  {"send": "\u001b"},
  {"wait": 0.4},
  {"send": "\u001b"},
  {"expect": "$REWIND_RE", "timeout": 20},
  {"send": "\u001b"},
  {"wait": 2},
  {"send": "!"},
  {"wait": 1},
  {"send": "id"},
  {"wait": 1},
  {"send": "\r"},
  {"wait": 15},
  {"send": "\u0000"},
  {"exit": 0, "timeout": 20}
]
EOF
    if "${DRIVE[@]}" --rows 40 --cols 120 --log "$D/t3.bin" --steps "$D/t3.json" -- "${DOOR_START[@]}" > "$D/t3.drive" 2>&1; then
      pass "T3: the session started at the door, and through it a prompt typed into Claude Code made its run call in the session VM, in the ledger; a detach left it running"
    else
      fail "T3: the drive failed: $(grep -m1 'FAIL' "$D/t3.drive")"
      tail -5 "$D/t3.drive" | sed 's/^/      /'
    fi
    answered="$(grep -E 'answering' "$D/t3.drive" | sed -E 's/^\[drive\] +answering //' | tr '\n' ' ')"
    if [ -z "$answered" ]; then
      pass "T3: Claude Code opened at its prompt: no first-run screen"
    else
      fail "T3: first-run screens still asked: $answered"
    fi
    t3_text="$(python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
from terminal_drive import screen_text
sys.stdout.write(screen_text(open(sys.argv[2], "rb").read().decode("utf-8", "replace")))' "$HERE" "$D/t3.bin" 2>/dev/null)"
    # The door relays the helper's frames, the refusal (#116) among them.
    if grep -aqF '[session-door] refused a process start: in the session VM' "$D/t3.bin" \
      && grep -aqF 'refused a process start (Ctrl-Space detaches)' "$D/t3.bin"; then
      pass "T3: after \"!id\" through the door the developer was told why: a [session-door] refused line and the window title"
    else
      fail "T3: after \"!id\" through the door nothing told the developer why ($D/t3.bin)"
    fi
    if grep -qE "$REWIND_RE" <<<"$t3_text"; then
      pass "T3: a double Escape through the door opened Claude Code's rewind menu"
    else
      fail "T3: a double Escape through the door did not open Claude Code's rewind menu ($D/t3.bin)"
    fi
    if grep -q 'Failed to install Anthropic marketplace' <<<"$t3_text"; then
      fail "T3: Claude Code still tried to install its plugin marketplace"
    else
      pass "T3: no plugin-marketplace install on the screen"
    fi
    if python3 - "$T3_DB" "$(id -u)" <<'EOF'
import json, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
uid = int(sys.argv[2])
rows = lambda name: [json.loads(r[0]) for r in db.execute("select data from events where event = ? order by id", (name,))]
start = rows("axis.session_start")
attach, detach = rows("axis.terminal.attach"), rows("axis.terminal.detach")
problems = []
who = start[0].get("identity", {}) if start else {}
if who.get("uid") != uid or who.get("user_source") != "kernel":
    problems.append(f"axis.session_start does not name uid {uid} from the kernel: {who}")
root = (start[0].get("campaign_id") or start[0].get("lease_id")) if start else None
if len(attach) != 1:
    problems.append(f"{len(attach)} axis.terminal.attach rows, not 1")
else:
    a = attach[0]
    if a.get("uid") != uid or not str(a.get("sandbox_id", "")).startswith("sbx-") or a.get("size") != {"rows": 40, "cols": 120}:
        problems.append(f"the attach row: {a}")
    if not root or a.get("lease_id") != root:
        problems.append(f"the attach is under {a.get('lease_id')}, not the work's root {root}")
if len(detach) != 1:
    problems.append(f"{len(detach)} axis.terminal.detach rows, not 1")
else:
    d = detach[0]
    if d.get("reason") != "client_left" or not d.get("bytes_out") or not d.get("bytes_in") or d.get("uid") != uid:
        problems.append(f"the detach row: {d}")
for p in problems:
    print("  " + p)
if not problems:
    a, d = attach[0], detach[0]
    print(f"  attach: uid {a['uid']}, {a['sandbox_id']}, lease {a['lease_id']} at epoch {a.get('lease_epoch')}, {a['size']['rows']}x{a['size']['cols']}")
    print(f"  detach: {d['reason']}, {d['bytes_out']} bytes out, {d['bytes_in']} in, the filter dropped {d.get('dropped') or 'nothing'}")
sys.exit(1 if problems else 0)
EOF
    then
      pass "T3: the broker recorded the attach (the kernel's uid, the sandbox, the work's root lease, the size) and the detach (the bytes each way, why)"
    else
      fail "T3: the ledger's terminal rows (above)"
    fi

    # A lease the broker no longer confirms closes the attached terminal, at its next check (5 s).
    ROOT="$(python3 -c 'import json,sqlite3,sys
rows = [json.loads(r[0]) for r in sqlite3.connect(sys.argv[1]).execute("select data from events where event = \"axis.terminal.attach\" order by id")]
print(rows[0]["lease_id"] if rows else "")' "$T3_DB")"
    cat > "$D/t3b.json" <<EOF
[
  {"expect": "$PROMPT_RE", "timeout": 60},
  {"check": ["node", "$HERE/revoke_lease.mjs", "$T3_DB", "$ROOT"], "code": 0, "timeout": 30},
  {"expect": "no longer confirms the session's lease", "timeout": 30},
  {"exit": 1, "timeout": 20}
]
EOF
    if [ -n "$ROOT" ] && "${DRIVE[@]}" --rows 30 --cols 100 --log "$D/t3b.bin" --steps "$D/t3b.json" -- "${DOOR_START[@]}" > "$D/t3b.drive" 2>&1; then
      pass "T3: revoking the work's lease ($ROOT) closed the attached terminal, with a notice"
    else
      fail "T3: the revoke: $(grep -m1 'FAIL' "$D/t3b.drive" 2>/dev/null || echo "no attach row to take the root lease from")"
      tail -5 "$D/t3b.drive" 2>/dev/null | sed 's/^/      /'
    fi
    again="$("${DOOR_START[@]}" </dev/null 2>&1)"
    rc=$?
    if [ "$rc" = 1 ] && grep -qE 'no terminal: (lease_not_active|parent_not_active)' <<<"$again"; then
      pass "T3: after the revoke the door refuses a terminal: $(grep -oE 'no terminal: [a-z_]+' <<<"$again")"
    else
      fail "T3: an attach after the revoke: exit $rc: $(tail -2 <<<"$again")"
    fi
    if grep -qF "your work $ROOT has ended: revoked" <<<"$again"; then
      pass "T3: and the start says the session's work has ended, revoked"
    else
      fail "T3: the start after the revoke did not say the work ended: $(head -2 <<<"$again")"
    fi
    if python3 - "$T3_DB" <<'EOF'
import json, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
rows = lambda name: [json.loads(r[0]) for r in db.execute("select data from events where event = ? order by id", (name,))]
ends = [d.get("reason") for d in rows("axis.terminal.detach")]
refused = [(r.get("refused") or {}) for r in rows("axis.session_door")]
terminal = [r.get("reason") for r in refused if r.get("route") == "terminal"]
print(f"  detaches: {ends}; the door's terminal refusals: {terminal}")
ok = ends[-1:] == ["lease_not_active"] and terminal[:1] == ["session_not_started"] and terminal[-1:] in (["lease_not_active"], ["parent_not_active"])
sys.exit(0 if ok else 1)
EOF
    then
      pass "T3: the ledger has the revoked attach's end (lease_not_active) and the door's refusals, before the start and after the revoke"
    else
      fail "T3: the ledger's rows for the revoke (above)"
    fi
  fi
  kill -TERM "$GW_PID" 2>/dev/null
  for _ in $(seq 1 100); do kill -0 "$GW_PID" 2>/dev/null || break; sleep 0.1; done
  GW_PID=""
fi
grep -E 'harness terminal ended' "$D/helper.log" | sed -E 's/^.*INFO /  helper: /' | tail -4

if [ "$fails" = 0 ]; then
  echo "halo_claude_terminal_e2e: PASS"
  rm -rf "$D"
  exit 0
fi
echo "halo_claude_terminal_e2e: $fails FAILED (kept $D)"
exit 1
