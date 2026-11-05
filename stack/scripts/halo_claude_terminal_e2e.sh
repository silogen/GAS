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
# T1, a probe on a terminal (scripts/terminal_probe.py, the guest's python3 as
# uid 10000; no gateway): it leads its own session with the pty as its
# terminal; what the helper's filter drops never reaches the developer's
# terminal and what it passes arrives unchanged (terminal_probe_cases.py);
# keys reach it, a resize reaches it as SIGWINCH and its exit code comes back;
# a second client is refused while one is attached, and so is an attach once it
# has exited.
# T2, Claude Code's own interface (needs CLAUDE_HARNESS_TREE and GW_ENV): the
# gateway starts it on a terminal when the session starts; a typed prompt makes
# its run call in the VM, recorded in the ledger; a detach leaves it running,
# and the next attach gets its screen again. It also records what Claude Code's
# bash mode (`!id`, typed by a person) does on this launch: a command run in
# the VM as the harness's uid outside the gateway, or none; and whether it goes
# through CLAUDE_CODE_SHELL_PREFIX, with the process that started the prefix
# (parent=, a shell or Claude Code) and the _ it was given (env_=: the
# prefix's own path when a shell ran it). Its onboarding, and its approval of
# the gateway's MCP server, are seeded, so no first-run screen waits for an
# answer; SEED_CONFIG=0 starts it without them (and without the prefix), and
# the drive answers the first-run screens it knows.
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
export AXIS_TASK="Investigate a production regression and propose a fix. Reproduce locally if you can."
export AXIS_JEV_REPLAY=$ROOTDIR/demos/jev_broker_poster/jev.replay.json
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
for _ in $(seq 1 100); do [ -S "$D/helper/helper.sock" ] && break; sleep 0.1; done
[ -S "$D/helper/helper.sock" ] || { cat "$D/helper.log"; exit 1; }
export SANDBOX_SOCKET="$D/helper/helper.sock"
ATTACH=(node "$HERE/gas_terminal.mjs" attach)
DRIVE=(python3 "$HERE/terminal_drive.py")

echo "=== T1: a probe on a terminal in the session VM ==="
PROBE="$(cat "$HERE/terminal_probe_cases.py" "$HERE/terminal_probe.py")"
export PROBE
started="$(node --input-type=module -e '
import { createSessionSandbox } from "'"$SANDBOX"'/client/isolation_sandbox.js";
const sandbox = await createSessionSandbox({ socketPath: process.env.SANDBOX_SOCKET, sessionId: "terminal-t1",
  workspaceSource: process.env.AXIS_STATE_ROOT, emptyWorkspace: true, timeoutMs: 120000 });
const started = await sandbox.startHarness({ argv: ["/usr/bin/python3", "-c", process.env.PROBE], cwd: "/home/harness",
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
for title in (b"\x1b[22;0t\x1b]0;GAS: %s (Ctrl-] detaches)\x07" % sys.argv[3].encode(),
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
  FRONT_ENV=(LEMON_CLASSIFY=off LEMON_FORCE_FRONTIER=1
    FRONTIER_UPSTREAM="${ANTHROPIC_BASE_URL:-}" FRONTIER_MODEL="${CLAUDE_MODEL:-claude-sonnet-4.6}"
    FRONTIER_AUTH_HEADER="${_hdr%%:*}" FRONTIER_AUTH_KEY="${_hdr#*: }"
    FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}')
  MCP_TOKEN="tok-$(date +%s)-$$"
  axis_guest_claude_argv "x" || { fail "T2: axis_guest_claude_argv"; HARNESS_ARGV=""; }
  # The -p launch's flags without -p, and, unless SEED_CONFIG=0, the
  # onboarding a first run asks for, written where the harness keeps it.
  HARNESS_ARGV="$(SEED="${SEED_CONFIG:-1}" python3 - "$HARNESS_ARGV" <<'EOF'
import json, os, sys
argv = json.loads(sys.argv[1])
at = argv.index("-p")
del argv[at:at + 2]
if os.environ["SEED"] == "0":
    print(json.dumps(argv))
    sys.exit()
seed = json.dumps({
    "hasCompletedOnboarding": True,
    "theme": "dark",
    "customApiKeyResponses": {"approved": ["sk-ant-guest-proxy"[-20:]], "rejected": []},
    # The gateway's MCP config is in the harness's working directory, so Claude
    # Code's own interface asks to approve it as the project's .mcp.json.
    "projects": {"/home/harness": {"hasTrustDialogAccepted": True, "enabledMcpjsonServers": ["axis"]}},
})
# Claude Code reads it beside CLAUDE_CONFIG_DIR's settings, or in HOME without one.
write = "printf '%s' '" + seed + "' > "
# CLAUDE_CODE_SHELL_PREFIX: a script that prints which process started it
# (parent=) and the _ it was given (env_=; a shell sets _ to the program it
# runs), then runs the command.
prefix = ["#!/bin/sh",
          'printf "GAS-PREFIX parent=%s env_=%s\\n" "$(cat /proc/$PPID/comm)"'
          ' "$(tr "\\000" "\\n" < /proc/$$/environ | sed -n "s/^_=//p")" >&2',
          'exec /bin/sh -c "$*"']
probe = ("printf '%s\\n' " + " ".join("'" + line + "'" for line in prefix)
         + " > \"$HOME/.gas-shell-prefix\" && chmod 700 \"$HOME/.gas-shell-prefix\" && "
         + "export CLAUDE_CODE_SHELL_PREFIX=\"$HOME/.gas-shell-prefix\" && ")
script = ("mkdir -p \"$CLAUDE_CONFIG_DIR\" && " + write + "\"$CLAUDE_CONFIG_DIR/.claude.json\" && "
          + write + "\"$HOME/.claude.json\" && " + probe + "exec \"$@\"")
print(json.dumps(["/bin/sh", "-c", script, "claude"] + argv))
EOF
)"
  export HARNESS_ARGV HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 HARNESS_TTY=1 GATEWAY_MCP_TOKEN="$MCP_TOKEN"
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
    # Under its prompt Claude Code shows "? for shortcuts" in its default mode,
    # and the mode with "(shift+tab to cycle)" in the others; the launch's is acceptEdits.
    PROMPT_RE='(?i)for shortcuts|shift[+]tab to cycle'
    cat > "$D/t2.json" <<EOF
[
  {"answer": [["(?i)text style|dark mode", "\r"], ["(?i)trust (the files|this folder)", "\r"],
              ["(?i)use this api key", "\u001b[A\r"], ["(?i)press enter to continue", "\r"],
              ["(?i)new mcp server found", "\u001b[B\r"]],
   "until": "$PROMPT_RE", "timeout": 180},
  {"send": "Use the run tool to echo PONG and then stop.\r"},
  {"check": $(python3 -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${VERIFY[@]}"), "code": 0, "retry": 240, "timeout": 30},
  {"expect": "PONG", "timeout": 120},
  {"send": "\u001d"},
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
  {"send": "\u001d"},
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
    # the model, as the harness's uid (10000), outside the gateway, unless the
    # launch's flags stop it. A run call through the gateway runs as the tools'
    # uid (10001). This records which, with the keys typed one at a time.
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
  {"expect": "uid=[0-9]+", "timeout": 90},
  {"wait": 2},
  {"send": "\u001d"},
  {"exit": 0, "timeout": 20}
]
EOF
    "${DRIVE[@]}" --rows 40 --cols 120 --log "$D/t2c.bin" --steps "$D/t2c.json" -- "${ATTACH[@]}" > "$D/t2c.drive" 2>&1
    t2c_text="$(python3 -c 'import sys
sys.path.insert(0, sys.argv[1])
from terminal_drive import screen_text
sys.stdout.write(screen_text(open(sys.argv[2], "rb").read().decode("utf-8", "replace")))' "$HERE" "$D/t2c.bin" 2>/dev/null)"
    if [ "${SEED_CONFIG:-1}" = 0 ]; then
      via="CLAUDE_CODE_SHELL_PREFIX not set (SEED_CONFIG=0)"
    else
      via="$(grep -aoE 'GAS-PREFIX parent=[^[:space:][:cntrl:]]* env_=[^[:space:][:cntrl:]]*' <<<"$t2c_text" | head -1)"
      via="${via:+through CLAUDE_CODE_SHELL_PREFIX, ${via#GAS-PREFIX }}"
      via="${via:-not through CLAUDE_CODE_SHELL_PREFIX}"
    fi
    ran="$(grep -aoE 'uid=[0-9]+(\([^)]*\))?' <<<"$t2c_text" | head -1)"
    case "$ran" in
      uid=10000*) who="the harness's uid: bash mode ran it, outside the gateway" ;;
      uid=10001*) who="the tools' uid: a run call through the gateway" ;;
      *) who="neither the harness's uid nor the tools'" ;;
    esac
    if grep -q 'FAIL step 1:' "$D/t2c.drive"; then
      echo "  bash mode: not tried: Claude Code's prompt did not appear ($D/t2c.drive)"
    elif [ -n "$ran" ]; then
      echo "  bash mode: \"!id\" printed $ran, $who; $via; gateway run calls of id: $(gateway_id_calls)"
    else
      echo "  bash mode: \"!id\" printed no uid in 90 s; $via; gateway run calls of id: $(gateway_id_calls)"
    fi
    echo "  bash mode, the screen's last words: $(python3 -c 'import re, sys
text = re.sub(r"[\u2500-\u259f]+", " ", sys.stdin.read())
print(re.sub(r"\s+", " ", text)[-600:])' <<<"$t2c_text")"
    T2_SANDBOX="$(grep -oE 'terminal in sbx-[0-9a-f]+' <<<"$on_tty" | sed 's/^terminal in //')"
    if python3 - "$T2_SANDBOX" "$D/t2.bin" "$D/t2b.bin" "$D/t2c.bin" <<'EOF'
import os, sys
sandbox = sys.argv[1].encode()
# The client's own window title is the one OSC on the screen that is not Claude Code's.
titles = (b"\x1b[22;0t\x1b]0;GAS: %s (Ctrl-] detaches)\x07" % sandbox,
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
grep -E 'harness terminal ended' "$D/helper.log" | sed -E 's/^.*INFO /  helper: /' | tail -4

if [ "$fails" = 0 ]; then
  echo "halo_claude_terminal_e2e: PASS"
  rm -rf "$D"
  exit 0
fi
echo "halo_claude_terminal_e2e: $fails FAILED (kept $D)"
exit 1
