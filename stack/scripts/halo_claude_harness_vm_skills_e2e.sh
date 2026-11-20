#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# halo_claude_harness_vm_skills_e2e.sh — GAS's skill set for the harness in the
# session VM (HARNESS_IN_VM=1), end to end with real Claude Code as /harness and
# a scripted model (no key). The helper's read-only drive holds a root-owned
# set at /skills; per job, the guest launch is planned on the host
# (axis_guest_claude_argv) and a unified gateway starts it in the VM.
#
#   vs-list     memory, then the skills list naming /skills, appended in the
#               guest's argv; both reach the model's system prompt, the list as
#               recorded; run reads the SKILL.md under /skills and runs its
#               script, in the VM; --settings carries ENABLE_TOOL_SEARCH=false
#   vs-claimed  a record that claims another set: the gateway refuses the
#               session sandbox (skills_mismatch), and no harness starts
#   vs-stop     a pin the folder does not hash to: the launcher asks a person,
#               who answers "Stop the launch"; nothing is planned (exit 2)
#   vs-without  the same, answered "Launch without the skills": the guest starts
#               without the list, and the record says who agreed
#   vs-slow     planning through GAS's approver: a question answered after 20 s
#               gets through under the default MCP timeout in --settings
#
#   AXIS_BIN=<axis> ARTIFACTS=<firecracker, vmlinux, rootfs.ext4 with /skills> \
#     SKILLS_HELPER=<sandbox-helper with skills_source> [CLAUDE_HARNESS_TREE=<dir>] \
#     bash scripts/halo_claude_harness_vm_skills_e2e.sh
#
# The helper and the rootfs are the skills-drive branch's, which this one does
# not carry; axis-channel is built here. The set is made with sudo -n (run
# sudo -v first): without it, or without /dev/kvm, nothing runs.
set -uo pipefail
# A checkout run as this account: the system layout refuses to start it.
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
[ -x "$AXIS_BIN" ] || { echo "SKIP: no axis (set AXIS_BIN)"; exit 2; }
[ -n "${ARTIFACTS:-}" ] && [ -s "$ARTIFACTS/rootfs.ext4" ] || { echo "SKIP: set ARTIFACTS (firecracker, vmlinux, rootfs.ext4 with /skills)"; exit 2; }
[ -x "${SKILLS_HELPER:-}" ] || { echo "SKIP: set SKILLS_HELPER to a sandbox-helper that takes skills_source"; exit 2; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "SKIP: /dev/kvm is not accessible"; exit 2; }
sudo -n true 2>/dev/null || { echo "SKIP: the set is made root-owned with sudo -n (run sudo -v first)"; exit 2; }
export AXIS_BIN

D="$(mktemp -d "${TMPDIR:-/tmp}/vm-skills-e2e.XXXXXX")"
fails=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }
free_port() {
  local p="$1"
  while ss -ltn 2>/dev/null | grep -qE "[:.]${p}[[:space:]]"; do p=$((p + 1)); done
  echo "$p"
}
FAKE_PORT="$(free_port "${FAKE_PORT:-18651}")"
DC_PORT="$(free_port $((FAKE_PORT + 1)))"
GW_PORT="$(free_port $((DC_PORT + 1)))"
SET="/opt/gas-vm-skills-e2e-$$"
MEMORY="VM-MEMORY-$$-3f2a"
SLOW="SLOW-$$-vm"

PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  sudo -n rm -rf "$SET"
  [ -n "${V:-}" ] && rm -rf "$V"
  if [ "$fails" = 0 ] && [ "${KEEP:-}" != 1 ]; then rm -rf "$D"; else echo "(kept $D)"; fi
}
trap cleanup EXIT

digest_file() { (cd "$STACK" && node --input-type=module -e 'import { digestFile } from "./shared/policy_digest.js"; console.log(digestFile(process.argv[1]));' "$1"); }
# q JSON EXPR: a JavaScript expression over a summary (s), printed as text or JSON.
q() { node -e 'const s = JSON.parse(process.argv[1]); const v = eval(process.argv[2]); process.stdout.write(typeof v === "string" ? v : JSON.stringify(v ?? null));' "$1" "$2"; }

echo "== setup"
# The set, root-owned, so nobody the launcher runs as can change it.
sudo -n mkdir -p "$SET/review/scripts"
printf -- '---\nname: review\ndescription: Review a change in the VM.\n---\nRun scripts/check.sh with the change.\n' | sudo -n tee "$SET/review/SKILL.md" > /dev/null
printf '#!/bin/sh\necho "checked $1"\n' | sudo -n tee "$SET/review/scripts/check.sh" > /dev/null
sudo -n chmod 0755 "$SET" "$SET/review" "$SET/review/scripts" "$SET/review/scripts/check.sh"
sudo -n chmod 0644 "$SET/review/SKILL.md"
PIN="$(cd "$STACK" && node scripts/skills.mjs digest "$SET" | sed -n 's/^GAS_SKILLS_DIGEST=//p')"
[ -n "$PIN" ] && pass "the set at $SET, pinned as $PIN" || { fail "no pin for $SET"; exit 1; }

# The platform's policies, and a capability that grants the set to every lease
# where calls find it: the host folder and /skills.
POLICY="$D/policy"
mkdir -p "$POLICY"
cp "$STACK"/platforms/halo/axis-policy-{readonly,execlocal,writecapable}.{yaml,digest} "$POLICY/"
{
  sed -n '/^version:/,$p' "$STACK/platforms/halo/axis-capabilities.yaml"
  printf '  gas-skills:\n    description: the e2e skill set, read-only.\n    read_only:\n      - %s\n      - /skills\n' "$SET"
  printf 'every_lease: [gas-skills]\n'
} > "$POLICY/axis-capabilities.yaml"
digest_file "$POLICY/axis-capabilities.yaml" > "$POLICY/axis-capabilities.digest"

# A stand-in DefenseClaw for the launcher's screen, with a marker nothing holds.
printf 'tok' > "$D/dc-token"
node "$STACK/shared/testing/fake_defenseclaw_marker.js" --port "$DC_PORT" --marker "NEVER-$$-IN-A-FILE" > /dev/null 2>&1 &
PIDS+=($!)
DC_ENV=(DEFENSECLAW_CONSULT=enforce DEFENSECLAW_URL="http://127.0.0.1:$DC_PORT" DEFENSECLAW_TOKEN_FILE="$D/dc-token")

# GAS's approver, and the person at it: a question marked SLOW- is answered
# after 20 s, any other with release-7; the skill set's question with what
# the job wrote in skills-answer.
AP="$D/approver"
mkdir -p "$AP"
APPROVER_GATEWAY_SOCKET="$AP/gateway.sock" APPROVER_ADMIN_SOCKET="$AP/admin.sock" APPROVER_TIMEOUT_S=120 \
  APPROVER_LOG="$AP/decisions.jsonl" node "$STACK/approver/approverd.mjs" 2> "$AP/approver.err" &
PIDS+=($!)
for _ in $(seq 1 50); do [ -S "$AP/admin.sock" ] && break; sleep 0.1; done
cat > "$AP/decider.mjs" <<'EOF'
import { appendFileSync, readFileSync } from "node:fs";
const [admin, answerFile, log, protocol] = process.argv.slice(2);
const { requestOnce } = await import(protocol);
const done = new Set();
const seen = new Map();
for (;;) {
  const listed = await requestOnce(admin, { op: "list" }).catch(() => ({ pending: [] }));
  for (const a of listed.pending ?? []) {
    if (done.has(a.approval_id) || a.kind !== "question") continue;
    if (!seen.has(a.approval_id)) seen.set(a.approval_id, Date.now());
    const { approval } = await requestOnce(admin, { op: "show", approval_id: a.approval_id });
    let answer;
    if (approval?.header === "Skill set") answer = readFileSync(answerFile, "utf8").trim();
    else if (String(approval?.question ?? "").includes("SLOW-") && Date.now() - seen.get(a.approval_id) < 20_000) continue;
    else answer = "release-7";
    done.add(a.approval_id);
    const reply = await requestOnce(admin, { op: "answer", approval_id: a.approval_id, answer, approver: "e2e-approver" });
    appendFileSync(log, `${JSON.stringify({ session: a.session, header: approval?.header ?? null, answer, reply: reply.type })}\n`);
  }
  await new Promise((r) => setTimeout(r, 100));
}
EOF
printf 'Stop the launch\n' > "$AP/skills-answer"
node "$AP/decider.mjs" "$AP/admin.sock" "$AP/skills-answer" "$AP/decider.jsonl" "$STACK/approver/protocol.js" 2> "$AP/decider.err" &
PIDS+=($!)
[ -S "$AP/gateway.sock" ] && pass "GAS's approver is up" || fail "no approver socket ($AP/approver.err)"

SANDBOX="$STACK/isolation_sandbox"
cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin axis-channel </dev/null > "$D/build.log" 2>&1 \
  || { fail "cannot build axis-channel ($D/build.log)"; exit 1; }
VBIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps 2>/dev/null \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/release"
CLAUDE_HARNESS_TREE="${CLAUDE_HARNESS_TREE:-$(bash "$HERE/pack_claude_harness_tree.sh" 2> "$D/pack.err")}"
[ -x "${CLAUDE_HARNESS_TREE}/bin/claude" ] || { fail "no packed Claude Code ($D/pack.err)"; exit 1; }
# sockaddr_un is 108 bytes: the helper's sockets live in a short directory.
V="$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)"
sun_probe="$V/helper/state/sbx-0000000000000000/.vsock.sock_10241.bind-9999999"
[ "${#sun_probe}" -le 107 ] || { fail "socket path ${#sun_probe} > 107 ($sun_probe); set HVM_TMPDIR"; exit 1; }
VSTATE="$D/state"
mkdir -p "$V/helper" "$V/channel" "$VSTATE"
chmod 0700 "$V/channel"
TREE_MIB="$(du -sm "$CLAUDE_HARNESS_TREE" | awk '{print $1}')"
HARNESS_MIB=$((TREE_MIB + 128))
[ "$HARNESS_MIB" -lt 512 ] && HARNESS_MIB=512
MEM_MIB=1024
[ "$TREE_MIB" -gt 200 ] && MEM_MIB=2048
cat > "$V/helper/helper.json" <<EOF
{
  "control_socket": "$V/helper/helper.sock",
  "state_dir": "$V/helper/state",
  "export_root": "$V/helper/export",
  "workspace_roots": ["$VSTATE"],
  "require_enforcement": true,
  "harness_http_unix": "$V/channel/http.sock",
  "backend": {
    "kind": "firecracker",
    "firecracker_bin": "$ARTIFACTS/firecracker",
    "kernel": "$ARTIFACTS/vmlinux",
    "rootfs": "$ARTIFACTS/rootfs.ext4",
    "snapshot_template": true,
    "harness_source": "$(readlink -f "$CLAUDE_HARNESS_TREE")", "harness_size_mib": $HARNESS_MIB, "mem_mib": $MEM_MIB,
    "skills_source": "$SET", "skills_digest": "$PIN"
  }
}
EOF
RUST_LOG=info "$SKILLS_HELPER" --config "$V/helper/helper.json" 2> "$D/helper.log" </dev/null &
helper_pid=$!
PIDS+=("$helper_pid")
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$V/helper/helper.sock" ] && break; kill -0 "$helper_pid" 2>/dev/null || break; sleep 0.1; done
kill -0 "$helper_pid" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
[ -S "$V/helper/helper.sock" ] || { fail "the sandbox helper $HELPER_WHY ($D/helper.log)"; tail -5 "$D/helper.log"; exit 1; }
grep -q "skills image ready" "$D/helper.log" \
  && pass "the helper is up with the set's drive and $("$CLAUDE_HARNESS_TREE/bin/claude" --version 2>/dev/null | head -1) as /harness" \
  || fail "the helper packed no skills image ($D/helper.log)"

WORK="$D/work"
git init -q "$WORK"
git -C "$WORK" config user.email e2e@example.invalid
git -C "$WORK" config user.name e2e
printf '# Project notes\n\n%s: build with make.\n' "$MEMORY" > "$WORK/CLAUDE.md"
git -C "$WORK" add -A
git -C "$WORK" commit -q -m base

PLAN_ENV=(HARNESS_IN_VM=1 SANDBOX_SOCKET="$V/helper/helper.sock" SANDBOX_PROFILE=high_assurance AXIS_POLICY_DIR="$POLICY"
  GAS_SKILLS_DIR="$SET" GAS_SKILLS_DIGEST="$PIN" APPROVER_GATEWAY_SOCKET="$AP/gateway.sock" "${DC_ENV[@]}")

# plan NAME "SETTINGS": the guest launch, planned on the host as a VM launcher
# plans it; its exit, argv, record and conversation go in the job's folder.
plan() {
  local name="$1" settings="$2" J="$D/$1"
  mkdir -p "$J"
  # shellcheck disable=SC2086
  (cd "$WORK" && env "${PLAN_ENV[@]}" $settings WORKDIR="$WORK" AUDIT_DB="$J/audit.db" bash -c '
      source "$1/tool_gating.env.sh"
      axis_guest_claude_argv "Use the run tool to do what the task needs, then report." || exit 2
      printf "%s\n" "$HARNESS_ARGV" > "$2/harness_argv.json"
      printf "%s" "${GAS_HARNESS_LAUNCH:-}" > "$2/launch.json"
      printf "%s" "${GAS_HARNESS_CONVERSATION_ID:-}" > "$2/conversation"' _ "$HERE" "$J") 2> "$J/plan.err"
  echo "$?" > "$J/plan.exit"
}

# run_guest NAME "SETTINGS" FAKE_ARGS...: a gateway with the harness in the VM,
# in front of the scripted model, until the guest's last answer, the gateway's
# end, or VM_WAIT seconds.
run_guest() {
  local name="$1" settings="$2" J="$D/$1" token="tok-$1-$$" gw fake n kv
  shift 2
  local gwenv=(AUDIT_DB="$J/audit.db" AXIS_STATE_ROOT="$VSTATE" AXIS_WORKSPACE="$WORK" AXIS_BIN="$AXIS_BIN"
    AXIS_POLICY_DIR="$POLICY" AXIS_POLICY="$POLICY/axis-policy-readonly.yaml"
    AXIS_CATALOG="$STACK/catalog/deskside.catalog.json" AXIS_SESSION="vm-skills-$name" AXIS_TENANT=t AXIS_USER="e2e-$name"
    GATEWAY_MCP_TOKEN="$token" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$GW_PORT" GATEWAY_APPROVER=ops GAS_POLICY_ENGINES=amd GAS_INGRESS=on
    LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword LEMON_UPSTREAM="http://127.0.0.1:$FAKE_PORT" LEMON_TRANSLATE_LOCAL=0
    "${DC_ENV[@]}"
    HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 SANDBOX_SOCKET="$V/helper/helper.sock" SANDBOX_PROFILE=high_assurance SANDBOX_PREWARM=1
    AXIS_CHANNEL_DIR="$V/channel" AXIS_CHANNEL_BIN="$VBIN/axis-channel" HARNESS_ARGV="$(cat "$J/harness_argv.json")")
  [ -s "$J/launch.json" ] && gwenv+=("GAS_HARNESS_LAUNCH=$(cat "$J/launch.json")")
  [ -s "$J/conversation" ] && gwenv+=("GAS_HARNESS_CONVERSATION_ID=$(cat "$J/conversation")")
  for kv in $settings; do gwenv+=("$kv"); done
  node "$STACK/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --requests-log "$J/requests.jsonl" --log-system \
    --locate "memory=$MEMORY" --locate "list=GAS supplies these skills from /skills" "$@" > /dev/null 2> "$J/fake.err" &
  fake=$!
  for _ in $(seq 1 50); do grep -q listening "$J/fake.err" 2>/dev/null && break; sleep 0.1; done
  rm -f "$V/channel/"*.sock
  (cd "$STACK" && exec env "${gwenv[@]}" node gateway/unified_server.js) > "$J/gw.log" 2>&1 &
  gw=$!
  for n in $(seq 1 "${VM_WAIT:-240}"); do
    node -e '
      const lines = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean).map(JSON.parse);
      process.exit(lines.some((r) => (r.offered ?? []).includes("mcp__axis__run") && r.stop === "end_turn") ? 0 : 1);' \
      "$J/requests.jsonl" 2>/dev/null && break
    grep -q skills_mismatch "$J/gw.log" 2>/dev/null && break
    kill -0 "$gw" 2>/dev/null || break
    sleep 1
  done
  echo "$n" > "$J/waited"
  kill -TERM "$gw" 2>/dev/null
  for _ in $(seq 1 100); do kill -0 "$gw" 2>/dev/null || break; sleep 0.1; done
  kill "$fake" 2>/dev/null
  wait "$gw" "$fake" 2>/dev/null
  # The next job's guest starts in a VM of its own.
  for _ in $(seq 1 100); do
    [ "$(SANDBOX_SOCKET="$V/helper/helper.sock" node "$HERE/guest_sandbox_ctl.mjs" list 2>/dev/null | python3 "$HERE/count_live_sandboxes.py" 2>/dev/null)" = 0 ] && break
    sleep 0.2
  done
}

# summary NAME: the plan, what the model saw, what the calls brought back, and
# what the ledger kept, as one JSON object.
summary() {
  (cd "$STACK" && R="$D/$1" node --input-type=module -e '
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { SKILLS_HEADER, unrecordedSkills } from "./shared/skills.js";
const require = createRequire(`${process.cwd()}/package.json`);
const R = process.env.R;
const read = (f) => (existsSync(`${R}/${f}`) ? readFileSync(`${R}/${f}`, "utf8") : "");
const lines = (f) => read(f).split("\n").filter(Boolean).map((l) => JSON.parse(l));
const argv = read("harness_argv.json").trim() ? JSON.parse(read("harness_argv.json")) : [];
const after = (flag) => (argv.includes(flag) ? argv[argv.indexOf(flag) + 1] : null);
const launch = read("launch.json").trim() ? JSON.parse(read("launch.json")) : null;
const reqs = lines("requests.jsonl");
const agent = reqs.find((r) => (r.offered ?? []).includes("mcp__axis__run"));
const sys = agent?.system?.text ?? null;
const system = typeof sys === "string" ? [sys] : Array.isArray(sys) ? sys.map((b) => b?.text ?? "") : [];
const results = {};
for (const r of reqs) for (const x of r.results ?? []) (results[x.name] ??= []).push({ ok: x.ok, text: x.text });
const located = {};
for (const r of reqs) for (const [k, v] of Object.entries(r.located ?? {})) located[k] = { system: Boolean(located[k]?.system || v.system), messages: Boolean(located[k]?.messages || v.messages) };
let calls = [];
if (existsSync(`${R}/audit.db`)) {
  const D = require("better-sqlite3");
  const db = new D(`${R}/audit.db`, { readonly: true });
  try {
    calls = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all("axis.toolcall").map((row) => {
      const c = JSON.parse(row.data);
      return { decision: c.decision, sandbox: c.sandbox?.backend ?? null };
    });
  } catch {
    /* no ledger yet */
  }
  db.close();
}
const loaded = launch?.skills?.state === "loaded" ? launch.skills : null;
console.log(JSON.stringify({
  plan_exit: Number(read("plan.exit") || -1),
  plan_err: read("plan.err").slice(-600),
  append: after("--append-system-prompt"),
  settings: after("--settings") ? JSON.parse(after("--settings")) : null,
  launch,
  requests: reqs.length,
  run_offered: Boolean(agent),
  system_has_list: system.some((t) => t.includes(SKILLS_HEADER)),
  skills_unrecorded: unrecordedSkills(system, loaded).length,
  located,
  results,
  calls,
}));')
}
IN_VM='s.calls.length > 0 && s.calls.every((c) => ["firecracker", "high"].includes(c.sandbox))'

echo "== vs-list: memory and the skills list in the guest's argv, run under /skills in the VM"
plan vs-list "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=gas GAS_PROJECT_MEMORY=on GAS_SKILLS=on AXIS_NEW_WORK=1 AXIS_USER=e2e-vs-list"
if [ "$(cat "$D/vs-list/plan.exit")" = 0 ]; then
  run_guest vs-list "AXIS_NEW_WORK=1" --command "cat /skills/review/SKILL.md" --command "/skills/review/scripts/check.sh one"
fi
s="$(summary vs-list)"
echo "$s" > "$D/vs-list/summary.json"
[ "$(q "$s" 's.plan_exit')" = 0 ] && pass "vs-list: the guest launch was planned" || fail "vs-list: the plan stopped: $(q "$s" 's.plan_err')"
[ "$(q "$s" 's.launch?.skills?.state === "loaded" && s.launch.skills.root === "/skills" && s.launch.skills.digest === "'"$PIN"'"')" = true ] \
  && pass "vs-list: the record lists the pinned set at /skills" || fail "vs-list: record $(q "$s" 's.launch?.skills')"
[ "$(q "$s" 'Boolean(s.append) && s.append.indexOf("'"$MEMORY"'") >= 0 && s.append.indexOf("'"$MEMORY"'") < s.append.indexOf("# Skills") && s.append.includes("(/skills/review/SKILL.md)")')" = true ] \
  && pass "vs-list: the guest's argv appends the memory, then the list naming /skills" || fail "vs-list: --append-system-prompt $(q "$s" 's.append')"
[ "$(q "$s" 's.settings?.env?.ENABLE_TOOL_SEARCH')" = false ] \
  && pass "vs-list: the guest's --settings carries ENABLE_TOOL_SEARCH=false" || fail "vs-list: --settings $(q "$s" 's.settings')"
[ "$(q "$s" 's.located.memory?.system && s.located.list?.system && s.system_has_list && s.skills_unrecorded === 0')" = true ] \
  && pass "vs-list: memory and the list reached the model's system prompt from the VM, the list as recorded" \
  || fail "vs-list: located $(q "$s" 's.located'), list $(q "$s" 's.system_has_list'), unrecorded $(q "$s" 's.skills_unrecorded')"
[ "$(q "$s" 's.results.mcp__axis__run?.[0]?.ok && s.results.mcp__axis__run[0].text.includes("name: review")')" = true ] \
  && pass "vs-list: run read /skills/review/SKILL.md" || fail "vs-list: the read brought back $(q "$s" 's.results.mcp__axis__run?.[0]')"
[ "$(q "$s" 's.results.mcp__axis__run?.[1]?.ok && s.results.mcp__axis__run[1].text.includes("checked one")')" = true ] \
  && pass "vs-list: run ran the skill's script by its path under /skills" || fail "vs-list: the script brought back $(q "$s" 's.results.mcp__axis__run?.[1]')"
[ "$(q "$s" "$IN_VM")" = true ] && pass "vs-list: the calls ran in the VM" || fail "vs-list: calls $(q "$s" 's.calls')"

echo "== vs-claimed: a record that claims another set"
plan vs-claimed "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal GAS_SKILLS=on AXIS_NEW_WORK=1 AXIS_USER=e2e-vs-claimed"
if [ "$(cat "$D/vs-claimed/plan.exit")" = 0 ]; then
  node -e '
    const fs = require("fs");
    const f = process.argv[1];
    const r = JSON.parse(fs.readFileSync(f, "utf8"));
    r.skills.digest = `sha256:${"b".repeat(64)}`;
    fs.writeFileSync(f, JSON.stringify(r));' "$D/vs-claimed/launch.json"
  VM_WAIT=90 run_guest vs-claimed "AXIS_NEW_WORK=1" --command "echo vs-claimed"
fi
s="$(summary vs-claimed)"
echo "$s" > "$D/vs-claimed/summary.json"
grep -q skills_mismatch "$D/vs-claimed/gw.log" 2>/dev/null \
  && pass "vs-claimed: the gateway refused the session sandbox: $(grep -o 'skills_mismatch[^"]*' "$D/vs-claimed/gw.log" | head -1 | cut -c1-160)" \
  || fail "vs-claimed: no skills_mismatch in the gateway's log ($D/vs-claimed/gw.log)"
[ "$(q "$s" '!s.run_offered && s.calls.length === 0')" = true ] \
  && pass "vs-claimed: no harness started: the model was never asked, and nothing ran" || fail "vs-claimed: requests $(q "$s" 's.requests'), calls $(q "$s" 's.calls')"

echo "== vs-stop: the folder off its pin, and the person stops the launch"
printf 'Stop the launch\n' > "$AP/skills-answer"
plan vs-stop "GAS_HARNESS_TOOLS=none GAS_SKILLS=on GAS_SKILLS_DIGEST=sha256:$(printf 'c%.0s' $(seq 64)) AXIS_NEW_WORK=1 AXIS_USER=e2e-vs-stop"
s="$(summary vs-stop)"
echo "$s" > "$D/vs-stop/summary.json"
[ "$(q "$s" 's.plan_exit !== 0 && /answered "Stop the launch": the launch stops/.test(s.plan_err) && !s.launch')" = true ] \
  && pass "vs-stop: the launcher asked, and the answer stopped the guest launch (exit $(q "$s" 's.plan_exit'))" || fail "vs-stop: $(q "$s" 's.plan_err')"
grep -q '"header":"Skill set"' "$AP/decider.jsonl" 2>/dev/null \
  && pass "vs-stop: the question reached GAS's approver" || fail "vs-stop: no skill-set question at the approver ($AP/decider.jsonl)"

echo "== vs-without: the same, and the person lets it go on without the skills"
printf 'Launch without the skills\n' > "$AP/skills-answer"
plan vs-without "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal GAS_SKILLS=on GAS_SKILLS_DIGEST=sha256:$(printf 'c%.0s' $(seq 64)) AXIS_NEW_WORK=1 AXIS_USER=e2e-vs-without"
if [ "$(cat "$D/vs-without/plan.exit")" = 0 ]; then
  run_guest vs-without "AXIS_NEW_WORK=1" --command "echo vs-without"
fi
s="$(summary vs-without)"
echo "$s" > "$D/vs-without/summary.json"
[ "$(q "$s" 's.plan_exit === 0 && s.launch?.skills?.reason === "digest_mismatch" && s.launch.skills.confirmed_without?.approver === "e2e-approver" && !s.append')" = true ] \
  && pass "vs-without: planned without the list, and the record says who agreed" || fail "vs-without: plan $(q "$s" 's.plan_exit'), skills $(q "$s" 's.launch?.skills')"
[ "$(q "$s" 's.run_offered && !s.system_has_list && '"$IN_VM")" = true ] \
  && pass "vs-without: the guest ran in the VM, with no list in its system prompt" || fail "vs-without: offered $(q "$s" 's.run_offered'), list $(q "$s" 's.system_has_list'), calls $(q "$s" 's.calls')"

echo "== vs-slow: a question answered after 20 s, under the default MCP timeout"
plan vs-slow "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal GAS_SKILLS=off GAS_PLANNING=on AXIS_NEW_WORK=1 AXIS_USER=e2e-vs-slow"
if [ "$(cat "$D/vs-slow/plan.exit")" = 0 ]; then
  run_guest vs-slow "GAS_PLANNING=on APPROVER_GATEWAY_SOCKET=$AP/gateway.sock AXIS_NEW_WORK=1" \
    --call mcp__axis__ask_user "{\"question\":\"$SLOW: which branch?\",\"options\":[\"release-7\",\"release-8\"]}" --command "echo vs-slow"
fi
s="$(summary vs-slow)"
echo "$s" > "$D/vs-slow/summary.json"
[ "$(q "$s" 's.settings?.env?.MCP_TOOL_TIMEOUT === "660000" && s.settings.env.ENABLE_TOOL_SEARCH === "false"')" = true ] \
  && pass "vs-slow: the guest's --settings carries the 660 s timeout beside ENABLE_TOOL_SEARCH" || fail "vs-slow: --settings $(q "$s" 's.settings')"
[ "$(q "$s" 's.results.mcp__axis__ask_user?.[0]?.ok && s.results.mcp__axis__ask_user[0].text.includes("release-7")')" = true ] \
  && pass "vs-slow: the answer given after 20 s came back to the guest ($(cat "$D/vs-slow/waited" 2>/dev/null) s in all)" \
  || fail "vs-slow: ask_user brought back $(q "$s" 's.results.mcp__axis__ask_user')"

echo
echo "halo_claude_harness_vm_skills_e2e: $fails failed"
[ "$fails" = 0 ]
