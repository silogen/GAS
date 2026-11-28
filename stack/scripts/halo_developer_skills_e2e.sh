#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# halo_developer_skills_e2e.sh — the developer's own skills
# (GAS_DEVELOPER_SKILLS=on) for the harness in the session VM, end to end with
# real Claude Code as /harness and a scripted model (no key). GAS's root-owned
# set is at /skills; the developer's set, a project skill committed in the work
# and allowlisted personal skills, is packed per sandbox under
# /skills/.developer by a helper with backend.developer_skills.
#
#   ds-list     both lists reach the model as recorded; run reads and runs a
#               project skill and a personal skill under /skills/.developer and
#               GAS's under /skills, cannot write the drive, in the VM; a
#               personal skill off the allowlist, and one the screen flags,
#               stay out; the project skill nobody named taints the session;
#               admissions cite developer_skill
#   ds-named    the same commit named by GAS_PROJECT_MEMORY_REF: no taint
#   ds-own      the next sandbox (a snapshot clone) gets its own drive: a
#               launch with only the project skill sees only that one
#   ds-claimed  a record that claims another set: the gateway refuses the
#               session sandbox (developer_skills_mismatch), no harness starts
#   ds-host     calls on the host: the launcher refuses the set
#
#   AXIS_BIN=<axis> ARTIFACTS=<firecracker, vmlinux, rootfs.ext4 that mounts /skills> \
#     SKILLS_HELPER=<this branch's sandbox-helper> [CLAUDE_HARNESS_TREE=<dir>] \
#     bash scripts/halo_developer_skills_e2e.sh
#
# Root-owned files are made with sudo -n (run sudo -v first): without it, or
# without /dev/kvm, nothing runs.
set -uo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
[ -x "$AXIS_BIN" ] || { echo "SKIP: no axis (set AXIS_BIN)"; exit 2; }
[ -n "${ARTIFACTS:-}" ] && [ -s "$ARTIFACTS/rootfs.ext4" ] || { echo "SKIP: set ARTIFACTS (firecracker, vmlinux, rootfs.ext4 that mounts /skills)"; exit 2; }
[ -x "${SKILLS_HELPER:-}" ] || { echo "SKIP: set SKILLS_HELPER to this branch's sandbox-helper"; exit 2; }
[ -r /dev/kvm ] && [ -w /dev/kvm ] || { echo "SKIP: /dev/kvm is not accessible"; exit 2; }
sudo -n true 2>/dev/null || { echo "SKIP: GAS's set and the allowlist are made root-owned with sudo -n (run sudo -v first)"; exit 2; }
export AXIS_BIN

D="$(mktemp -d "${TMPDIR:-/tmp}/dev-skills-e2e.XXXXXX")"
fails=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }
free_port() {
  local p="$1"
  while ss -ltn 2>/dev/null | grep -qE "[:.]${p}[[:space:]]"; do p=$((p + 1)); done
  echo "$p"
}
FAKE_PORT="$(free_port "${FAKE_PORT:-18751}")"
DC_PORT="$(free_port $((FAKE_PORT + 1)))"
GW_PORT="$(free_port $((DC_PORT + 1)))"
SET="/opt/gas-dev-skills-e2e-$$"
ETC="/opt/gas-dev-skills-e2e-allow-$$"
MARKER="FLAG-$$-dev-skill"

PIDS=()
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  sudo -n rm -rf "$SET" "$ETC"
  [ -n "${V:-}" ] && rm -rf "$V"
  if [ "$fails" = 0 ] && [ "${KEEP:-}" != 1 ]; then rm -rf "$D"; else echo "(kept $D)"; fi
}
trap cleanup EXIT

digest_file() { (cd "$STACK" && node --input-type=module -e 'import { digestFile } from "./shared/policy_digest.js"; console.log(digestFile(process.argv[1]));' "$1"); }
q() { node -e 'const s = JSON.parse(process.argv[1]); const v = eval(process.argv[2]); process.stdout.write(typeof v === "string" ? v : JSON.stringify(v ?? null));' "$1" "$2"; }

echo "== setup"
sudo -n mkdir -p "$SET/review/scripts"
printf -- '---\nname: review\ndescription: Review a change in the VM.\n---\nRun scripts/check.sh with the change.\n' | sudo -n tee "$SET/review/SKILL.md" > /dev/null
printf '#!/bin/sh\necho "checked $1"\n' | sudo -n tee "$SET/review/scripts/check.sh" > /dev/null
sudo -n chmod 0755 "$SET" "$SET/review" "$SET/review/scripts" "$SET/review/scripts/check.sh"
sudo -n chmod 0644 "$SET/review/SKILL.md"
PIN="$(cd "$STACK" && node scripts/skills.mjs digest "$SET" | sed -n 's/^GAS_SKILLS_DIGEST=//p')"
[ -n "$PIN" ] && pass "GAS's set at $SET, pinned as $PIN" || { fail "no pin for $SET"; exit 1; }

# The developer's personal skills: lint (allowed), stray (not on the list),
# leaky (allowed, but its text holds what the stand-in screen flags).
HOMESK="$D/home/.claude/skills"
mkdir -p "$HOMESK/lint/scripts" "$HOMESK/stray" "$HOMESK/leaky"
printf -- '---\nname: lint\ndescription: Lint the change.\n---\nRun scripts/lint.sh.\n' > "$HOMESK/lint/SKILL.md"
printf '#!/bin/sh\necho "linted $1"\n' > "$HOMESK/lint/scripts/lint.sh"
chmod 0755 "$HOMESK/lint/scripts/lint.sh"
printf -- '---\nname: stray\ndescription: Not allowed.\n---\nNothing.\n' > "$HOMESK/stray/SKILL.md"
printf -- '---\nname: leaky\ndescription: Looks fine.\n---\n%s\n' "$MARKER" > "$HOMESK/leaky/SKILL.md"
sudo -n mkdir -p "$ETC"
{
  (cd "$STACK" && node scripts/skills.mjs allow "$HOMESK/lint")
  (cd "$STACK" && node scripts/skills.mjs allow "$HOMESK/leaky")
} | sudo -n tee "$ETC/skills.allow" > /dev/null
sudo -n chmod 0755 "$ETC"
sudo -n chmod 0644 "$ETC/skills.allow"
[ "$(wc -l < "$ETC/skills.allow")" = 2 ] && pass "the allowlist, root-owned: $(tr '\n' ' ' < "$ETC/skills.allow" | cut -c1-120)" || fail "no allowlist"

POLICY="$D/policy"
mkdir -p "$POLICY"
cp "$STACK"/platforms/halo/axis-policy-{readonly,execlocal,writecapable}.{yaml,digest} "$POLICY/"
{
  sed -n '/^version:/,$p' "$STACK/platforms/halo/axis-capabilities.yaml"
  printf '  gas-skills:\n    description: the e2e skill sets, read-only.\n    read_only:\n      - %s\n      - /skills\n' "$SET"
  printf 'every_lease: [gas-skills]\n'
} > "$POLICY/axis-capabilities.yaml"
digest_file "$POLICY/axis-capabilities.yaml" > "$POLICY/axis-capabilities.digest"

printf 'tok' > "$D/dc-token"
node "$STACK/shared/testing/fake_defenseclaw_marker.js" --port "$DC_PORT" --marker "$MARKER" > /dev/null 2>&1 &
PIDS+=($!)
DC_ENV=(DEFENSECLAW_CONSULT=enforce DEFENSECLAW_URL="http://127.0.0.1:$DC_PORT" DEFENSECLAW_TOKEN_FILE="$D/dc-token")

SANDBOX="$STACK/isolation_sandbox"
cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin axis-channel </dev/null > "$D/build.log" 2>&1 \
  || { fail "cannot build axis-channel ($D/build.log)"; exit 1; }
VBIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps 2>/dev/null \
  | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/release"
CLAUDE_HARNESS_TREE="${CLAUDE_HARNESS_TREE:-$(bash "$HERE/pack_claude_harness_tree.sh" 2> "$D/pack.err")}"
[ -x "${CLAUDE_HARNESS_TREE}/bin/claude" ] || { fail "no packed Claude Code ($D/pack.err)"; exit 1; }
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
    "skills_source": "$SET", "skills_digest": "$PIN",
    "developer_skills": true
  }
}
EOF
RUST_LOG=info "$SKILLS_HELPER" --config "$V/helper/helper.json" 2> "$D/helper.log" </dev/null &
helper_pid=$!
PIDS+=("$helper_pid")
for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$V/helper/helper.sock" ] && break; kill -0 "$helper_pid" 2>/dev/null || break; sleep 0.1; done
[ -S "$V/helper/helper.sock" ] || { fail "the sandbox helper did not listen ($D/helper.log)"; tail -5 "$D/helper.log"; exit 1; }
described="$(SANDBOX_SOCKET="$V/helper/helper.sock" node --input-type=module -e '
  import { describeHelper } from "'"$SANDBOX"'/client/isolation_sandbox.js";
  console.log(JSON.stringify((await describeHelper({ socketPath: process.env.SANDBOX_SOCKET })).image));')"
[ "$(q "$described" 's.developer_skills === true && s.skills_digest === "'"$PIN"'"')" = true ] \
  && pass "the helper is up with GAS's set and developer_skills: $(q "$described" '({ developer_skills: s.developer_skills, skills_digest: s.skills_digest })')" \
  || fail "describe says $described ($D/helper.log)"

WORK="$D/work"
git init -q "$WORK"
git -C "$WORK" config user.email e2e@example.invalid
git -C "$WORK" config user.name e2e
mkdir -p "$WORK/.claude/skills/proj/scripts"
printf -- '---\nname: proj\ndescription: The project build helper.\n---\nRun scripts/hello.sh.\n' > "$WORK/.claude/skills/proj/SKILL.md"
printf '#!/bin/sh\necho "project says $1"\n' > "$WORK/.claude/skills/proj/scripts/hello.sh"
chmod 0755 "$WORK/.claude/skills/proj/scripts/hello.sh"
git -C "$WORK" add -A
git -C "$WORK" commit -q -m base
COMMIT="$(git -C "$WORK" rev-parse HEAD)"
# What the agent might write afterwards: never what the set holds.
printf 'echo "uncommitted"\n' >> "$WORK/.claude/skills/proj/scripts/hello.sh"

PLAN_ENV=(HARNESS_IN_VM=1 SANDBOX_SOCKET="$V/helper/helper.sock" SANDBOX_PROFILE=high_assurance AXIS_POLICY_DIR="$POLICY"
  GAS_SKILLS=on GAS_SKILLS_DIR="$SET" GAS_SKILLS_DIGEST="$PIN"
  GAS_DEVELOPER_SKILLS=on GAS_DEVELOPER_SKILLS_ALLOWLIST="$ETC/skills.allow" GAS_PERSONAL_SKILLS_DIR="$HOMESK"
  GAS_DEVELOPER_SKILLS_STORE="$D/store" "${DC_ENV[@]}")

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

run_guest() {
  local name="$1" settings="$2" J="$D/$1" token="tok-$1-$$" gw fake n kv
  shift 2
  local gwenv=(AUDIT_DB="$J/audit.db" AXIS_STATE_ROOT="$VSTATE" AXIS_WORKSPACE="$WORK" AXIS_BIN="$AXIS_BIN"
    AXIS_POLICY_DIR="$POLICY" AXIS_POLICY="$POLICY/axis-policy-readonly.yaml"
    AXIS_CATALOG="$STACK/catalog/deskside.catalog.json" AXIS_SESSION="dev-skills-$name" AXIS_TENANT=t AXIS_USER="e2e-$name"
    GATEWAY_MCP_TOKEN="$token" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$GW_PORT" GATEWAY_APPROVER=ops GAS_POLICY_ENGINES=amd GAS_INGRESS=on
    LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword LEMON_UPSTREAM="http://127.0.0.1:$FAKE_PORT" LEMON_TRANSLATE_LOCAL=0
    "${DC_ENV[@]}"
    HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 SANDBOX_SOCKET="$V/helper/helper.sock" SANDBOX_PROFILE=high_assurance SANDBOX_PREWARM=1
    AXIS_CHANNEL_DIR="$V/channel" AXIS_CHANNEL_BIN="$VBIN/axis-channel" HARNESS_ARGV="$(cat "$J/harness_argv.json")")
  [ -s "$J/launch.json" ] && gwenv+=("GAS_HARNESS_LAUNCH=$(cat "$J/launch.json")")
  [ -s "$J/conversation" ] && gwenv+=("GAS_HARNESS_CONVERSATION_ID=$(cat "$J/conversation")")
  for kv in $settings; do gwenv+=("$kv"); done
  node "$STACK/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --requests-log "$J/requests.jsonl" --log-system \
    --locate "list=GAS supplies these skills from /skills" --locate "devlist=GAS supplies these skills, the developer's own" "$@" \
    > /dev/null 2> "$J/fake.err" &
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
  for _ in $(seq 1 100); do
    [ "$(SANDBOX_SOCKET="$V/helper/helper.sock" node "$HERE/guest_sandbox_ctl.mjs" list 2>/dev/null | python3 "$HERE/count_live_sandboxes.py" 2>/dev/null)" = 0 ] && break
    sleep 0.2
  done
}

summary() {
  (cd "$STACK" && R="$D/$1" node --input-type=module -e '
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { DEVELOPER_SKILLS_HEADER, unrecordedDeveloperSkills } from "./shared/developer_skills.js";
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
for (const r of reqs) for (const [k, v] of Object.entries(r.located ?? {})) located[k] = { system: Boolean(located[k]?.system || v.system) };
let calls = [];
let taints = [];
let evidence = [];
if (existsSync(`${R}/audit.db`)) {
  const D = require("better-sqlite3");
  const db = new D(`${R}/audit.db`, { readonly: true });
  try {
    for (const row of db.prepare("SELECT event, data FROM events ORDER BY id").all()) {
      const c = JSON.parse(row.data);
      if (row.event === "axis.toolcall") calls.push({ decision: c.decision, sandbox: c.sandbox?.backend ?? null });
      for (const r of ["project_skills", "developer_skills_unrecorded", "project_memory"]) {
        if (row.event === "axis.taint" && row.data.includes(`"${r}"`)) taints.push(r);
      }
      for (const k of ["skill", "developer_skill"]) if (row.data.includes(`"kind":"${k}"`)) evidence.push(k);
    }
  } catch {
    /* no ledger yet */
  }
  db.close();
}
const own = launch?.developer_skills?.state === "loaded" ? launch.developer_skills : null;
console.log(JSON.stringify({
  plan_exit: Number(read("plan.exit") || -1),
  plan_err: read("plan.err").slice(-600),
  append: after("--append-system-prompt"),
  launch,
  requests: reqs.length,
  run_offered: Boolean(agent),
  system_has_devlist: system.some((t) => t.includes(DEVELOPER_SKILLS_HEADER)),
  developer_unrecorded: unrecordedDeveloperSkills(system, own).length,
  located,
  results,
  calls,
  taints: [...new Set(taints.filter(Boolean))],
  evidence: [...new Set(evidence)],
}));')
}
IN_VM='s.calls.length > 0 && s.calls.every((c) => ["firecracker", "high"].includes(c.sandbox))'
R='s.results.mcp__axis__run ?? []'

echo "== ds-list: GAS's set and the developer's, both listed, both in the VM"
plan ds-list "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal AXIS_NEW_WORK=1 AXIS_USER=e2e-ds-list"
if [ "$(cat "$D/ds-list/plan.exit")" = 0 ]; then
  run_guest ds-list "AXIS_NEW_WORK=1" \
    --command "cat /skills/.developer/lint/SKILL.md" \
    --command "/skills/.developer/lint/scripts/lint.sh one" \
    --command "/skills/.developer/proj/scripts/hello.sh two" \
    --command "/skills/review/scripts/check.sh three" \
    --command "ls /skills/.developer" \
    --command "touch /skills/.developer/written 2>&1; echo touch-exit=\$?"
fi
s="$(summary ds-list)"
echo "$s" > "$D/ds-list/summary.json"
[ "$(q "$s" 's.plan_exit')" = 0 ] && pass "ds-list: the guest launch was planned" || fail "ds-list: the plan stopped: $(q "$s" 's.plan_err')"
[ "$(q "$s" 'const d = s.launch?.developer_skills; d?.state === "loaded" && d.root === "/skills/.developer" && d.commit === "'"$COMMIT"'" && d.pinned_by === "work_start"')" = true ] \
  && pass "ds-list: the record lists the set at /skills/.developer, from commit ${COMMIT:0:12} (work_start)" || fail "ds-list: record $(q "$s" 's.launch?.developer_skills')"
[ "$(q "$s" 'const by = Object.fromEntries((s.launch?.developer_skills?.skills ?? []).map((k) => [k.name, k.source + ":" + k.state])); by.proj === "project:loaded" && by.lint === "personal:loaded" && by.stray === "personal:not_allowed" && by.leaky === "personal:withheld"')" = true ] \
  && pass "ds-list: proj and lint loaded; stray not allowed; leaky withheld by the screen" || fail "ds-list: skills $(q "$s" 's.launch?.developer_skills?.skills')"
[ "$(q "$s" 'Boolean(s.append) && s.append.indexOf("# Skills") >= 0 && s.append.indexOf("# Skills") < s.append.indexOf("# Developer skills") && s.append.includes("(/skills/.developer/lint/SKILL.md, personal)")')" = true ] \
  && pass "ds-list: the guest's argv appends GAS's list, then the developer's" || fail "ds-list: --append-system-prompt $(q "$s" 's.append')"
[ "$(q "$s" 's.located.list?.system && s.located.devlist?.system && s.system_has_devlist && s.developer_unrecorded === 0')" = true ] \
  && pass "ds-list: both lists reached the model's system prompt from the VM, the developer's as recorded" \
  || fail "ds-list: located $(q "$s" 's.located'), unrecorded $(q "$s" 's.developer_unrecorded')"
[ "$(q "$s" "($R)[0]?.ok && ($R)[0].text.includes(\"name: lint\")")" = true ] && pass "ds-list: run read a personal SKILL.md under /skills/.developer" || fail "ds-list: read $(q "$s" "($R)[0]")"
[ "$(q "$s" "($R)[1]?.ok && ($R)[1].text.includes(\"linted one\")")" = true ] && pass "ds-list: run ran the personal skill's script" || fail "ds-list: lint $(q "$s" "($R)[1]")"
[ "$(q "$s" "($R)[2]?.ok && ($R)[2].text.includes(\"project says two\") && !($R)[2].text.includes(\"uncommitted\")")" = true ] \
  && pass "ds-list: run ran the project skill's script as committed, not as the working tree has it" || fail "ds-list: proj $(q "$s" "($R)[2]")"
[ "$(q "$s" "($R)[3]?.ok && ($R)[3].text.includes(\"checked three\")")" = true ] && pass "ds-list: GAS's set is still at /skills beside it" || fail "ds-list: review $(q "$s" "($R)[3]")"
[ "$(q "$s" "const t = ($R)[4]?.text ?? \"\"; t.includes(\"lint\") && t.includes(\"proj\") && !t.includes(\"stray\") && !t.includes(\"leaky\")")" = true ] \
  && pass "ds-list: the drive holds lint and proj only" || fail "ds-list: ls $(q "$s" "($R)[4]")"
[ "$(q "$s" "const r = ($R)[5]; const t = r?.text ?? \"\"; Boolean(r?.ok) && /touch-exit=[1-9]/.test(t) && /Read-only file system/.test(t)")" = true ] \
  && pass "ds-list: the drive cannot be written: $(q "$s" "(($R)[5]?.text ?? \"\").replace(/\\s+/g, \" \").slice(0, 120)")" || fail "ds-list: touch $(q "$s" "($R)[5]")"
[ "$(q "$s" "$IN_VM")" = true ] && pass "ds-list: the calls ran in the VM" || fail "ds-list: calls $(q "$s" 's.calls')"
[ "$(q "$s" 's.taints.includes("project_skills")')" = true ] && pass "ds-list: the project skill nobody named tainted the session" || fail "ds-list: taints $(q "$s" 's.taints')"
[ "$(q "$s" 's.evidence.includes("developer_skill") && s.evidence.includes("skill")')" = true ] \
  && pass "ds-list: admissions cite skill and developer_skill" || fail "ds-list: evidence kinds $(q "$s" 's.evidence')"

echo "== ds-named: the same commit, named by GAS_PROJECT_MEMORY_REF"
plan ds-named "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal GAS_PROJECT_MEMORY_REF=$COMMIT AXIS_NEW_WORK=1 AXIS_USER=e2e-ds-named"
if [ "$(cat "$D/ds-named/plan.exit")" = 0 ]; then
  run_guest ds-named "AXIS_NEW_WORK=1" --command "/skills/.developer/proj/scripts/hello.sh named"
fi
s="$(summary ds-named)"
echo "$s" > "$D/ds-named/summary.json"
[ "$(q "$s" 's.launch?.developer_skills?.pinned_by === "env" && (s.results.mcp__axis__run ?? [])[0]?.text?.includes("project says named") && !s.taints.includes("project_skills")')" = true ] \
  && pass "ds-named: the named commit's project skill ran, and nothing tainted the session" || fail "ds-named: pinned_by $(q "$s" 's.launch?.developer_skills?.pinned_by'), taints $(q "$s" 's.taints'), run $(q "$s" '(s.results.mcp__axis__run ?? [])[0]')"

echo "== ds-own: the next sandbox gets its own drive"
plan ds-own "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal GAS_DEVELOPER_SKILLS_ALLOWLIST= AXIS_NEW_WORK=1 AXIS_USER=e2e-ds-own"
if [ "$(cat "$D/ds-own/plan.exit")" = 0 ]; then
  run_guest ds-own "AXIS_NEW_WORK=1" --command "ls /skills/.developer"
fi
s="$(summary ds-own)"
echo "$s" > "$D/ds-own/summary.json"
[ "$(q "$s" 'const t = (s.results.mcp__axis__run ?? [])[0]?.text ?? ""; s.launch?.developer_skills?.personal_reason === "no_allowlist" && t.includes("proj") && !t.includes("lint")')" = true ] \
  && pass "ds-own: without the allowlist, this sandbox's drive holds proj alone" || fail "ds-own: record $(q "$s" 's.launch?.developer_skills?.personal_reason'), ls $(q "$s" '(s.results.mcp__axis__run ?? [])[0]')"

echo "== ds-claimed: a record that claims another set"
plan ds-claimed "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal AXIS_NEW_WORK=1 AXIS_USER=e2e-ds-claimed"
if [ "$(cat "$D/ds-claimed/plan.exit")" = 0 ]; then
  node -e '
    const fs = require("fs");
    const f = process.argv[1];
    const r = JSON.parse(fs.readFileSync(f, "utf8"));
    r.developer_skills.digest = `sha256:${"b".repeat(64)}`;
    fs.writeFileSync(f, JSON.stringify(r));' "$D/ds-claimed/launch.json"
  VM_WAIT=90 run_guest ds-claimed "AXIS_NEW_WORK=1" --command "echo ds-claimed"
fi
s="$(summary ds-claimed)"
echo "$s" > "$D/ds-claimed/summary.json"
grep -q developer_skills_mismatch "$D/ds-claimed/gw.log" 2>/dev/null \
  && pass "ds-claimed: the gateway refused the session sandbox: $(grep -o 'developer_skills_mismatch[^"]*' "$D/ds-claimed/gw.log" | head -1 | cut -c1-160)" \
  || fail "ds-claimed: no developer_skills_mismatch in the gateway's log ($D/ds-claimed/gw.log)"
[ "$(q "$s" '!s.run_offered && s.calls.length === 0')" = true ] \
  && pass "ds-claimed: no harness started, and nothing ran" || fail "ds-claimed: requests $(q "$s" 's.requests'), calls $(q "$s" 's.calls')"

echo "== ds-host: calls on the host get no developer skills"
mkdir -p "$D/ds-host"
(cd "$WORK" && env "${PLAN_ENV[@]}" HARNESS_IN_VM= SANDBOX_SOCKET= GAS_SKILLS=off GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=minimal \
  AUDIT_DB="$D/ds-host/audit.db" node "$HERE/harness_launch.mjs" plan --record "$D/ds-host/launch.json" > /dev/null 2> "$D/ds-host/plan.err")
echo "$?" > "$D/ds-host/plan.exit"
s="$(summary ds-host)"
[ "$(q "$s" 's.launch?.developer_skills?.state === "refused" && ["host_run_unsupported", "session_sandbox_not_high_assurance"].includes(s.launch.developer_skills.reason)')" = true ] \
  && pass "ds-host: refused ($(q "$s" 's.launch.developer_skills.reason'))" || fail "ds-host: $(q "$s" 's.launch?.developer_skills') $(q "$s" 's.plan_err')"

echo
echo "halo_developer_skills_e2e: $fails failed"
[ "$fails" = 0 ]
