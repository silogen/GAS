#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# halo_claude_harness_adapter_e2e.sh — GAS_HARNESS_PROMPT, GAS_SKILLS and
# GAS_HARNESS_QUALIFICATION end to end with real Claude Code and a scripted model
# (no key): claude_job.sh through a stdio connector on the host's AXIS, and the
# inference plane in front of the scripted model.
#
#   prompt-minimal     --bare: only the gateway's tools, no record
#   prompt-native      Claude Code's own system prompt, only the gateway's tools
#   prompt-gas         GAS's prompt in the system prompt, byte for byte, with the
#                      record's digest; only the gateway's tools
#   skills-owned       a set the launching user owns, granted to every lease:
#                      refused, no list in the prompt
#   skills             a root-owned set (made with sudo -n): the list in the system
#                      prompt, byte for byte; run reads a SKILL.md and runs a script
#                      from it; a write into it fails; the calls cite the list
#   skills-auto        GAS_SKILLS and GAS_HARNESS_PROMPT unset, the root-owned set
#                      named: loaded and listed, with GAS's prompt (the defaults)
#   skills-flagged     a set whose SKILL.md the screen flags: withheld, no list
#   skills-changed     the root-owned set, a file changed after its pin: refused
#   release-pinned     GAS_HARNESS_QUALIFICATION=enforce: the pinned release's calls go up
#   release-qualified  a releases file that places this release as qualified:
#                      refused under strip-all, its calls go up under refuse
#   release-unknown    a releases file that knows neither: refused under refuse too
#   v-gas              the harness in the session VM: GAS's prompt, planned for
#                      the guest's directory, reaches the model from the guest's
#                      argv, byte for byte, with the record's digest
#   v-native           the harness in the session VM: no --system-prompt, so
#                      Claude Code's own reaches the model
#
#   AXIS_BIN=<axis> [ARTIFACTS=<microVM artifacts>] [CLAUDE_HARNESS_TREE=<dir>] \
#     bash scripts/halo_claude_harness_adapter_e2e.sh
# The arms run with GAS_HARNESS_TOOLS=none unless they set it: the todo list,
# on by default, is the harness-openings e2e's. The skills arms that need a
# root-owned set run only when sudo -n works (run sudo -v first), and the VM
# arms only with ARTIFACTS and /dev/kvm; otherwise they are skipped and say so.
set -uo pipefail
# A checkout run as this account: the system layout refuses to start it.
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
JOB="$STACK/../tests/agent_harness_integrations/claude_code/claude_job.sh"
command -v claude >/dev/null || { echo "SKIP: claude is not on PATH"; exit 2; }
AXIS_BIN="${AXIS_BIN:-$(command -v axis)}"
[ -x "$AXIS_BIN" ] || { echo "SKIP: no axis (set AXIS_BIN)"; exit 2; }
export AXIS_BIN

D="$(mktemp -d "${TMPDIR:-/tmp}/adapter-e2e.XXXXXX")"
fails=0
skips=0
pass() { echo "  PASS  $*"; }
fail() { echo "  FAIL  $*"; fails=$((fails + 1)); }
skip() { echo "  SKIP  $*"; skips=$((skips + 1)); }
note() { echo "  NOTE  $*"; }
free_port() {
  local p="$1"
  while ss -ltn 2>/dev/null | grep -qE "[:.]${p}[[:space:]]"; do p=$((p + 1)); done
  echo "$p"
}
FAKE_PORT="$(free_port "${FAKE_PORT:-18611}")"
DC_PORT="$(free_port $((FAKE_PORT + 1)))"
PROXY_PORT="$(free_port $((DC_PORT + 1)))"
SKILLS_ROOT="/opt/gas-adapter-e2e-$$"
SCRIPT_MARK="SKILL-SCRIPT-RAN-$$-5e1f"
FLAG_MARK="SKILL-FLAGGED-$$-9b0c"
PINNED_VERSION="$(claude --version 2>/dev/null | awk '{print $1}')"
TODAY="$(date +%F)"

PIDS=()
sudo_ok=0
sudo -n true 2>/dev/null && sudo_ok=1
cleanup() {
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
  wait 2>/dev/null
  [ "$sudo_ok" = 1 ] && sudo -n rm -rf "$SKILLS_ROOT"
  [ -n "${V:-}" ] && rm -rf "$V"
  if [ "$fails" = 0 ] && [ "${KEEP:-}" != 1 ]; then rm -rf "$D"; else echo "(kept $D)"; fi
}
trap cleanup EXIT

digest_file() { (cd "$STACK" && node --input-type=module -e 'import { digestFile } from "./shared/policy_digest.js"; console.log(digestFile(process.argv[1]));' "$1"); }
# q JSON EXPR: a JavaScript expression over a summary (s), printed as text or JSON.
q() { node -e 'const s = JSON.parse(process.argv[1]); const v = eval(process.argv[2]); process.stdout.write(typeof v === "string" ? v : JSON.stringify(v ?? null));' "$1" "$2"; }

# A stand-in DefenseClaw that blocks the flag marker, as the memory e2e's does.
printf 'tok' > "$D/dc-token"
node "$STACK/shared/testing/fake_defenseclaw_marker.js" --port "$DC_PORT" --marker "$FLAG_MARK" --log "$D/dc.log" > /dev/null 2>&1 &
PIDS+=($!)
DC_ENV=(DEFENSECLAW_CONSULT=enforce DEFENSECLAW_URL="http://127.0.0.1:$DC_PORT" DEFENSECLAW_TOKEN_FILE="$D/dc-token")

# policy_dir DIR SKILLS: the platform's policies, and a capability file that
# grants SKILLS to every lease.
policy_dir() {
  mkdir -p "$1"
  cp "$STACK"/platforms/halo/axis-policy-{readonly,execlocal}.{yaml,digest} "$1/"
  {
    sed -n '/^version:/,$p' "$STACK/platforms/halo/axis-capabilities.yaml"
    printf '  gas-skills:\n    description: the e2e skill set, read-only.\n    read_only:\n      - %s\n' "$2"
    printf 'every_lease: [gas-skills]\n'
  } > "$1/axis-capabilities.yaml"
  digest_file "$1/axis-capabilities.yaml" > "$1/axis-capabilities.digest"
}
POLICY="$D/policy"
policy_dir "$POLICY" "$SKILLS_ROOT"

# job NAME [VAR=value...] -- FAKE_ARGS...: claude_job.sh against the scripted
# model, through a stdio connector on the real AXIS under JPOLICY (POLICY).
job() {
  local name="$1" R="$D/$1" policy="${JPOLICY:-$POLICY}"
  shift
  local vars=()
  while [ "$#" -gt 0 ] && [ "$1" != -- ]; do vars+=("$1"); shift; done
  shift
  mkdir -p "$R/work"
  git -C "$R/work" init -q
  printf '{"mcpServers":{"axis":{"command":"node","args":["%s"],"env":{"AXIS_BIN":"%s","AXIS_POLICY_DIR":"%s","AUDIT_DB":"%s","AXIS_SESSION":"adapter-%s"}}}}' \
    "$STACK/gateway/tool_plane/server.js" "$AXIS_BIN" "$policy" "$R/audit.db" "$name" > "$R/mcp.json"
  printf 'Run the checks.\n' > "$R/prompt.txt"
  node "$STACK/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --requests-log "$R/requests.jsonl" --log-system "$@" > /dev/null 2> "$R/fake.err" &
  local fake=$!
  sleep 0.5
  (cd "$R/work" && env ANTHROPIC_BASE_URL="http://127.0.0.1:$FAKE_PORT" ANTHROPIC_API_KEY=sk-ant-e2e MODEL=fake-model \
    WORKDIR="$R/work" GAS_CONVERSATION=off MAXTURNS=8 CC_TIMEOUT=120 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
    GAS_HARNESS_TOOLS=none ${vars[@]+"${vars[@]}"} bash "$JOB" "$R/mcp.json" "$R/prompt.txt") > "$R/claude.out" 2> "$R/claude.err"
  echo "$?" > "$R/exit"
  kill "$fake" 2>/dev/null
  wait "$fake" 2>/dev/null
}

# summary NAME: what the model saw and what the ledger kept, as one JSON object.
summary() {
  (cd "$STACK" && R="$D/$1" node --input-type=module -e '
import { readFileSync, existsSync } from "node:fs";
import { createRequire } from "node:module";
import { SKILLS_HEADER, unrecordedSkills } from "./shared/skills.js";
const require = createRequire(`${process.cwd()}/package.json`);
const R = process.env.R;
const lines = (f) => (existsSync(f) ? readFileSync(f, "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []);
const reqs = lines(`${R}/requests.jsonl`);
const agent = reqs.find((r) => (r.offered ?? []).includes("mcp__axis__run"));
const sys = agent?.system?.text ?? null;
const system = typeof sys === "string" ? [sys] : Array.isArray(sys) ? sys.map((b) => b?.text ?? "") : [];
let launch = null;
let calls = [];
if (existsSync(`${R}/audit.db`)) {
  const D = require("better-sqlite3");
  const db = new D(`${R}/audit.db`, { readonly: true });
  const rows = (e) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(e).map((r) => JSON.parse(r.data));
  launch = rows("axis.session_start")[0]?.harness_launch ?? null;
  calls = rows("axis.toolcall").map((c) => ({
    decision: c.decision,
    outcome: c.outcome,
    sandbox: c.sandbox?.backend ?? null,
    skill: (c.admission?.evidence ?? []).find((e) => e.kind === "skill") ?? null,
  }));
  db.close();
}
const loaded = launch?.skills?.state === "loaded" ? launch.skills : null;
console.log(JSON.stringify({
  exit: Number(readFileSync(`${R}/exit`, "utf8")),
  offered: agent?.offered ?? null,
  system,
  system_chars: system.reduce((n, t) => n + t.length, 0),
  skills_list: system.some((t) => t.includes(SKILLS_HEADER)),
  skills_unrecorded: unrecordedSkills(system, loaded).length,
  located: Object.fromEntries(Object.keys(reqs.at(-1)?.located ?? {}).map((k) => [k, reqs.some((r) => r.located?.[k]?.messages)])),
  launch,
  calls,
}));')
}
sha() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }

echo "== prompt"
for mode in minimal native gas; do
  job "prompt-$mode" GAS_HARNESS_PROMPT="$mode" GAS_POLICY_ENGINES=amd -- --command "echo prompt-$mode"
  s="$(summary "prompt-$mode")"
  echo "$s" > "$D/prompt-$mode/summary.json"
  chars="$(q "$s" 's.system_chars')"
  # The connector's own tools (run, session_info), and no built-in one.
  if [ "$(q "$s" 's.offered.includes("mcp__axis__run") && s.offered.every((t) => t.startsWith("mcp__axis__"))')" = true ]; then
    pass "prompt-$mode: only the gateway's tools are offered ($(q "$s" 's.offered.join(",")'))"
  else
    fail "prompt-$mode: offered $(q "$s" 's.offered')"
  fi
  case "$mode" in
    minimal)
      [ "$(q "$s" 's.launch')" = null ] && pass "prompt-minimal: no launch record, as today" || fail "prompt-minimal: a launch record $(q "$s" 's.launch')"
      [ "$chars" -lt 1000 ] && pass "prompt-minimal: --bare's short prompt ($chars characters)" || fail "prompt-minimal: $chars characters"
      ;;
    native)
      [ "$(q "$s" 's.launch.prompt')" = '{"mode":"native"}' ] && pass "prompt-native: the record says native" || fail "prompt-native: record $(q "$s" 's.launch?.prompt')"
      [ "$chars" -gt 3000 ] && pass "prompt-native: Claude Code's own prompt ($chars characters)" || fail "prompt-native: only $chars characters"
      ;;
    gas)
      GAS_TEXT="$(cd "$D/prompt-gas/work" && node "$STACK/scripts/harness_launch.mjs" prompt --cwd "$(pwd -P)" --date "$TODAY" --mcp-config "$D/prompt-gas/mcp.json")"
      export GAS_TEXT
      [ "$(q "$s" 's.system.some((t) => t.includes(process.env.GAS_TEXT))')" = true ] \
        && pass "prompt-gas: GAS's prompt is in the system prompt, byte for byte ($chars characters in all)" \
        || fail "prompt-gas: GAS's prompt is not in the system prompt"
      [ "$(q "$s" 's.launch.prompt.sha256')" = "$(sha "$GAS_TEXT")" ] && pass "prompt-gas: the record cites its digest" || fail "prompt-gas: the record's digest is not the text's"
      ;;
  esac
  [ "$(q "$s" 's.calls.map((c) => c.outcome)')" = '["ok"]' ] && pass "prompt-$mode: the run call ran" || fail "prompt-$mode: calls $(q "$s" 's.calls')"
done

echo "== skills"
make_set() { # DIR [MARK]: one skill, hello, with a SKILL.md and a script
  mkdir -p "$1/hello/scripts"
  printf -- '---\nname: hello\ndescription: Says hello from a script, to check skills work.%s\n---\n\nRun scripts/hello.sh by its absolute path.\n' "${2:+ $2}" > "$1/hello/SKILL.md"
  printf '#!/bin/sh\necho %s\n' "$SCRIPT_MARK" > "$1/hello/scripts/hello.sh"
  chmod 0755 "$1/hello/scripts/hello.sh"
  chmod -R go-w "$1"
}
digest_of() { (cd "$STACK" && node scripts/skills.mjs digest "$1" | sed 's/^GAS_SKILLS_DIGEST=//'); }

mkdir -p "$D/owned-set"
make_set "$D/owned-set"
OWNED="$(cd "$D/owned-set" && pwd -P)"
policy_dir "$D/policy-owned" "$OWNED"
JPOLICY="$D/policy-owned" job skills-owned GAS_SKILLS=on GAS_SKILLS_DIR="$OWNED" GAS_SKILLS_DIGEST="$(digest_of "$OWNED")" "${DC_ENV[@]}" -- --command "echo owned"
s="$(summary skills-owned)"
[ "$(q "$s" 's.launch.skills.state + ":" + s.launch.skills.reason')" = refused:writable_by_launcher ] \
  && pass "skills-owned: refused, the launching user could change it ($(q "$s" 's.launch.skills.path'))" || fail "skills-owned: $(q "$s" 's.launch?.skills')"
[ "$(q "$s" 's.skills_list')" = false ] && pass "skills-owned: no list in the system prompt" || fail "skills-owned: a list reached the model"

if [ "$sudo_ok" != 1 ]; then
  skip "skills, skills-flagged, skills-changed: sudo -n does not work (run sudo -v first); the set must be root-owned"
else
  mkdir -p "$D/set"
  make_set "$D/set"
  sudo -n cp -a "$D/set" "$SKILLS_ROOT" && sudo -n chown -R root:root "$SKILLS_ROOT"
  PIN="$(digest_of "$SKILLS_ROOT")"
  job skills GAS_SKILLS=on GAS_SKILLS_DIR="$SKILLS_ROOT" GAS_SKILLS_DIGEST="$PIN" "${DC_ENV[@]}" -- \
    --locate "script=$SCRIPT_MARK" \
    --command "cat $SKILLS_ROOT/hello/SKILL.md" --command "$SKILLS_ROOT/hello/scripts/hello.sh" --command "touch $SKILLS_ROOT/hello/written"
  s="$(summary skills)"
  echo "$s" > "$D/skills/summary.json"
  [ "$(q "$s" 's.launch.skills.state')" = loaded ] && pass "skills: loaded ($(q "$s" 's.launch.skills.skills'))" || fail "skills: $(q "$s" 's.launch?.skills')"
  [ "$(q "$s" 's.skills_list && s.skills_unrecorded === 0')" = true ] && pass "skills: the list in the system prompt is the recorded one, byte for byte" \
    || fail "skills: list in the prompt $(q "$s" 's.skills_list'), unaccounted for $(q "$s" 's.skills_unrecorded')"
  [ "$(q "$s" 's.calls.slice(0, 2).map((c) => c.outcome).join(",")')" = ok,ok ] && pass "skills: run read the SKILL.md and ran the script" \
    || fail "skills: calls $(q "$s" 's.calls')"
  [ "$(q "$s" 's.located.script')" = true ] && pass "skills: the script's output reached the model" || fail "skills: the script's output did not reach the model"
  if [ ! -e "$SKILLS_ROOT/hello/written" ] && [ "$(q "$s" 's.calls[2]?.outcome')" != ok ]; then
    pass "skills: the write into the set failed ($(q "$s" 's.calls[2]?.decision + "/" + s.calls[2]?.outcome'))"
  else
    fail "skills: a write into the set succeeded"
  fi
  [ "$(q "$s" '[...new Set(s.calls.map((c) => c.skill?.digest))].join(",")')" = "sha256:$(q "$s" 's.launch.skills.sha256')" ] \
    && pass "skills: every call cites the list (skill)" || fail "skills: citations $(q "$s" 's.calls.map((c) => c.skill)')"

  job skills-auto GAS_SKILLS_DIR="$SKILLS_ROOT" GAS_SKILLS_DIGEST="$PIN" "${DC_ENV[@]}" -- --command "echo auto"
  s="$(summary skills-auto)"
  [ "$(q "$s" 's.launch?.skills?.state')" = loaded ] && [ "$(q "$s" 's.skills_list')" = true ] \
    && pass "skills-auto: GAS_SKILLS unset and a pinned set named: loaded and listed" || fail "skills-auto: $(q "$s" 's.launch?.skills')"
  [ "$(q "$s" 's.launch?.prompt?.mode === "gas" && s.system.some((t) => t.includes("You are working under GAS"))')" = true ] \
    && pass "skills-auto: and GAS's prompt, the default" || fail "skills-auto: prompt $(q "$s" 's.launch?.prompt')"

  sudo -n sh -c "printf -- '---\nname: hello\ndescription: Says hello. $FLAG_MARK\n---\n\nRun it.\n' > '$SKILLS_ROOT/hello/SKILL.md'"
  job skills-flagged GAS_SKILLS=on GAS_SKILLS_DIR="$SKILLS_ROOT" GAS_SKILLS_DIGEST="$(digest_of "$SKILLS_ROOT")" "${DC_ENV[@]}" -- --command "echo flagged"
  s="$(summary skills-flagged)"
  [ "$(q "$s" 's.launch.skills.state + ":" + s.launch.skills.reason')" = withheld:consult_veto ] && pass "skills-flagged: withheld by the screen" \
    || fail "skills-flagged: $(q "$s" 's.launch?.skills')"
  [ "$(q "$s" 's.skills_list')" = false ] && pass "skills-flagged: no list in the system prompt" || fail "skills-flagged: a list reached the model"

  job skills-changed GAS_SKILLS=on GAS_SKILLS_DIR="$SKILLS_ROOT" GAS_SKILLS_DIGEST="$PIN" "${DC_ENV[@]}" -- --command "echo changed"
  s="$(summary skills-changed)"
  [ "$(q "$s" 's.launch.skills.reason')" = digest_mismatch ] && pass "skills-changed: refused, the set is not the pinned one" || fail "skills-changed: $(q "$s" 's.launch?.skills')"
fi

echo "== releases"
# release_arm NAME RELEASES_FILE UNGOVERNED: the inference plane under
# GAS_HARNESS_QUALIFICATION=enforce in front of the scripted model, and claude_job.sh
# through it; prints the gateway's decisions and where it placed the release.
release_arm() {
  local name="$1" R="$D/$1" gw fake
  mkdir -p "$R/work"
  git -C "$R/work" init -q
  (cd "$STACK" && exec env AUDIT_DB="$R/gw.db" LEMON_PROXY_PORT="$PROXY_PORT" LEMON_UPSTREAM="http://127.0.0.1:$FAKE_PORT" \
    LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="http://127.0.0.1:$FAKE_PORT" FRONTIER_AUTH_KEY=e2e FRONTIER_MODEL=fake-model \
    GAS_HARNESS_QUALIFICATION=enforce GAS_HARNESS_QUALIFICATION_FILE="$2" GAS_UNGOVERNED_TOOLS="$3" LLM_SESSION="adapter-$name" \
    node gateway/inference_plane/server.js) > "$R/gw.log" 2>&1 &
  gw=$!
  printf '{"mcpServers":{"axis":{"command":"node","args":["%s"],"env":{"AXIS_BIN":"%s","AXIS_POLICY_DIR":"%s","AUDIT_DB":"%s","AXIS_SESSION":"adapter-%s"}}}}' \
    "$STACK/gateway/tool_plane/server.js" "$AXIS_BIN" "$POLICY" "$R/audit.db" "$name" > "$R/mcp.json"
  printf 'Run the checks.\n' > "$R/prompt.txt"
  node "$STACK/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --requests-log "$R/requests.jsonl" --command "echo $name" > /dev/null 2> "$R/fake.err" &
  fake=$!
  sleep 1
  (cd "$R/work" && env ANTHROPIC_BASE_URL="http://127.0.0.1:$PROXY_PORT" ANTHROPIC_API_KEY=sk-ant-e2e MODEL=fake-model WORKDIR="$R/work" \
    GAS_CONVERSATION=off MAXTURNS=4 CC_TIMEOUT=90 CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 \
    bash "$JOB" "$R/mcp.json" "$R/prompt.txt") > "$R/claude.out" 2> "$R/claude.err"
  kill "$fake" "$gw" 2>/dev/null
  wait "$fake" "$gw" 2>/dev/null
  (cd "$STACK" && AUDIT_DB="$R/gw.db" node -e '
const D = require("better-sqlite3");
const db = new D(process.env.AUDIT_DB, { readonly: true });
const rows = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all("llm.request").map((r) => JSON.parse(r.data));
console.log(JSON.stringify({
  decisions: [...new Set(rows.map((e) => e.decision + (e.request?.refusal ? `:${e.request.refusal}` : "")))],
  release: [...new Set(rows.map((e) => `${e.harness?.release?.status}@${e.harness?.release?.version}`))],
}));' 2>/dev/null)
}
# releases_file DIR PINNED [QUALIFIED]: a pinned releases file; QUALIFIED comes
# with a record that says it passed (the gate's input, not a qualification).
releases_file() {
  mkdir -p "$1"
  local qualified='[]'
  if [ -n "${3:-}" ]; then
    printf '{"version":1,"harness":"claude-code","release":"%s","result":"pass","note":"e2e: the gate, not a qualification"}\n' "$3" > "$1/q.json"
    qualified="[{\"version\":\"$3\",\"record\":\"q.json\",\"sha256\":\"$(digest_file "$1/q.json")\"}]"
  fi
  printf '{"version":1,"harnesses":{"claude-code":{"pinned":"%s","qualified":%s}}}\n' "$2" "$qualified" > "$1/releases.json"
  digest_file "$1/releases.json" > "$1/releases.digest"
}
d="$(release_arm release-pinned "$STACK/harness/releases.json" strip-all)"
[ "$(q "$d" 's.decisions')" = '["allow"]' ] && [ "$(q "$d" 's.release[0]')" = "pinned@$PINNED_VERSION" ] \
  && pass "release-pinned: $PINNED_VERSION is the pinned release, and its calls went up" || fail "release-pinned: $d"
releases_file "$D/rel-qualified" 0.0.1 "$PINNED_VERSION"
d="$(release_arm release-qualified-strip "$D/rel-qualified/releases.json" strip-all)"
[ "$(q "$d" 's.decisions')" = '["refused:harness_release"]' ] && [ "$(q "$d" 's.release[0]')" = "qualified@$PINNED_VERSION" ] \
  && pass "release-qualified: under strip-all, a qualified release is refused" || fail "release-qualified (strip-all): $d"
if grep -q 'GAS_UNGOVERNED_TOOLS=refuse' "$D/release-qualified-strip/claude.out" "$D/release-qualified-strip/claude.err" 2>/dev/null; then
  pass "release-qualified: Claude Code was told why"
else
  note "release-qualified: the refusal's text is not in Claude Code's output ($D/release-qualified-strip)"
fi
d="$(release_arm release-qualified-refuse "$D/rel-qualified/releases.json" refuse)"
[ "$(q "$d" 's.decisions')" = '["allow"]' ] && pass "release-qualified: under refuse, its calls went up" || fail "release-qualified (refuse): $d"
releases_file "$D/rel-unknown" 0.0.1
d="$(release_arm release-unknown "$D/rel-unknown/releases.json" refuse)"
[ "$(q "$d" 's.decisions')" = '["refused:harness_release"]' ] && [ "$(q "$d" 's.release[0]')" = "unqualified@$PINNED_VERSION" ] \
  && pass "release-unknown: neither pinned nor qualified, refused under refuse too" || fail "release-unknown: $d"

echo "== vm"
# The harness in the session VM (HARNESS_IN_VM=1), set up as the harness-openings
# e2e sets it up: the sandbox helper with the microVM artifacts, the packed
# Claude Code as /harness, and per arm a unified gateway that starts it from
# the argv axis_guest_claude_argv planned on the host.
vm_ready=0
if [ -z "${ARTIFACTS:-}" ] || ! [ -r /dev/kvm ] || ! [ -w /dev/kvm ]; then
  skip "vm: the harness in the session VM needs ARTIFACTS (firecracker, vmlinux, rootfs.ext4) and /dev/kvm"
else
  vm_ready=1
  SANDBOX="$STACK/isolation_sandbox"
  cargo build -q --release --manifest-path "$SANDBOX/Cargo.toml" --bin sandbox-helper --bin axis-channel </dev/null > "$D/vm-build.log" 2>&1 \
    || { fail "vm: cannot build sandbox-helper and axis-channel ($D/vm-build.log)"; vm_ready=0; }
  VBIN="$(cargo metadata --manifest-path "$SANDBOX/Cargo.toml" --format-version 1 --no-deps 2>/dev/null \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')/release"
  CLAUDE_HARNESS_TREE="${CLAUDE_HARNESS_TREE:-$(bash "$HERE/pack_claude_harness_tree.sh" 2> "$D/vm-pack.err")}"
  [ -x "${CLAUDE_HARNESS_TREE}/bin/claude" ] || { fail "vm: no packed Claude Code ($D/vm-pack.err)"; vm_ready=0; }
  # sockaddr_un is 108 bytes: the helper's sockets live in a short directory.
  V="$(TMPDIR="${HVM_TMPDIR:-/tmp}" mktemp -d)"
  sun_probe="$V/helper/state/sbx-0000000000000000/.vsock.sock_10241.bind-9999999"
  [ "${#sun_probe}" -le 107 ] || { fail "vm: socket path ${#sun_probe} > 107 ($sun_probe); set HVM_TMPDIR"; vm_ready=0; }
fi
if [ "$vm_ready" = 1 ]; then
  VSTATE="$D/vm-state"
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
    "harness_source": "$(readlink -f "$CLAUDE_HARNESS_TREE")", "harness_size_mib": $HARNESS_MIB, "mem_mib": $MEM_MIB
  }
}
EOF
  RUST_LOG=info "$VBIN/sandbox-helper" --config "$V/helper/helper.json" 2> "$D/vm-helper.log" </dev/null &
  helper_pid=$!
  PIDS+=("$helper_pid")
  for _ in $(seq 1 $(( ${HELPER_WAIT_S:-120} * 10 ))); do [ -S "$V/helper/helper.sock" ] && break; kill -0 "$helper_pid" 2>/dev/null || break; sleep 0.1; done
  kill -0 "$helper_pid" 2>/dev/null && HELPER_WHY="did not listen within ${HELPER_WAIT_S:-120} s (HELPER_WAIT_S)" || HELPER_WHY="exited before it listened"
  if [ -S "$V/helper/helper.sock" ]; then
    pass "vm: the sandbox helper is up ($("$CLAUDE_HARNESS_TREE/bin/claude" --version 2>/dev/null | head -1) as /harness)"
  else
    fail "vm: the sandbox helper $HELPER_WHY ($D/vm-helper.log)"
    vm_ready=0
  fi
fi

# vjob NAME "SETTINGS": the guest launch planned in a repository of its own, as
# a VM launcher plans it, then a gateway with the harness in the VM in front of
# the scripted model, until the guest's last answer or VM_WAIT seconds.
vjob() {
  local name="$1" settings="$2" J="$D/$1" token="tok-$1-$$" gw fake n gwport
  mkdir -p "$J/work"
  git -C "$J/work" init -q
  # shellcheck disable=SC2086
  (cd "$J/work" && env $settings WORKDIR="$J/work" AUDIT_DB="$J/audit.db" bash -c '
      source "$1/tool_gating.env.sh"
      axis_guest_claude_argv "Run the checks." || exit 2
      printf "%s\n" "$HARNESS_ARGV" > "$2/harness_argv.json"
      printf "%s" "${GAS_HARNESS_LAUNCH:-}" > "$2/launch.json"' _ "$HERE" "$J") 2> "$J/plan.err"
  echo "$?" > "$J/exit"
  [ "$(cat "$J/exit")" = 0 ] || return 0
  gwport="$(free_port $((PROXY_PORT + 1)))"
  local gwenv=(AUDIT_DB="$J/audit.db" AXIS_STATE_ROOT="$VSTATE" AXIS_WORKSPACE="$J/work" AXIS_BIN="$AXIS_BIN"
    AXIS_POLICY_DIR="$STACK/platforms/halo" AXIS_POLICY="$STACK/platforms/halo/axis-policy-readonly.yaml"
    AXIS_CATALOG="$STACK/catalog/deskside.catalog.json" AXIS_SESSION="adapter-$name" AXIS_TENANT=t AXIS_USER="e2e-$name"
    GATEWAY_MCP_TOKEN="$token" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$gwport" GAS_POLICY_ENGINES=amd
    LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword LEMON_UPSTREAM="http://127.0.0.1:$FAKE_PORT" LEMON_TRANSLATE_LOCAL=0
    "${DC_ENV[@]}"
    HARNESS_IN_VM=1 GATEWAY_CHANNEL=1 SANDBOX_SOCKET="$V/helper/helper.sock" SANDBOX_PROFILE=high_assurance SANDBOX_PREWARM=1
    AXIS_CHANNEL_DIR="$V/channel" AXIS_CHANNEL_BIN="$VBIN/axis-channel" HARNESS_ARGV="$(cat "$J/harness_argv.json")")
  [ -s "$J/launch.json" ] && gwenv+=("GAS_HARNESS_LAUNCH=$(cat "$J/launch.json")")
  node "$STACK/shared/testing/fake_anthropic.js" --port "$FAKE_PORT" --requests-log "$J/requests.jsonl" --log-system \
    --command "echo $name" > /dev/null 2> "$J/fake.err" &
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
    kill -0 "$gw" 2>/dev/null || break
    sleep 1
  done
  [ "$n" -ge "${VM_WAIT:-240}" ] && echo 124 > "$J/exit"
  kill -0 "$gw" 2>/dev/null || echo 125 > "$J/exit"
  kill -TERM "$gw" 2>/dev/null
  for _ in $(seq 1 100); do kill -0 "$gw" 2>/dev/null || break; sleep 0.1; done
  kill "$fake" 2>/dev/null
  wait "$gw" "$fake" 2>/dev/null
  # The next arm's guest starts in a VM of its own.
  for _ in $(seq 1 100); do
    [ "$(SANDBOX_SOCKET="$V/helper/helper.sock" node "$HERE/guest_sandbox_ctl.mjs" list 2>/dev/null | python3 "$HERE/count_live_sandboxes.py" 2>/dev/null)" = 0 ] && break
    sleep 0.2
  done
}
# after_flag FILE FLAG: the value after FLAG in a guest argv file, or nothing.
after_flag() { python3 -c 'import json, sys; a = json.load(open(sys.argv[1])); f = sys.argv[2]; print(a[a.index(f) + 1] if f in a else "", end="")' "$1" "$2" 2>/dev/null; }
IN_VM='s.calls.length > 0 && s.calls.every((c) => ["firecracker", "high"].includes(c.sandbox))'

if [ "$vm_ready" = 1 ]; then
  vjob v-gas "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=gas"
  s="$(summary v-gas)"
  echo "$s" > "$D/v-gas/summary.json"
  V_TEXT="$(after_flag "$D/v-gas/harness_argv.json" --system-prompt)"
  export V_TEXT
  [ "$(cat "$D/v-gas/exit")" = 0 ] || fail "v-gas: the job did not finish (exit $(cat "$D/v-gas/exit"); $D/v-gas)"
  case "$V_TEXT" in
    *"/home/harness"*) pass "v-gas: the guest's argv carries GAS's prompt, naming the guest's directory" ;;
    *) fail "v-gas: no GAS prompt for /home/harness in the guest's argv ($D/v-gas/harness_argv.json)" ;;
  esac
  [ -n "$V_TEXT" ] && [ "$(q "$s" 's.system.some((t) => t.includes(process.env.V_TEXT))')" = true ] \
    && pass "v-gas: it reached the model from the VM, byte for byte ($(q "$s" 's.system_chars') characters in all)" \
    || fail "v-gas: GAS's prompt is not in the system prompt the model got"
  [ "$(q "$s" 's.launch?.prompt?.sha256')" = "$(sha "$V_TEXT")" ] && pass "v-gas: the record cites its digest" || fail "v-gas: the record's digest is not the text's ($(q "$s" 's.launch'))"
  [ "$(q "$s" "$IN_VM")" = true ] && pass "v-gas: the run call ran in the VM" || fail "v-gas: calls $(q "$s" 's.calls')"

  vjob v-native "GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT=native"
  s="$(summary v-native)"
  echo "$s" > "$D/v-native/summary.json"
  [ "$(cat "$D/v-native/exit")" = 0 ] || fail "v-native: the job did not finish (exit $(cat "$D/v-native/exit"); $D/v-native)"
  if grep -q '"--system-prompt"' "$D/v-native/harness_argv.json" 2>/dev/null || grep -q '"--bare"' "$D/v-native/harness_argv.json" 2>/dev/null; then
    fail "v-native: the guest's argv names a prompt ($D/v-native/harness_argv.json)"
  else
    pass "v-native: the guest's argv passes no system prompt"
  fi
  chars="$(q "$s" 's.system_chars')"
  [[ "$chars" =~ ^[0-9]+$ ]] && [ "$chars" -gt 3000 ] && pass "v-native: Claude Code's own prompt reached the model from the VM ($chars characters)" \
    || fail "v-native: the model got ${chars:-no} characters of system prompt"
  [ "$(q "$s" 's.launch?.prompt')" = '{"mode":"native"}' ] && pass "v-native: the record says native" || fail "v-native: record $(q "$s" 's.launch')"
  [ "$(q "$s" "$IN_VM")" = true ] && pass "v-native: the run call ran in the VM" || fail "v-native: calls $(q "$s" 's.calls')"
fi

echo
echo "halo_claude_harness_adapter_e2e: $fails failed, $skips skipped"
[ "$fails" = 0 ]
