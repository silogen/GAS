#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Operator surface for CAPABILITY_DEMO.md.
# Each act owns or explicitly names its state. There is deliberately no "all":
# the current demo is several evidence harnesses, not one end-to-end campaign.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
ROOT="$(cd "$STACK/.." && pwd)"

pass() {
  echo "CAPABILITY DEMO $1: PASS"
}

fail() {
  echo "CAPABILITY DEMO $1: FAIL — $2" >&2
  exit 1
}

need_command() {
  command -v "$1" >/dev/null 2>&1 || fail CHECK "missing command: $1"
}

need_file() {
  [ -f "$1" ] || fail CHECK "missing file: $1"
}

usage() {
  cat <<'EOF'
Usage: bash scripts/capability_demo.sh <command>

  check   read-only prerequisite and evidence-path check
  wiring  run model-independent CI/self-tests
  h0      start gate: wrong policy must abort, agreed policy must start
  act1    live D0 + H0 + selective revoke poster
  eval    restart vs preserve work evaluation (separate state)
  act2    poster-leftover check + isolated envelope check
  act3    verify the recorded Flask audit DB and SWE client artifacts

There is no "all" command: these are separate evidence harnesses today.
See ../CAPABILITY_DEMO.md for claims, non-claims, and state boundaries.
EOF
}

check_prerequisites() {
  need_command bash
  need_command node
  need_command python3
  need_file "$STACK/platforms/halo/env.sh"
  need_file "$HERE/run_two_tree_poster.sh"
  need_file "$HERE/eval_work_preservation.sh"
  need_file "$HERE/m1_from_dual_task.mjs"
  need_file "$HERE/state_isolation_demo.mjs"

  local major
  major="$(node -p 'process.versions.node.split(".")[0]')"
  [ "$major" = "22" ] || fail CHECK "Node 22 required; found $(node -v)"

  echo "node=$(node -v)"
  echo "stack=$STACK"
  if command -v axis >/dev/null 2>&1; then
    echo "axis=$(command -v axis)"
  else
    echo "axis=missing (source platforms/halo/env.sh before live acts)"
  fi
  if command -v claude >/dev/null 2>&1; then
    echo "claude=$(command -v claude)"
  else
    echo "claude=missing (required by live D0 gating)"
  fi
  echo "poster_state=$STACK/artifacts/poster-live"
  echo "eval_state=$STACK/artifacts/eval-preserve"
  echo "SWE_AUDIT_DB=${SWE_AUDIT_DB:-$HOME/masabzev/swe-demo-audit.db}"
  pass CHECK
}

run_wiring() {
  check_prerequisites
  bash "$HERE/ci_door.sh"
  pass WIRING
}

run_act1() {
  check_prerequisites
  need_command axis
  need_command claude
  if [ -n "${ATTESTATION_CHOKEPOINT:-}" ]; then
    fail ACT1 "unset ATTESTATION_CHOKEPOINT; the runner must earn D0"
  fi
  bash "$HERE/run_two_tree_poster.sh"
  [ -f "$STACK/artifacts/poster-live/audit.state/L-A/interpretation.md" ] ||
    fail ACT1 "poster passed but L-A leftover is missing"
  pass ACT1
}

run_eval() {
  check_prerequisites
  need_command axis
  need_command claude
  if [ -n "${ATTESTATION_CHOKEPOINT:-}" ]; then
    fail EVAL "unset ATTESTATION_CHOKEPOINT; the runner must earn D0"
  fi
  bash "$HERE/eval_work_preservation.sh"
  pass EVAL
}

run_act2() {
  check_prerequisites

  local poster="$STACK/artifacts/poster-live"
  local a="$poster/audit.state/L-A/interpretation.md"
  local b="$poster/audit.state/L-B/interpretation.md"
  [ -f "$a" ] || fail ACT2 "run act1 first; missing $a"
  [ ! -f "$b" ] || fail ACT2 "L-B unexpectedly holds a copy: $b"

  node "$HERE/m1_from_dual_task.mjs" "$poster"

  local envelope="$STACK/artifacts/capability-demo/act2-envelope-$(date +%Y%m%d-%H%M%S)-$$"
  mkdir -p "$(dirname "$envelope")"
  ATTESTATION_CHOKEPOINT=verified \
    node "$HERE/state_isolation_demo.mjs" "$envelope"

  echo "act2_poster_state=$poster"
  echo "act2_envelope_state=$envelope"
  pass ACT2
}

run_act3() {
  check_prerequisites

  local db="${SWE_AUDIT_DB:-$HOME/masabzev/swe-demo-audit.db}"
  local swe_art="$ROOT/tests/agent_harness_integrations/claude_code/artifacts"
  [ -f "$db" ] ||
    fail ACT3 "recorded DB missing; set SWE_AUDIT_DB explicitly (looked for $db)"
  [ -f "$swe_art/claude_cc.out" ] ||
    fail ACT3 "original SWE client log missing: $swe_art/claude_cc.out"
  [ -f "$swe_art/grade.out" ] ||
    fail ACT3 "original SWE grade missing: $swe_art/grade.out"

  python3 - "$db" <<'PY'
import json
import sqlite3
import sys

db = sqlite3.connect(sys.argv[1])
events = [json.loads(row[0]) for row in db.execute(
    "SELECT data FROM events ORDER BY id"
)]
starts = [
    e for e in events
    if e.get("event") == "axis.session_start"
    and e.get("attestation", {}).get("chokepoint") == "verified"
]
calls = [e for e in events if e.get("event") == "axis.toolcall"]
refuses = [
    e for e in calls
    if e.get("admission", {}).get("decision") == "refuse"
]
errors = [e for e in calls if e.get("outcome") == "command_error"]
non_allow = [e for e in calls if e.get("decision") != "allow"]

problems = []
if not starts:
    problems.append("no verified session_start")
if len(calls) != 4:
    problems.append(f"expected 4 toolcalls, got {len(calls)}")
if non_allow:
    problems.append(f"expected all toolcalls allow, got {len(non_allow)} non-allow")
if refuses:
    problems.append(f"expected 0 refuses, got {len(refuses)}")
if errors:
    problems.append(f"expected 0 command_error, got {len(errors)}")
if problems:
    raise SystemExit("ACT3 DB FAIL: " + "; ".join(problems))

print(f"verified_session_start={len(starts)}")
print(f"allow_toolcalls={len(calls)}")
print("refuse=0")
print("command_error=0")
PY

  grep -q 'mcp__axis__run' "$swe_art/claude_cc.out" ||
    fail ACT3 "original SWE log does not contain mcp__axis__run"
  grep -q '^SOLVED=yes' "$swe_art/grade.out" ||
    fail ACT3 "original SWE grade is not SOLVED=yes"

  echo "mcp__axis__run=present (original SWE log)"
  echo "SOLVED=yes (original SWE grade)"
  echo "act3_db=$db"
  pass ACT3
}

run_h0() {
  check_prerequisites
  if [ -n "${ATTESTATION_CHOKEPOINT:-}" ]; then
    fail H0 "unset ATTESTATION_CHOKEPOINT; H0 is a start gate, not a D0 claim"
  fi

  local env_sh="$STACK/platforms/halo/env.sh"
  local yaml="$STACK/platforms/halo/axis-policy-native.yaml"
  local wrong_out right_out
  wrong_out="$(mktemp)"
  right_out="$(mktemp)"

  set +e
  bash "$HERE/h0_try_start.sh" "$env_sh" >"$wrong_out" 2>&1
  local wrong_rc=$?
  set -e
  if [ "$wrong_rc" -eq 0 ]; then
    cat "$wrong_out" >&2 || true
    rm -f "$wrong_out" "$right_out"
    fail H0 "wrong policy started"
  fi
  grep -q "JOB DID NOT START (H0 abort)" "$wrong_out" || {
    cat "$wrong_out" >&2 || true
    rm -f "$wrong_out" "$right_out"
    fail H0 "wrong policy did not print H0 abort"
  }

  bash "$HERE/h0_try_start.sh" "$yaml" >"$right_out" 2>&1 || {
    cat "$right_out" >&2 || true
    rm -f "$wrong_out" "$right_out"
    fail H0 "agreed policy did not start"
  }
  grep -q "H0_JOB_RAN" "$right_out" || {
    cat "$right_out" >&2 || true
    rm -f "$wrong_out" "$right_out"
    fail H0 "agreed policy started but H0_JOB_RAN is missing"
  }

  rm -f "$wrong_out" "$right_out"
  pass H0
}

case "${1:-}" in
  check) check_prerequisites ;;
  wiring) run_wiring ;;
  h0) run_h0 ;;
  act1) run_act1 ;;
  eval) run_eval ;;
  act2) run_act2 ;;
  act3) run_act3 ;;
  -h|--help|help|"") usage ;;
  *) usage >&2; exit 2 ;;
esac
