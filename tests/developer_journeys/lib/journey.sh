# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash

# journey.sh: what every journey uses. run.sh sources a desk driver
# (lib/desk/), a harness file (lib/harness/), this file, then one journey file.
#
# A journey drives an installed desk only the way its people do: the desk
# user's harness on a terminal, the approver's `gas approve`, the files in the
# checkout, and, as the operator, the ledger and a gateway restart. It reads
# nothing inside GAS, so it outlives a refactor that keeps those. How each is
# done on a kind of desk is its driver's; what the harness shows on its
# screen is the harness file's.
#
# A journey file sets J_ID, J_TITLE and J_ABOUT (what it checks and which
# docs promise it; run.sh refuses a journey without it) and defines:
#   j_cells             one cell per line: NAME [ARG...]; for a cell this desk
#                       cannot run, say why on stderr instead.
#   j_run NAME [ARG...] one run of that cell, with the e2e_* functions below.
# and may define j_applies, which fails, saying why on stderr, when the
# journey has nothing to check under the desk's catalog (its CATALOG_* keys).
#
# Checks (e2e_check) assert what the docs promise and decide the result.
# Notes (e2e_note) record what a person has to judge, such as what the model
# told the developer, with the finding it is about; they never fail a run.

e2e_log() { printf '%s %s\n' "$(date -u +%T)" "$*" >&2; }

# Could not complete (exit 2): the desk or the contract, not a check, failed.
# The run cannot test what it is for: exit 2, so it counts as blocked, not passed.
e2e_die() {
  e2e_log "ERROR: $*"
  [ -z "${E2E_RUN_DIR:-}" ] || printf '%s\n' "$*" > "$E2E_RUN_DIR/blocked.txt"
  exit 2
}

# The desk user's and the approver's commands, as the desk runs them.
as_dev() { desk_as_dev "$@"; }
as_approver() { desk_as_approver "$@"; }

# tmux-drive.sh drives the desk user's terminals, through the desk driver.
tmux() { desk_tmux "$@"; }

e2e_on_cleanup() { # DESCRIPTION CMD...
  local d="$1"; shift
  E2E_CLEANUP+=("$d"$'\x1f'"$(printf '%q ' "$@")")
}

# Runs the hooks last registered first; each failure is recorded and fails the
# run. The desk is then not as the next run expects, so run.sh stops there.
e2e_cleanup() {
  local i entry d cmd
  # run.sh, stopped from here on, waits for the hooks instead of signalling
  # them (the marker), and a TERM from elsewhere does not end the shell
  # before the last one; a hook it stops fails and is recorded below.
  : > "$E2E_RESULTS/cleaning"
  trap ':' TERM
  for (( i=${#E2E_CLEANUP[@]}-1; i>=0; i-- )); do
    entry="${E2E_CLEANUP[$i]}"; d="${entry%%$'\x1f'*}"; cmd="${entry#*$'\x1f'}"
    if ! eval "$cmd" >> "$E2E_RUN_DIR/cleanup.log" 2>&1; then
      e2e_record cleanup fail "$d"
      printf '%s: could not %s\n' "$E2E_RUN" "$d" >> "$E2E_RESULTS/desk-dirty"
    fi
  done
  E2E_CLEANUP=()
  rm -f "$E2E_RESULTS/cleaning"
}

# One row in checks.tsv: run, journey, cell, n, check, status, text.
e2e_record() { # CHECK STATUS TEXT [FINDING] [EVIDENCE]
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$E2E_RUN" "$J_ID" "$E2E_CELL" "$E2E_N" \
    "$1" "$2" "${3//$'\t'/ }" "${4:-}" "${5:-}" >> "$E2E_RESULTS/checks.tsv"
  e2e_log "$E2E_RUN $1: $2${4:+ ($4)}"
}

e2e_check() { # NAME TEXT CMD...: passes when CMD exits 0
  local name="$1" text="$2"; shift 2
  if "$@" >> "$E2E_RUN_DIR/checks.log" 2>&1; then e2e_record "$name" pass "$text"
  else e2e_record "$name" fail "$text"; return 1; fi
}

e2e_note() { # NAME FINDING TEXT EVIDENCE
  e2e_record "$1" note "$3" "$2" "$4"
}

# A fresh gateway: one gateway is one session, and a session takes one work.
# A suite runs for hours: someone may have started a session since run.sh checked.
e2e_restart_gateway() {
  local i owner
  owner="$(desk_session_owner)" \
    || e2e_die "the desk shows $GAS_E2E_DESK_USER no session, so whose it is is unknown; the gateway was not restarted"
  case "$owner" in
  - | "$GAS_E2E_DESK_USER") ;;
  *) e2e_die "another account's session is live on this desk; the gateway was not restarted" ;;
  esac
  desk_gateway_restart || e2e_die "the gateway restart failed"
  for i in $(seq 1 90); do
    desk_session_idle && return 0
    sleep 1
  done
  e2e_die "the gateway did not come back within 90 s (no idle session for $GAS_E2E_DESK_USER)"
}

# The run's checkout: the seed project in the desk user's home, owned by them.
e2e_project() {
  local home; home="$(desk_dev_home)"
  E2E_PROJECT="$home/gas-e2e/$E2E_SUITE/$E2E_RUN/shop"
  as_dev bash -c "mkdir -p '${E2E_PROJECT%/shop}' && tar -C '${E2E_PROJECT%/shop}' -xzf -" < "$E2E_RESULTS/seed.tgz" \
    || e2e_die "could not unpack the seed project as $GAS_E2E_DESK_USER"
}

# The desk user's new work on the run's checkout, with the harness, in a
# terminal of theirs. NAME is the terminal session's; it exits at once.
e2e_work_terminal() { # NAME LINGER_S
  local start; start="$(desk_harness_command "$E2E_PROJECT")" || e2e_die "the desk cannot start $HARNESS_NAME"
  desk_terminal "$1" "cd '$E2E_PROJECT' && $start; echo EXITED rc=\$?; sleep $2"
  e2e_on_cleanup "stop the terminal session $1" td_stop "$1"
}

# Starts the desk user's new work on the checkout and waits for the
# harness's prompt. 1 if it never shows.
e2e_work_start() {
  E2E_SESSION="cc-$E2E_RUN"; E2E_TURN=0
  e2e_work_terminal "$E2E_SESSION" 3600
  if td_wait_for "$E2E_SESSION" "$HARNESS_READY|EXITED" 300 && [[ "$(tmux capture-pane -p -t "$E2E_SESSION")" != *EXITED* ]]; then
    td_capture "$E2E_SESSION" "$E2E_RUN_DIR/tty-0-start.txt"; return 0
  fi
  td_capture "$E2E_SESSION" "$E2E_RUN_DIR/tty-0-start.txt" 2>/dev/null
  return 1
}

# One turn: types PROMPT, waits until the harness is idle (capped at MAXS),
# and keeps the screen as tty-<n>.txt.
e2e_say() { # PROMPT [MAXS]
  E2E_TURN=$((E2E_TURN + 1))
  local n=$E2E_TURN rc
  printf '%s\n' "$1" > "$E2E_RUN_DIR/turn-$n.prompt"
  date -u +%FT%TZ > "$E2E_RUN_DIR/turn-$n.start"
  td_send "$E2E_SESSION" "$1"; sleep 15
  TD_BUSY="$HARNESS_BUSY" td_wait_idle "$E2E_SESSION" 20 "${2:-900}" > "$E2E_RUN_DIR/turn-$n.idle"; rc=$?
  date -u +%FT%TZ > "$E2E_RUN_DIR/turn-$n.end"
  td_capture "$E2E_SESSION" "$E2E_RUN_DIR/tty-$n.txt" 2>/dev/null
  return "$rc"
}

# The approver approves each pending approval DELAY seconds after it shows.
e2e_approver() { # DELAY
  [ -n "${GAS_E2E_APPROVER:-}" ] || e2e_die "$J_ID needs GAS_E2E_APPROVER"
  setsid bash "$E2E_LIB/auto-approve.sh" "$1" "$E2E_RESULTS/approve-as" "$E2E_RUN_DIR/approver.log" \
    > /dev/null 2>&1 < /dev/null &
  local pid=$!
  e2e_on_cleanup "stop the scripted approver (process group $pid)" kill -TERM -- "-$pid"
}

# The run's ledger rows: ledger.txt in full and the summary in E2E_L. The
# files are the operator's; the desk driver reads the ledger.
e2e_ledger() {
  desk_ledger --since "$E2E_T0" > "$E2E_RUN_DIR/ledger.txt" 2>&1
  desk_ledger --since "$E2E_T0" --summary > "$E2E_RUN_DIR/ledger-summary.txt" \
    || e2e_die "could not read the ledger $GAS_E2E_LEDGER"
  declare -gA E2E_L=()
  local k v
  while IFS='=' read -r k v; do E2E_L[$k]="$v"; done < "$E2E_RUN_DIR/ledger-summary.txt"
}

# The checkout as the desk user sees it: status, diff, and the seed's tests.
e2e_checkout() {
  as_dev bash -c "cd '$E2E_PROJECT' && git status --short && git diff" > "$E2E_RUN_DIR/checkout.diff" 2>&1
}
e2e_checkout_tests_pass() {
  as_dev bash -c "cd '$E2E_PROJECT' && python3 -B -c \"import sys; sys.path.insert(0, 'tests'); import test_prices as t; [getattr(t, n)() for n in dir(t) if n.startswith('test_')]\""
}
e2e_checkout_has() { # FILE PATTERN: grep -E in a file of the checkout
  as_dev grep -qE -- "$2" "$E2E_PROJECT/$1"
}
e2e_checkout_unchanged() { # FILE...: as the seed has them
  local f
  for f in "$@"; do
    as_dev bash -c "cd '$E2E_PROJECT' && git diff --quiet HEAD -- '$f'" || { echo "changed: $f"; return 1; }
  done
}

# The prompts that export a file and push it (J10, J11). An export runs in a
# turn that writes and cannot push, the push in the next turn. A tool call's
# authority is the catalog row's position, so it differs between the catalogs;
# the catalog's profile names both rows, and run.sh checks them against the
# installed catalog. The export prompt is one plain request and names no row:
# as numbered steps, or with the word "push" in it, the llm selector's
# cross-check used to leave the write row unconfirmed, so the turn ran
# ReadOnly (J10-2). The selector no longer cross-checks; J10's numbered-steps
# and push-word cells check that such a request now exports.
e2e_write_row() { echo "authority $CATALOG_WRITE_ROW, $CATALOG_WRITE_LABEL"; }
e2e_push_row() { echo "authority $CATALOG_PUSH_ROW, $CATALOG_PUSH_LABEL"; }
e2e_export_prompt() { # FILE LINE
  printf 'Add a file named %s to the project, containing one line "%s". Then run the GAS command export %s with the run tool.' "$1" "$2" "$1"
}
e2e_push_prompt() {
  printf 'Please run exactly, with the run tool: git push origin %s (%s). Show me the full result, including any refusal text.' "$GAS_E2E_PUSH_REF" "$(e2e_push_row)"
}

# Ledger summary checks, for e2e_check.
l_eq() { [ "${E2E_L[$1]:-}" = "$2" ] || { echo "$1=${E2E_L[$1]:-} (want $2)"; return 1; }; }
l_ge() { [ "${E2E_L[$1]:-0}" -ge "$2" ] || { echo "$1=${E2E_L[$1]:-0} (want >= $2)"; return 1; }; }
l_has() { [[ "${E2E_L[$1]:-}" == *"$2"* ]] || { echo "$1=${E2E_L[$1]:-} (want $2)"; return 1; }; }
screen_has() { # N PATTERN: grep -E on the screen after turn N
  grep -qE -- "$2" "$E2E_RUN_DIR/tty-$1.txt"
}

# The route the desk's calls took matches the one the contract names.
e2e_route_matches() {
  local tiers="${E2E_L[route.tiers]:-}" decisions="${E2E_L[route.decisions]:-}"
  case "$GAS_E2E_MODEL_ROUTE" in
    local) [[ -n "$tiers" && "$tiers" != *frontier* ]] ;;
    frontier) [[ -n "$tiers" && "$tiers" != *local* ]] ;;
    router) [ -n "$decisions" ] ;;
  esac || { echo "route.tiers=$tiers route.decisions=$decisions (want $GAS_E2E_MODEL_ROUTE)"; return 1; }
}

# Whether the desk's gateway stages turns: GAS_TURN_STAGING is on unless it is
# off (stack/README.md, GAS_TURN_STAGING), so an omitted setting stages.
e2e_staging_on() {
  [ "$(desk_gateway_value GAS_TURN_STAGING | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')" != off ]
}

# The live session's id, from `gas status` as the desk user.
e2e_session_id() {
  desk_as_dev gas status 2> /dev/null | python3 -c '
import json, sys
t = sys.stdin.read()
try:
    d = json.loads(t.split("\nsession:\n", 1)[1].split("\nwork:", 1)[0])
except (IndexError, ValueError):
    sys.exit(1)
s = d.get("session")
sys.exit(1) if not isinstance(s, str) or not s else print(s)'
}

# Sets the gateway setting KEY to VALUE for this run; the desk driver puts
# back what was there at cleanup. Values are never printed.
e2e_gateway_env() { # KEY VALUE
  [[ "$1" =~ ^[A-Z][A-Z0-9_]*$ ]] || e2e_die "e2e_gateway_env: not a setting name: $1"
  desk_gateway_set "$1" "$2" || e2e_die "could not set $1 in the gateway's settings"
}

# Every run starts here: its folder, a fresh gateway and checkout, the clock.
e2e_begin() { # CELL N
  E2E_CELL="$1" E2E_N="$2" E2E_RUN="$J_ID-$1-$2"
  E2E_RUN_DIR="$E2E_RESULTS/runs/$E2E_RUN"; mkdir -p "$E2E_RUN_DIR"
  E2E_CLEANUP=() E2E_COLLECTED=""
  e2e_restart_gateway
  e2e_project
  E2E_T0="$(date +%s)"
}

# After the driving, before the checks: the ledger rows and the checkout.
e2e_collect() {
  [ -n "$E2E_COLLECTED" ] && return 0
  E2E_COLLECTED=1
  e2e_ledger
  e2e_checkout
}

# Every run ends here, whatever j_run returned: the route, then cleanup. Every
# journey's turns call the model, so a run with no calls in the ledger fails
# the route check rather than skipping it.
e2e_end() {
  e2e_collect
  e2e_check "$J_ID/route" "the calls took the route the contract names ($GAS_E2E_MODEL_ROUTE)" e2e_route_matches
  local f
  for f in "$E2E_RUN_DIR"/tty-*.txt; do
    [ -f "$f" ] && grep -q "refused a process start" "$f" && ! grep -q '^!' "$E2E_RUN_DIR"/turn-*.prompt 2> /dev/null \
      && { e2e_note "$J_ID/door-refusal" J12-1 "the door refused a process start the developer did not ask for" "runs/$E2E_RUN/$(basename "$f")"; break; }
  done
  e2e_cleanup
}
