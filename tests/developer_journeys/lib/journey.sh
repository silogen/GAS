# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# shellcheck shell=bash

# journey.sh: what every journey uses. run.sh sources it, then one journey file.
#
# A journey drives an installed desk only the way its people do: the desk
# user's `gas claude` on a terminal (a tmux session of theirs), the approver's
# `gas approve`, the files in the checkout, and, as the operator, the ledger
# and `systemctl restart gas-gateway`. It reads nothing inside GAS, so it
# outlives a refactor that keeps those.
#
# A journey file sets J_ID, J_TITLE and J_ABOUT (what it checks and which
# docs promise it; run.sh refuses a journey without it) and defines:
#   j_cells             one cell per line: NAME [ARG...]. No line: the journey
#                       does not apply to this desk; say why on stderr.
#   j_run NAME [ARG...] one run of that cell, with the e2e_* functions below.
#
# Checks (e2e_check) assert what the docs promise and decide the result.
# Notes (e2e_note) record what a person has to judge, such as what the model
# told the developer, with the finding it is about; they never fail a run.

E2E_TD_BUSY='esc to interrupt\|Calling axis\|… ('

e2e_log() { printf '%s %s\n' "$(date -u +%T)" "$*" >&2; }

# Could not complete (exit 2): the desk or the contract, not a check, failed.
# The run cannot test what it is for: exit 2, so it counts as blocked, not passed.
e2e_die() {
  e2e_log "ERROR: $*"
  [ -z "${E2E_RUN_DIR:-}" ] || printf '%s\n' "$*" > "$E2E_RUN_DIR/blocked.txt"
  exit 2
}

# The desk user's and the approver's commands, as their login shells run them.
as_dev() { sudo -n -iu "$GAS_E2E_DESK_USER" "$@"; }
as_approver() { sudo -n -iu "$GAS_E2E_APPROVER" "$@"; }

# tmux-drive.sh drives the desk user's tmux server on a socket of this suite.
tmux() { sudo -n -u "$GAS_E2E_DESK_USER" tmux -L "$E2E_TMUX" "$@"; }

e2e_on_cleanup() { # DESCRIPTION CMD...
  local d="$1"; shift
  E2E_CLEANUP+=("$d"$'\x1f'"$(printf '%q ' "$@")")
}

# Runs the hooks last registered first; each failure is recorded and fails the
# run. The desk is then not as the next run expects, so run.sh stops there.
e2e_cleanup() {
  local i entry d cmd
  for (( i=${#E2E_CLEANUP[@]}-1; i>=0; i-- )); do
    entry="${E2E_CLEANUP[$i]}"; d="${entry%%$'\x1f'*}"; cmd="${entry#*$'\x1f'}"
    if ! eval "$cmd" >> "$E2E_RUN_DIR/cleanup.log" 2>&1; then
      e2e_record cleanup fail "$d"
      printf '%s: could not %s\n' "$E2E_RUN" "$d" >> "$E2E_RESULTS/desk-dirty"
    fi
  done
  E2E_CLEANUP=()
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
  local i out owner
  owner="$(as_dev gas status 2> /dev/null | python3 "$E2E_LIB/session_owner.py")" \
    || e2e_die "'gas status' as $GAS_E2E_DESK_USER shows no session, so whose it is is unknown; the gateway was not restarted"
  case "$owner" in
  - | "$GAS_E2E_DESK_USER") ;;
  *) e2e_die "another account's session is live on this desk; the gateway was not restarted" ;;
  esac
  sudo -n systemctl restart gas-gateway || e2e_die "systemctl restart gas-gateway failed"
  for i in $(seq 1 90); do
    out="$(as_dev gas status 2>/dev/null)" || true
    [[ "$out" == *'"started": false'* ]] && return 0
    sleep 1
  done
  e2e_die "the gateway did not come back within 90 s (gas status as $GAS_E2E_DESK_USER)"
}

# The run's checkout: the seed project in the desk user's home, owned by them.
e2e_project() {
  local home; home="$(getent passwd "$GAS_E2E_DESK_USER" | cut -d: -f6)"
  E2E_PROJECT="$home/gas-e2e/$E2E_SUITE/$E2E_RUN/shop"
  as_dev bash -c "mkdir -p '${E2E_PROJECT%/shop}' && tar -C '${E2E_PROJECT%/shop}' -xzf -" < "$E2E_RESULTS/seed.tgz" \
    || e2e_die "could not unpack the seed project as $GAS_E2E_DESK_USER"
}

# Starts the desk user's `gas claude --new-work --project` in their tmux
# session and waits for Claude Code's prompt. 1 if it never shows.
e2e_work_start() {
  E2E_SESSION="cc-$E2E_RUN"; E2E_TURN=0
  sudo -n -iu "$GAS_E2E_DESK_USER" tmux -L "$E2E_TMUX" new-session -d -s "$E2E_SESSION" -x 170 -y 50 \
    "cd '$E2E_PROJECT' && gas claude --new-work --project '$E2E_PROJECT'; echo EXITED rc=\$?; sleep 3600"
  e2e_on_cleanup "stop the terminal session $E2E_SESSION" td_stop "$E2E_SESSION"
  if td_wait_for "$E2E_SESSION" "for shortcuts|EXITED" 300 && [[ "$(tmux capture-pane -p -t "$E2E_SESSION")" != *EXITED* ]]; then
    td_capture "$E2E_SESSION" "$E2E_RUN_DIR/tty-0-start.txt"; return 0
  fi
  td_capture "$E2E_SESSION" "$E2E_RUN_DIR/tty-0-start.txt" 2>/dev/null
  return 1
}

# One turn: types PROMPT, waits until Claude Code is idle (capped at MAXS),
# and keeps the screen as tty-<n>.txt.
e2e_say() { # PROMPT [MAXS]
  E2E_TURN=$((E2E_TURN + 1))
  local n=$E2E_TURN rc
  printf '%s\n' "$1" > "$E2E_RUN_DIR/turn-$n.prompt"
  date -u +%FT%TZ > "$E2E_RUN_DIR/turn-$n.start"
  td_send "$E2E_SESSION" "$1"; sleep 15
  TD_BUSY="$E2E_TD_BUSY" td_wait_idle "$E2E_SESSION" 20 "${2:-900}" > "$E2E_RUN_DIR/turn-$n.idle"; rc=$?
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
# files are the operator's; only the reads need root.
# shellcheck disable=SC2024
e2e_ledger() {
  sudo -n python3 "$E2E_LIB/ledger.py" --since "$E2E_T0" "$GAS_E2E_LEDGER" > "$E2E_RUN_DIR/ledger.txt" 2>&1
  sudo -n python3 "$E2E_LIB/ledger.py" --since "$E2E_T0" --summary "$GAS_E2E_LEDGER" > "$E2E_RUN_DIR/ledger-summary.txt" \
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
# authority is the catalog row's position, so it differs between the catalogs:
# the row that writes is interactive's Development and production's
# Remediation (stack/catalog/*.catalog.json). The export prompt is one plain
# request and names no row: as numbered steps, or with the word "push" in it,
# the cross-check does not confirm the write row and the turn runs ReadOnly
# (J10-2).
e2e_write_row() {
  if [ "$GAS_E2E_CATALOG" = production ]; then echo "authority 2, Remediation"; else echo "authority 1, Development"; fi
}
e2e_push_row() {
  if [ "$GAS_E2E_CATALOG" = production ]; then echo "authority 4, Publish"; else echo "authority 3, Publish"; fi
}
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

# Sets KEY=VALUE in /etc/gas/gateway.env for this run and puts back what was
# there at cleanup. Values are never printed.
e2e_gateway_env() { # KEY VALUE
  local f=/etc/gas/gateway.env old
  [[ "$1" =~ ^[A-Z][A-Z0-9_]*$ ]] || e2e_die "e2e_gateway_env: not a setting name: $1"
  old="$(sudo -n grep -E "^$1=" "$f" | tail -1)" || true
  # Cleanup runs last first: the restart is added first so it follows the put-back.
  # Both are added before the edit, so a failed edit is put back too.
  e2e_on_cleanup "restart the gateway on the restored $f" sudo -n systemctl restart gas-gateway
  if [ -n "$old" ]; then
    e2e_on_cleanup "put back $1 in $f" bash -c "sudo -n sed -i '/^$1=/d' $f && printf '%s\n' \"\$1\" | sudo -n tee -a $f > /dev/null" _ "$old"
  else
    e2e_on_cleanup "remove $1 from $f" sudo -n sed -i "/^$1=/d" "$f"
  fi
  if ! { sudo -n sed -i "/^$1=/d" "$f" && printf '%s=%s\n' "$1" "$2" | sudo -n tee -a "$f" > /dev/null; }; then
    e2e_die "could not set $1 in $f"
  fi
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
