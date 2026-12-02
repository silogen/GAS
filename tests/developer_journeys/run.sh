#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Run the developer journeys against an installed desk, as its people use it,
# and write the evidence and a results table. See README.md.

set -Eeuo pipefail

E2E_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
E2E_LIB="$E2E_HOME/lib"

usage() {
  cat <<'EOF'
Usage:
  run.sh --desk FILE [--only J4,J5] [--runs N] [--results DIR] [--require-all]
  run.sh --desk FILE --check [--require-all]
  run.sh --list

Options:
  --desk FILE     The desk's environment contract (desk.env.example). A
                  GAS_E2E_* variable already in the environment wins.
  --only LIST     Journeys to run, by id (default: all of journeys/)
  --runs N        Runs per cell (default 3)
  --results DIR   Where the evidence goes (default ./gas-e2e-results/<time>)
  --check         Check the desk against the contract, run nothing
  --require-all   Stop before any journey runs when one, or a cell of one,
                  would not run on this desk (no approver, no test repository)
  --list          List the journeys and what each checks

Exit status: 0 every check passed or is a known failure, 1 a check failed,
2 the run could not complete (the desk or the contract, not a check).
Set GAS_E2E_KEEP=1 to keep the desk user's checkouts.
EOF
}

die() { echo "ERROR: $*" >&2; exit 2; }

desk="" only="" runs=3 results="" check_only="" list_only="" require_all=""
while [ "$#" -gt 0 ]; do
  case "$1" in
  --desk) desk="${2:?--desk requires a value}"; shift 2 ;;
  --only) only="${2:?--only requires a value}"; shift 2 ;;
  --runs) runs="${2:?--runs requires a value}"; shift 2 ;;
  --results) results="${2:?--results requires a value}"; shift 2 ;;
  --check) check_only=1; shift ;;
  --require-all) require_all=1; shift ;;
  --list) list_only=1; shift ;;
  -h | --help) usage; exit 0 ;;
  *) die "unknown argument: $1 (see --help)" ;;
  esac
done
[[ "$runs" =~ ^[1-9][0-9]*$ ]] || die "--runs must be a positive number"

journey_id() { local id; id="$(basename "$1" .sh)"; id="${id%%-*}"; echo "J$((10#${id#J}))"; }
journey_files() {
  local f
  for f in "$E2E_HOME"/journeys/J*.sh; do
    if [ -z "$only" ] || [[ ",$only," == *",$(journey_id "$f"),"* ]]; then printf '%s\n' "$f"; fi
  done
}
known=","
for f in "$E2E_HOME"/journeys/J*.sh; do known+="$(journey_id "$f"),"; done
for want in ${only//,/ }; do
  [[ "$known" == *",$want,"* ]] || die "--only $want: no journey with that id (see --list)"
done

# Each journey file must say what it checks.
journey_meta() { # FILE: prints id, title, about; fails without them
  ( J_ID="" J_TITLE="" J_ABOUT=""
    # shellcheck disable=SC1090
    source "$1"
    if [ -z "$J_ID" ] || [ -z "$J_TITLE" ] || [ -z "$J_ABOUT" ] || ! declare -F j_cells j_run > /dev/null; then
      echo "ERROR: $1 needs J_ID, J_TITLE, J_ABOUT, j_cells and j_run" >&2; exit 2
    fi
    printf '%s\t%s\t%s\n' "$J_ID" "$J_TITLE" "${J_ABOUT//$'\n'/ }" )
}

if [ -n "$list_only" ]; then
  while read -r f; do
    IFS=$'\t' read -r id title about < <(journey_meta "$f")
    printf '%s  %s\n' "$id" "$title"; printf '%s\n\n' "$about" | fold -s -w 78 | sed 's/^/    /'
  done < <(journey_files)
  exit 0
fi

# The contract: KEY=VALUE lines, never run as shell.
[ -n "$desk" ] || die "--desk FILE is required (copy desk.env.example)"
[ -f "$desk" ] || die "no such contract file: $desk"
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"  # a file saved on Windows
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  [[ "$line" =~ ^(GAS_E2E_[A-Z0-9_]+)=(.*)$ ]] || die "$desk: not a GAS_E2E_KEY=VALUE line: $line"
  k="${BASH_REMATCH[1]}" v="${BASH_REMATCH[2]}"
  [ -n "${!k+x}" ] || export "$k=$v"
done < "$desk"
for k in GAS_E2E_ENVIRONMENT GAS_E2E_DESK_USER GAS_E2E_CATALOG GAS_E2E_MODEL_ROUTE; do
  [ -n "${!k:-}" ] || die "$desk: $k is required"
done
[[ "$GAS_E2E_ENVIRONMENT" =~ ^[a-z0-9]+-[a-z0-9]+-[a-z0-9]+$ ]] \
  || die "GAS_E2E_ENVIRONMENT must be <os>-<where>-<route>, such as ubuntu24-vm-router (README.md, The environment contract): $GAS_E2E_ENVIRONMENT"
case "$GAS_E2E_MODEL_ROUTE" in local | router | frontier) ;; *) die "GAS_E2E_MODEL_ROUTE must be local, router or frontier" ;; esac

# The desk driver and the harness file the contract names (README.md, "Desk
# drivers" and "Harnesses"). One that is missing, or a driver without every
# function, stops the run before anything touches the desk.
: "${GAS_E2E_PLATFORM:=linux}" "${GAS_E2E_HARNESS:=claude-code}"
for k in GAS_E2E_PLATFORM GAS_E2E_HARNESS; do
  [[ "${!k}" =~ ^[a-z0-9][a-z0-9-]*$ ]] || die "$k must be a name like linux or claude-code: ${!k}"
done
[ -f "$E2E_LIB/desk/$GAS_E2E_PLATFORM.sh" ] || die "no desk driver for GAS_E2E_PLATFORM=$GAS_E2E_PLATFORM (lib/desk/$GAS_E2E_PLATFORM.sh)"
[ -f "$E2E_LIB/harness/$GAS_E2E_HARNESS.sh" ] || die "no harness file for GAS_E2E_HARNESS=$GAS_E2E_HARNESS (lib/harness/$GAS_E2E_HARNESS.sh)"
# shellcheck disable=SC2034  # read by journey.sh
HARNESS_ID="" HARNESS_NAME="" HARNESS_READY="" HARNESS_BUSY="" DESK_NO_JOURNEYS=""
# shellcheck disable=SC1090
source "$E2E_LIB/desk/$GAS_E2E_PLATFORM.sh"
# shellcheck disable=SC1090
source "$E2E_LIB/harness/$GAS_E2E_HARNESS.sh"
for fn in desk_as_dev desk_as_approver desk_dev_home desk_tmux desk_terminal desk_harness_command desk_approve_wrapper \
  desk_session_owner desk_gateway_restart desk_session_idle desk_ledger desk_catalog desk_gateway_value desk_gateway_set \
  desk_preflight desk_lock desk_describe desk_end_suite; do
  declare -F "$fn" > /dev/null || die "lib/desk/$GAS_E2E_PLATFORM.sh does not define $fn"
done
for k in HARNESS_ID HARNESS_NAME HARNESS_READY HARNESS_BUSY; do
  [ -n "${!k}" ] || die "lib/harness/$GAS_E2E_HARNESS.sh does not set $k"
done
export GAS_E2E_LEDGER GAS_E2E_STACK GAS_E2E_PLATFORM GAS_E2E_HARNESS

# The catalog's profile: what its docs promise (README.md, "Catalogs"). Only
# the profile sets these, so the environment cannot fill one it lacks.
profile="catalogs/$GAS_E2E_CATALOG.env"
[[ "$GAS_E2E_CATALOG" =~ ^[a-z0-9][a-z0-9-]*$ ]] && [ -f "$E2E_HOME/$profile" ] \
  || die "no profile for GAS_E2E_CATALOG=$GAS_E2E_CATALOG ($profile)"
profile_keys=" CATALOG_SHIPPED CATALOG_CODE_CHANGE_WAITS CATALOG_WRITE_ROW CATALOG_WRITE_LABEL CATALOG_PUSH_ROW CATALOG_PUSH_LABEL CATALOG_PULL_REQUESTS "
for k in $profile_keys; do printf -v "$k" '%s' ""; done
while IFS= read -r line || [ -n "$line" ]; do
  line="${line%$'\r'}"  # a file saved on Windows
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  [[ "$line" =~ ^(CATALOG_[A-Z_]+)=(.*)$ ]] || die "$profile: not a CATALOG_KEY=VALUE line: $line"
  k="${BASH_REMATCH[1]}" v="${BASH_REMATCH[2]}"
  [[ "$profile_keys" == *" $k "* ]] || die "$profile: unknown key $k"
  printf -v "$k" '%s' "$v"
done < "$E2E_HOME/$profile"
[[ "$CATALOG_SHIPPED" =~ ^[a-z0-9][a-z0-9.-]*\.json$ ]] || die "$profile: CATALOG_SHIPPED must name a file in \$GAS_E2E_STACK/catalog/"
for k in CATALOG_CODE_CHANGE_WAITS CATALOG_PULL_REQUESTS; do
  case "${!k}" in yes | no) ;; *) die "$profile: $k must be yes or no" ;; esac
done
for k in CATALOG_WRITE_ROW CATALOG_PUSH_ROW; do [[ "${!k}" =~ ^[0-9]+$ ]] || die "$profile: $k must be a row's role_id"; done
for k in CATALOG_WRITE_LABEL CATALOG_PUSH_LABEL; do [[ "${!k}" =~ ^[A-Za-z][A-Za-z\ ]*$ ]] || die "$profile: $k must be a row's label"; done

# The desk matches the contract, or nothing runs.
preflight() {
  local have router frontier upstream
  # First: a suite already running changes the gateway's settings and
  # restarts it, so a check taken under it would fail for that reason.
  desk_lock || die "cannot hold the desk for this suite"
  desk_preflight
  # A driver that runs no journey yet still checks the desk (--check), and says why.
  if [ -n "${DESK_NO_JOURNEYS:-}" ]; then
    [ -n "$check_only" ] && [ -z "$require_all" ] \
      || die "the $GAS_E2E_PLATFORM driver runs no journey yet: $DESK_NO_JOURNEYS. --check checks the desk alone"
  else
    desk_harness_command PROJECT > /dev/null || die "GAS_E2E_HARNESS=$GAS_E2E_HARNESS: this desk cannot start it"
  fi
  have="$(desk_catalog | python3 "$E2E_LIB/catalog_check.py" - "$GAS_E2E_STACK/catalog/$CATALOG_SHIPPED" \
    "$CATALOG_WRITE_ROW:$CATALOG_WRITE_LABEL" "$CATALOG_PUSH_ROW:$CATALOG_PUSH_LABEL" ${GAS_E2E_PUSH_REPO:+"$GAS_E2E_PUSH_REPO"})" \
    || die "the installed catalog does not fit GAS_E2E_CATALOG=$GAS_E2E_CATALOG ($profile, $GAS_E2E_STACK/catalog/$CATALOG_SHIPPED): $have"
  # Settings that cannot be read stop the run rather than read as unset.
  router="$(desk_gateway_value LEMON_ROUTER)" && frontier="$(desk_gateway_value LEMON_FORCE_FRONTIER)" \
    && upstream="$(desk_gateway_value FRONTIER_UPSTREAM)" || die "cannot read the gateway's settings"
  case "$GAS_E2E_MODEL_ROUTE" in
  router) [ "$router" = on ] || die "GAS_E2E_MODEL_ROUTE=router, but the gateway's settings have no LEMON_ROUTER=on" ;;
  frontier) [ "$frontier" = 1 ] || die "GAS_E2E_MODEL_ROUTE=frontier, but the gateway's settings have no LEMON_FORCE_FRONTIER=1" ;;
  local) [ "$router" != on ] && [ "$frontier" != 1 ] \
    || die "GAS_E2E_MODEL_ROUTE=local, but the gateway's settings turn the router or the frontier on" ;;
  esac
  if [ "$GAS_E2E_MODEL_ROUTE" != local ]; then
    [ -n "$upstream" ] || die "GAS_E2E_MODEL_ROUTE=$GAS_E2E_MODEL_ROUTE, but the gateway's settings have no FRONTIER_UPSTREAM"
  fi
  desk_ledger --since "$(date +%s)" --summary > /dev/null \
    || die "cannot read the ledger $GAS_E2E_LEDGER (GAS_E2E_LEDGER)"
  echo "desk ok: $GAS_E2E_ENVIRONMENT, $GAS_E2E_PLATFORM desk, $HARNESS_NAME, $GAS_E2E_CATALOG catalog, $GAS_E2E_MODEL_ROUTE route, desk user $GAS_E2E_DESK_USER, approver ${GAS_E2E_APPROVER:-none}"
  [ -z "${DESK_NO_JOURNEYS:-}" ] || echo "no journey runs on a $GAS_E2E_PLATFORM desk yet: $DESK_NO_JOURNEYS"
}
# The desk's clock against the Date header of GitHub's /rate_limit (the root's
# is cached), the least of three reads, each taken before its request: a late
# answer only reads high, and in sync the least reads +0 or less. A desk ahead of GitHub cannot mint the App token,
# so nothing pushes (J10-1); this warns and runs anyway, so a run can show the
# finding fixed. Behind a proxy that rewrites Date it is only a hint.
github_clock() {
  local t0 d off least=""
  for _ in 1 2 3; do
    t0="$(date +%s)"
    d="$(curl -sI --max-time 10 https://api.github.com/rate_limit 2> /dev/null | tr -d '\r' | sed -n 's/^[Dd]ate: //p')"
    [ -n "$d" ] || continue
    off=$(( t0 - $(date -d "$d" +%s) ))
    [ -n "$least" ] && [ "$least" -le "$off" ] || least="$off"
  done
  [ -n "$least" ] || { echo "unknown (api.github.com did not answer)"; return; }
  printf 'desk %+d s against api.github.com\n' "$least"
}
# A journey's processes do not need the desk's lock: run.sh holds it.
close_lock() { if [ -n "${E2E_LOCK_FD:-}" ]; then exec {E2E_LOCK_FD}<&-; fi; }
# The cells a journey runs on this desk, and in WHY_FILE why any is left out.
# Fails with 3 only when the journey has nothing to check under this catalog
# (j_applies, README.md, "Adding a journey"), and with 1 when j_cells fails.
journey_cells() { # FILE WHY_FILE
  # shellcheck disable=SC1090,SC1091
  ( close_lock; source "$E2E_LIB/journey.sh"; source "$1"
    if declare -F j_applies > /dev/null && ! j_applies; then exit 3; fi
    j_cells || exit 1 ) 2> "$2"
}

preflight
if [ -n "${GAS_E2E_PUSH_REPO:-}" ]; then
  clock="$(github_clock)"
  [[ "$clock" =~ ^desk\ \+[1-9] ]] && echo "warning: $clock: J10 and J11's push will fail to mint the App token (J10-1); sync the clock (chrony) first" >&2
fi
if [ -n "$require_all" ]; then
  why_file="$(mktemp)"
  while read -r f; do
    IFS=$'\t' read -r id _ _ < <(journey_meta "$f") || exit 2
    rc=0; cells="$(journey_cells "$f" "$why_file")" || rc=$?
    [ "$rc" -eq 3 ] && continue
    [ "$rc" -eq 0 ] && [ -n "$cells" ] && [ ! -s "$why_file" ] \
      || { r="$(tr '\n' ' ' < "$why_file")"; rm -f "$why_file"; [ "$rc" -eq 0 ] || r="j_cells failed ($rc): $r"
        die "--require-all: $id would not run in full on this desk: ${r:-it has no cells}"; }
  done < <(journey_files)
  rm -f "$why_file"
fi
[ -n "$check_only" ] && exit 0

E2E_SUITE="$(date -u +%Y%m%dT%H%M%SZ)"
E2E_RESULTS="$(mkdir -p "${results:-./gas-e2e-results/$E2E_SUITE}" && cd "${results:-./gas-e2e-results/$E2E_SUITE}" && pwd)"
E2E_TMUX="gas-e2e-$E2E_SUITE"
export E2E_HOME E2E_LIB E2E_SUITE E2E_RESULTS E2E_TMUX
: > "$E2E_RESULTS/checks.tsv"
bash "$E2E_LIB/seed.sh" "$E2E_RESULTS/seed.tgz"
desk_approve_wrapper "$E2E_RESULTS/approve-as"

# The commit that last changed PATH (from the toolkit's directory), +changes when
# it differs from it; unknown outside a git checkout.
rev_of() {
  local r
  r="$(git -C "$E2E_HOME" log -1 --format=%h -- "$1" 2> /dev/null)" && [ -n "$r" ] || { echo unknown; return; }
  git -C "$E2E_HOME" diff --quiet HEAD -- "$1" 2> /dev/null && echo "$r" || echo "$r+changes"
}

# What was tested, for results.md.
{
  echo "environment=$GAS_E2E_ENVIRONMENT"
  echo "platform=$GAS_E2E_PLATFORM"
  echo "harness=$HARNESS_NAME $(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["harnesses"][sys.argv[2]]["pinned"], "(pinned)")' "$GAS_E2E_STACK/harness/releases.json" "$HARNESS_ID" 2> /dev/null || echo unknown)"
  echo "catalog=$GAS_E2E_CATALOG"
  echo "route=$GAS_E2E_MODEL_ROUTE"
  echo "toolkit=$(rev_of .)"
  echo "skill=${GAS_E2E_SKILL_REV:-$(rev_of ../../.agents/skills/gas-developer-e2e)}"
  desk_describe
  echo "started=$E2E_SUITE"
  echo "runs=$runs"
  [ -z "${GAS_E2E_PUSH_REPO:-}" ] || echo "github_clock=$(github_clock)"
} > "$E2E_RESULTS/build.txt"

# A signal to run.sh alone would release the lock while the journey still
# runs, before it puts the desk's settings back. Pass it on as TERM to the
# journey's process group, so the command it is running stops too (sudo
# passes TERM on), wait for its cleanup and the suite's, and only then exit,
# which releases the lock.
journey_pid=""
stop_suite() { # SIGNAL
  trap '' TERM INT HUP
  echo "run.sh: $1: stopping the journey; the desk stays locked until it has cleaned up" >&2
  if [ -n "$journey_pid" ]; then
    # Under set -e, a journey that has just exited (kill fails) or that TERM
    # ended (wait returns 143) would skip desk_end_suite.
    # One already putting the desk back is left to finish (journey.sh, e2e_cleanup).
    [ -e "$E2E_RESULTS/cleaning" ] || kill -TERM -- "-$journey_pid" 2> /dev/null || true
    while kill -0 "$journey_pid" 2> /dev/null; do wait "$journey_pid" 2> /dev/null || true; done
  fi
  desk_end_suite
  exit $((128 + $(kill -l "$1")))
}
trap 'stop_suite TERM' TERM
trap 'stop_suite INT' INT
trap 'stop_suite HUP' HUP

blocked=0
while read -r f; do
  IFS=$'\t' read -r id _ _ < <(journey_meta "$f") || exit 2
  rc=0; cells="$(journey_cells "$f" "$E2E_RESULTS/$id.cells.err")" || rc=$?
  left_out="$(tr '\n' ' ' < "$E2E_RESULTS/$id.cells.err")"
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then
    blocked=1
    printf '%s\t%s\t\t\t%s\tblocked\t%s\t\t\n' "$id" "$id" "$id" "j_cells failed ($rc): $left_out" >> "$E2E_RESULTS/checks.tsv"
    echo "$id: j_cells failed ($rc): $left_out" >&2
    continue
  fi
  if [ -z "$cells" ] || [ -n "$left_out" ]; then
    printf '%s\t%s\t\t\t%s\tnot-run\t%s\t\t\n' "-" "$id" "$id" "${left_out:-it has no cells}" >> "$E2E_RESULTS/checks.tsv"
    echo "$id: ${cells:+in part }not run: ${left_out:-it has no cells}" >&2
  fi
  [ -n "$cells" ] || continue
  while read -r cell args; do
    for n in $(seq 1 "$runs"); do
      if [ -s "$E2E_RESULTS/desk-dirty" ]; then
        blocked=1
        printf '%s\t%s\t%s\t%s\t%s\tblocked\t%s\t\t\n' "$id-$cell-$n" "$id" "$cell" "$n" "$id" \
          "stopped here: an earlier run left the desk changed ($(head -1 "$E2E_RESULTS/desk-dirty")); put it back by hand" >> "$E2E_RESULTS/checks.tsv"
        break 3
      fi
      rc=0
      # Its own process group (job control on for this one job), which
      # stop_suite signals as a whole.
      rm -f "$E2E_RESULTS/cleaning"
      set -m
      (
        close_lock
        # shellcheck disable=SC1091
        source "$E2E_LIB/journey.sh"
        # shellcheck disable=SC1091
        source "$E2E_LIB/tmux-drive.sh"
        # shellcheck disable=SC1090
        source "$f"
        set +e
        # Bash runs a TERM trap once the command in the foreground has ended,
        # so the cleanup never runs beside it.
        trap 'exit 143' TERM
        trap 'e2e_cleanup' EXIT
        e2e_begin "$cell" "$n"
        # shellcheck disable=SC2086
        j_run "$cell" $args
        e2e_end
      ) < /dev/null &
      journey_pid=$!
      set +m
      wait "$journey_pid" || rc=$?
      journey_pid=""
      if [ "$rc" -eq 2 ]; then
        blocked=1
        why="$(head -1 "$E2E_RESULTS/runs/$id-$cell-$n/blocked.txt" 2> /dev/null | tr '\t' ' ')"
        printf '%s\t%s\t%s\t%s\t%s\tblocked\t%s\t\t\n' "$id-$cell-$n" "$id" "$cell" "$n" "$id" "${why:-the run could not complete; see the log}" >> "$E2E_RESULTS/checks.tsv"
      fi
    done
  done <<< "$cells"
done < <(journey_files)

desk_end_suite

rc=0
python3 "$E2E_LIB/report.py" "$E2E_RESULTS" "$E2E_HOME/known-failures.yaml" || rc=$?
echo "results: $E2E_RESULTS/results.md"
[ "$blocked" -eq 1 ] && exit 2
exit "$rc"
