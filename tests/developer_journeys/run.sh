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
  run.sh --desk FILE [--only J4,J5] [--runs N] [--results DIR]
  run.sh --desk FILE --check
  run.sh --list

Options:
  --desk FILE     The desk's environment contract (desk.env.example). A
                  GAS_E2E_* variable already in the environment wins.
  --only LIST     Journeys to run, by id (default: all of journeys/)
  --runs N        Runs per cell (default 3)
  --results DIR   Where the evidence goes (default ./gas-e2e-results/<time>)
  --check         Check the desk against the contract, run nothing
  --list          List the journeys and what each checks

Exit status: 0 every check passed or is a known failure, 1 a check failed,
2 the run could not complete (the desk or the contract, not a check).
Set GAS_E2E_KEEP=1 to keep the desk user's checkouts.
EOF
}

die() { echo "ERROR: $*" >&2; exit 2; }

desk="" only="" runs=3 results="" check_only="" list_only=""
while [ "$#" -gt 0 ]; do
  case "$1" in
  --desk) desk="${2:?--desk requires a value}"; shift 2 ;;
  --only) only="${2:?--only requires a value}"; shift 2 ;;
  --runs) runs="${2:?--runs requires a value}"; shift 2 ;;
  --results) results="${2:?--results requires a value}"; shift 2 ;;
  --check) check_only=1; shift ;;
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
  [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
  [[ "$line" =~ ^(GAS_E2E_[A-Z0-9_]+)=(.*)$ ]] || die "$desk: not a GAS_E2E_KEY=VALUE line: $line"
  k="${BASH_REMATCH[1]}" v="${BASH_REMATCH[2]}"
  [ -n "${!k+x}" ] || export "$k=$v"
done < "$desk"
: "${GAS_E2E_LEDGER:=/var/lib/gas-broker/audit.db}" "${GAS_E2E_STACK:=/opt/gas/stack}"
export GAS_E2E_LEDGER GAS_E2E_STACK
for k in GAS_E2E_ENVIRONMENT GAS_E2E_DESK_USER GAS_E2E_CATALOG GAS_E2E_MODEL_ROUTE; do
  [ -n "${!k:-}" ] || die "$desk: $k is required"
done
case "$GAS_E2E_CATALOG" in interactive | production) ;; *) die "GAS_E2E_CATALOG must be interactive or production" ;; esac
case "$GAS_E2E_MODEL_ROUTE" in local | router | frontier) ;; *) die "GAS_E2E_MODEL_ROUTE must be local, router or frontier" ;; esac

# The desk matches the contract, or nothing runs.
preflight() {
  local c want have owner f=/etc/gas/gateway.env
  for c in python3 tmux git tar setsid sha256sum; do
    command -v "$c" > /dev/null || die "$c is not installed"
  done
  sudo -n true 2> /dev/null || die "the journeys restart the gateway and read the ledger with sudo: run 'sudo -v' first, or use an operator account with passwordless sudo"
  id "$GAS_E2E_DESK_USER" > /dev/null 2>&1 || die "no account $GAS_E2E_DESK_USER (GAS_E2E_DESK_USER)"
  # Output is captured before matching: grep -q under pipefail would fail the pipe.
  status="$(sudo -n -iu "$GAS_E2E_DESK_USER" gas status 2> /dev/null)" \
    || die "'gas status' fails as $GAS_E2E_DESK_USER: is the desk installed with --desk-user $GAS_E2E_DESK_USER?"
  # Only the session's owner gets its fields; anyone else gets started and you.
  owner="$(printf '%s\n' "$status" | python3 -c '
import json, sys
t = sys.stdin.read()
try:
    d = json.loads(t.split("\nsession:\n", 1)[1].split("\nwork:", 1)[0])
except (IndexError, ValueError):
    sys.exit("no session in gas status")
print("-" if d.get("started") is False else d.get("user") if "session" in d else "")
')" || die "'gas status' as $GAS_E2E_DESK_USER shows no session: is $GAS_E2E_DESK_USER in gas-session?"
  case "$owner" in
  - | "$GAS_E2E_DESK_USER") ;;
  *) die "another account's session is live on this desk; the journeys restart the gateway and would end it" ;;
  esac
  if [ -n "${GAS_E2E_APPROVER:-}" ]; then
    sudo -n -iu "$GAS_E2E_APPROVER" gas approve list > /dev/null 2>&1 || die "'gas approve list' fails as $GAS_E2E_APPROVER (GAS_E2E_APPROVER): is it in the gas-approvers group?"
  fi
  case "$GAS_E2E_CATALOG" in interactive) want=interactive.catalog.json ;; production) want=deskside.catalog.json ;; esac
  have="$(sudo -n cat /etc/gas/catalog.json | python3 "$E2E_LIB/catalog_check.py" - "$GAS_E2E_STACK/catalog/$want" ${GAS_E2E_PUSH_REPO:+"$GAS_E2E_PUSH_REPO"})" \
    || die "/etc/gas/catalog.json is not $GAS_E2E_STACK/catalog/$want (GAS_E2E_CATALOG=$GAS_E2E_CATALOG): $have"
  val() { sudo -n grep -E "^$1=" "$f" | tail -1 | cut -d= -f2-; }
  case "$GAS_E2E_MODEL_ROUTE" in
  router) [ "$(val LEMON_ROUTER)" = on ] || die "GAS_E2E_MODEL_ROUTE=router, but $f has no LEMON_ROUTER=on" ;;
  frontier) [ "$(val LEMON_FORCE_FRONTIER)" = 1 ] || die "GAS_E2E_MODEL_ROUTE=frontier, but $f has no LEMON_FORCE_FRONTIER=1" ;;
  local) [ "$(val LEMON_ROUTER)" != on ] && [ "$(val LEMON_FORCE_FRONTIER)" != 1 ] || die "GAS_E2E_MODEL_ROUTE=local, but $f turns the router or the frontier on" ;;
  esac
  if [ "$GAS_E2E_MODEL_ROUTE" != local ]; then
    sudo -n grep -qE '^FRONTIER_UPSTREAM=.' "$f" || die "GAS_E2E_MODEL_ROUTE=$GAS_E2E_MODEL_ROUTE, but $f has no FRONTIER_UPSTREAM"
  fi
  sudo -n python3 "$E2E_LIB/ledger.py" --since "$(date +%s)" --summary "$GAS_E2E_LEDGER" > /dev/null \
    || die "cannot read the ledger $GAS_E2E_LEDGER (GAS_E2E_LEDGER)"
  echo "desk ok: $GAS_E2E_ENVIRONMENT, $GAS_E2E_CATALOG catalog, $GAS_E2E_MODEL_ROUTE route, desk user $GAS_E2E_DESK_USER, approver ${GAS_E2E_APPROVER:-none}"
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
preflight
if [ -n "${GAS_E2E_PUSH_REPO:-}" ]; then
  clock="$(github_clock)"
  [[ "$clock" =~ ^desk\ \+[1-9] ]] && echo "warning: $clock: J10 and J11's push will fail to mint the App token (J10-1); sync the clock (chrony) first" >&2
fi
[ -n "$check_only" ] && exit 0

E2E_SUITE="$(date -u +%Y%m%dT%H%M%SZ)"
E2E_RESULTS="$(mkdir -p "${results:-./gas-e2e-results/$E2E_SUITE}" && cd "${results:-./gas-e2e-results/$E2E_SUITE}" && pwd)"
E2E_TMUX="gas-e2e-$E2E_SUITE"
export E2E_HOME E2E_LIB E2E_SUITE E2E_RESULTS E2E_TMUX
: > "$E2E_RESULTS/checks.tsv"
bash "$E2E_LIB/seed.sh" "$E2E_RESULTS/seed.tgz"
printf '#!/bin/sh\nexec sudo -n -iu %q gas approve "$@"\n' "${GAS_E2E_APPROVER:-nobody}" > "$E2E_RESULTS/approve-as"
chmod 0755 "$E2E_RESULTS/approve-as"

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
  echo "package=$(cat "$GAS_E2E_STACK/../.gas-ref" 2> /dev/null || echo unknown)"
  echo "claude_code=$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["harnesses"]["claude-code"]["pinned"], "(pinned)")' "$GAS_E2E_STACK/harness/releases.json" 2> /dev/null || echo unknown)"
  echo "catalog=$GAS_E2E_CATALOG"
  echo "route=$GAS_E2E_MODEL_ROUTE"
  echo "toolkit=$(rev_of .)"
  echo "skill=${GAS_E2E_SKILL_REV:-$(rev_of ../../.agents/skills/gas-developer-e2e)}"
  echo "host=$(. /etc/os-release && echo "$PRETTY_NAME"), kernel $(uname -r), $(nproc) cpu"
  echo "started=$E2E_SUITE"
  echo "runs=$runs"
  [ -z "${GAS_E2E_PUSH_REPO:-}" ] || echo "github_clock=$(github_clock)"
} > "$E2E_RESULTS/build.txt"

blocked=0
while read -r f; do
  IFS=$'\t' read -r id _ _ < <(journey_meta "$f") || exit 2
  # shellcheck disable=SC1090,SC1091
  cells="$( ( source "$E2E_LIB/journey.sh"; source "$f"; j_cells ) 2> "$E2E_RESULTS/$id.cells.err" )" || true
  if [ -z "$cells" ]; then
    printf '%s\t%s\t\t\t%s\tnot-run\t%s\t\t\n' "-" "$id" "$id" "$(tr '\n' ' ' < "$E2E_RESULTS/$id.cells.err")" >> "$E2E_RESULTS/checks.tsv"
    echo "$id: not run: $(cat "$E2E_RESULTS/$id.cells.err")" >&2
    continue
  fi
  while read -r cell args; do
    for n in $(seq 1 "$runs"); do
      if [ -s "$E2E_RESULTS/desk-dirty" ]; then
        blocked=1
        printf '%s\t%s\t%s\t%s\t%s\tblocked\t%s\t\t\n' "$id-$cell-$n" "$id" "$cell" "$n" "$id" \
          "stopped here: an earlier run left the desk changed ($(head -1 "$E2E_RESULTS/desk-dirty")); put it back by hand" >> "$E2E_RESULTS/checks.tsv"
        break 3
      fi
      rc=0
      (
        # shellcheck disable=SC1091
        source "$E2E_LIB/journey.sh"
        # shellcheck disable=SC1091
        source "$E2E_LIB/tmux-drive.sh"
        # shellcheck disable=SC1090
        source "$f"
        set +e
        trap 'e2e_cleanup' EXIT
        e2e_begin "$cell" "$n"
        # shellcheck disable=SC2086
        j_run "$cell" $args
        e2e_end
      ) < /dev/null || rc=$?
      if [ "$rc" -eq 2 ]; then
        blocked=1
        why="$(head -1 "$E2E_RESULTS/runs/$id-$cell-$n/blocked.txt" 2> /dev/null | tr '\t' ' ')"
        printf '%s\t%s\t%s\t%s\t%s\tblocked\t%s\t\t\n' "$id-$cell-$n" "$id" "$cell" "$n" "$id" "${why:-the run could not complete; see the log}" >> "$E2E_RESULTS/checks.tsv"
      fi
    done
  done <<< "$cells"
done < <(journey_files)

sudo -n -u "$GAS_E2E_DESK_USER" tmux -L "$E2E_TMUX" kill-server 2> /dev/null || true
if [ -z "${GAS_E2E_KEEP:-}" ]; then
  sudo -n -iu "$GAS_E2E_DESK_USER" bash -c "rm -rf ~/gas-e2e/$E2E_SUITE" || true
fi

rc=0
python3 "$E2E_LIB/report.py" "$E2E_RESULTS" "$E2E_HOME/known-failures.yaml" || rc=$?
echo "results: $E2E_RESULTS/results.md"
[ "$blocked" -eq 1 ] && exit 2
exit "$rc"
