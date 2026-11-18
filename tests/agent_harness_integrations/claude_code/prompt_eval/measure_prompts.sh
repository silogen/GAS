#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# measure_prompts.sh — which system prompt does better on a real SWE task:
# GAS_HARNESS_PROMPT=gas (GAS's, the default, stack/shared/harness_prompt.js),
# minimal (--bare's) or native (Claude Code's own), each REPEATS times with the
# arms in rotating order, through the unified gateway and the real model. It
# measures; it gates nothing and changes no default.
#
# Each run is a fresh session and work: the gateway (keyword classification,
# so the task's words pick the turn's envelope), a copy of the repository in
# the work-root (seed_work_root.mjs), and claude_job.sh with one prompt: the
# instance's own issue text, and nothing about the fix. The todo list stays off
# (GAS_HARNESS_TOOLS=none), so the arms differ by the prompt alone. The task's Python
# environment reaches run read-only through an every-lease AXIS capability in
# this run's own policy folder. Then the instance's FAIL_TO_PASS and
# PASS_TO_PASS tests run on the lease's copy.
#
#   per run   resolved, turns, tokens (cache included), cost, run calls by
#             outcome, refused model calls, the turn's envelope, wall time
#   per arm   resolved runs and the medians (prompt_report.mjs summary)
#
# A run whose lease never got the repository is reported and not counted.
#
#   GW_ENV=/home/test/gw_env.sh bash measure_prompts.sh [OUTDIR]
#
# Env: ARMS ("minimal native gas"), REPEATS (3), MODEL (claude-sonnet-4.6),
#      MAXTURNS (40), CC_TIMEOUT (1200), PY_WANT (3.11: python3.11, else uv's),
#      INSTANCE (../task/instance.json; the environment built here is
#      pallets__flask-5014's: pytest 7.4.4, werkzeug 2.3.8, flask from src/)
set -uo pipefail
# A checkout run as this account: the system layout refuses to start it.
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CC="$(cd "$HERE/.." && pwd)"
STACK="$(cd "$CC/../../../stack" && pwd)"
JOB="$CC/claude_job.sh"
OUT="${1:-$HOME/masabzev/prompt-eval}"
ARMS="${ARMS:-minimal native gas}"
REPEATS="${REPEATS:-3}"
MODEL="${MODEL:-claude-sonnet-4.6}"
MAXTURNS="${MAXTURNS:-40}"
CC_TIMEOUT="${CC_TIMEOUT:-1200}"
INSTANCE="${INSTANCE:-$CC/task/instance.json}"
GW_ENV="${GW_ENV:-/home/test/gw_env.sh}"
PY_WANT="${PY_WANT:-3.11}"
mkdir -p "$OUT" && OUT="$(cd "$OUT" && pwd)"
log() { echo "[prompt-eval] $*" >&2; }
free_port() {
  local p="$1"
  while ss -ltn 2>/dev/null | grep -qE "[:.]${p}[[:space:]]"; do p=$((p + 1)); done
  echo "$p"
}

# The frontier as gw_env.sh gives it, read in a subshell so its key stays out of this one.
FR=()
[ -f "$GW_ENV" ] && mapfile -t FR < <(set +u; source "$GW_ENV"; printf '%s\n%s\n' "${ANTHROPIC_BASE_URL:-}" "${ANTHROPIC_CUSTOM_HEADERS:-}")
FR_URL="${FR[0]:-}"
FR_CUSTOM="${FR[1]:-}"
[ -n "$FR_URL" ] && [ -n "$FR_CUSTOM" ] || { log "no frontier in $GW_ENV (set GW_ENV)"; exit 2; }
FR_HDR="${FR_CUSTOM%%:*}"
FR_KEY="${FR_CUSTOM#*: }"
AXIS_BIN="$(command -v axis)" || { log "axis is not on PATH"; exit 2; }
export AXIS_BIN

# The task: its tests, and the issue as its reporter wrote it.
TASK="$OUT/task"
python3 - "$INSTANCE" "$TASK" <<'PY' || exit 2
import json, os, sys
inst = json.load(open(sys.argv[1]))
d = sys.argv[2]
os.makedirs(d, exist_ok=True)
open(os.path.join(d, "test.patch"), "w").write(inst["test_patch"])
open(os.path.join(d, "f2p.txt"), "w").write("\n".join(inst["FAIL_TO_PASS"]) + "\n")
open(os.path.join(d, "p2p.txt"), "w").write("\n".join(inst["PASS_TO_PASS"]) + "\n")
open(os.path.join(d, "repo.txt"), "w").write(f"{inst['repo']}\n{inst['base_commit']}\n")
# No fix, apply, patch, change or add: the keyword classifier would make the turn
# Remediation, WriteCapable, held for an approver nobody runs here.
open(os.path.join(d, "prompt.txt"), "w").write(
    "Resolve the issue below in the repository in your working directory, "
    "then run the repository's tests that cover it to verify.\n\n" + inst["problem_statement"].strip() + "\n"
)
PY
{ read -r REPO_NAME; read -r BASE_COMMIT; } < "$TASK/repo.txt"

# The repository at the base commit, and its Python environment with flask
# itself left out, so `import flask` is the lease's src/ (PYTHONPATH=src).
# pallets__flask-5014 is a 3.11-era instance: on 3.12 and later its tests turn
# flask's pkgutil.get_loader DeprecationWarning into an error, which fails the
# grade whatever the agent did (run_swebench_client.sh found the same). So the
# environment is python3.11's, or uv's 3.11, and nothing else; without either,
# uv comes from PyPI into OUTDIR/uv and fetches a 3.11, as run_swebench_vm.sh does.
REPO="$OUT/repo"
if [ ! -d "$REPO/.git" ]; then
  git clone -q "https://github.com/$REPO_NAME" "$REPO" || { log "clone failed"; exit 2; }
fi
git -C "$REPO" reset -q --hard "$BASE_COMMIT" && git -C "$REPO" clean -fdxq || exit 2
VENV="$OUT/venv"
# The base commit's flask needs werkzeug, jinja2, itsdangerous and click (not
# blinker yet); the grade needs pytest 7 and werkzeug 2.3, as the instance pins.
venv_ok() {
  "$VENV/bin/python" -c "import sys, jinja2, itsdangerous, click
from importlib.metadata import version
ok = '%d.%d' % sys.version_info[:2] == '$PY_WANT' and version('pytest').startswith('7.') and version('werkzeug').startswith('2.3.')
sys.exit(0 if ok else 1)" 2>/dev/null
}
if ! venv_ok; then
  rm -rf "$VENV"
  if command -v "python$PY_WANT" > /dev/null 2>&1; then
    "python$PY_WANT" -m venv "$VENV" || exit 2
  else
    UV="$(command -v uv || true)"
    [ -z "$UV" ] && [ -x "$OUT/uv/bin/uv" ] && UV="$OUT/uv/bin/uv"
    if [ -z "$UV" ]; then
      log "no python$PY_WANT or uv here: installing uv from PyPI into $OUT/uv"
      python3 -m venv "$OUT/uv" && "$OUT/uv/bin/pip" install -q uv \
        || { log "could not install uv; the grade needs python $PY_WANT"; exit 2; }
      UV="$OUT/uv/bin/uv"
    fi
    "$UV" venv -q --seed --python "$PY_WANT" "$VENV" || { log "uv could not provide python $PY_WANT"; exit 2; }
  fi
  "$VENV/bin/python" -m pip install -q -e "$REPO" "pytest==7.4.4" "werkzeug==2.3.8" || exit 2
  "$VENV/bin/python" -m pip uninstall -q -y flask || exit 2
  venv_ok || { log "the environment is not python $PY_WANT with the task's packages"; exit 2; }
fi
PY_VERSION="$("$VENV/bin/python" -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])')"
BASE_PREFIX="$("$VENV/bin/python" -c 'import sys; print(sys.base_prefix)')"
log "repository $REPO_NAME @ ${BASE_COMMIT:0:12}; python $PY_VERSION from $BASE_PREFIX"

# This run's policy folder: the platform's, plus the environment for every lease.
POLICY="$OUT/policy"
rm -rf "$POLICY" && mkdir -p "$POLICY"
cp "$STACK"/platforms/halo/axis-policy-{readonly,execlocal,writecapable}.{yaml,digest} "$POLICY/"
{
  sed -n '/^version:/,$p' "$STACK/platforms/halo/axis-capabilities.yaml"
  printf '  swe-env:\n    description: the SWE task'"'"'s Python environment, read-only (prompt_eval).\n    read_only:\n'
  printf '      - %s\n' "$VENV" "$BASE_PREFIX" | sort -u
  printf 'every_lease: [swe-env]\n'
} > "$POLICY/axis-capabilities.yaml"
(cd "$STACK" && node --input-type=module -e 'import { digestFile } from "./shared/policy_digest.js"; console.log(digestFile(process.argv[1]));' "$POLICY/axis-capabilities.yaml") \
  > "$POLICY/axis-capabilities.digest" || exit 2

run_one() { # ARM REPEAT
  local arm="$1" n="$2" R="$OUT/runs/$1-$2" PORT token gw seed started lease f2p=0 p2p=0 src_diff=""
  local rec=() arrived=()
  rm -rf "$R" && mkdir -p "$R/work"
  git -C "$R/work" init -q
  PORT="$(free_port 13450)"
  token="tok-$(date +%s)-$$-$arm-$n"
  if [ "$arm" != minimal ]; then
    (cd "$R/work" && GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT="$arm" node "$STACK/scripts/harness_launch.mjs" plan --workdir "$R/work" --record "$R/launch.json" > /dev/null 2>&1)
    rec=("GAS_HARNESS_LAUNCH=$(cat "$R/launch.json" 2>/dev/null)")
  fi
  (cd "$STACK" && exec env AXIS_POLICY_DIR="$POLICY" AXIS_POLICY="$POLICY/axis-policy-readonly.yaml" \
    AUDIT_DB="$R/audit.db" AXIS_STATE_ROOT="$R/state" AXIS_USER=test AXIS_TENANT=t AXIS_SESSION="prompt-$arm-$n" \
    AXIS_CATALOG="$STACK/catalog/deskside.catalog.json" GATEWAY_MCP_TOKEN="$token" GATEWAY_BIND=127.0.0.1 GATEWAY_PORT="$PORT" \
    LEMON_CLASSIFY=on LEMON_CLASSIFY_MODE=keyword GAS_POLICY_ENGINES=amd \
    LEMON_FORCE_FRONTIER=1 FRONTIER_UPSTREAM="$FR_URL" FRONTIER_MODEL="$MODEL" \
    FRONTIER_AUTH_HEADER="$FR_HDR" FRONTIER_AUTH_KEY="$FR_KEY" FRONTIER_EXTRA_HEADERS='{"anthropic-version":"2023-06-01"}' \
    HARNESS_IN_VM=0 PATH="$VENV/bin:$PATH" PYTHONPATH=src ${rec[@]+"${rec[@]}"} node gateway/unified_server.js) > "$R/gw.log" 2>&1 &
  gw=$!
  AUDIT_DB="$R/audit.db" AXIS_STATE_ROOT="$R/state" node "$HERE/seed_work_root.mjs" "$REPO" 2> "$R/seed.log" &
  seed=$!
  sleep 2
  printf '{"mcpServers":{"axis":{"type":"http","url":"http://127.0.0.1:%s/mcp","headers":{"Authorization":"Bearer %s"}}}}\n' "$PORT" "$token" > "$R/mcp.json"
  started=$SECONDS
  (cd "$R/work" && env ANTHROPIC_BASE_URL="http://127.0.0.1:$PORT" ANTHROPIC_AUTH_TOKEN=gas-local ANTHROPIC_API_KEY=sk-ant-gas-local MODEL="$MODEL" \
    WORKDIR="$R/work" GAS_CONVERSATION=off MAXTURNS="$MAXTURNS" CC_TIMEOUT="$CC_TIMEOUT" GAS_HARNESS_TOOLS=none GAS_HARNESS_PROMPT="$arm" \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 DISABLE_AUTOUPDATER=1 bash "$JOB" "$R/mcp.json" "$TASK/prompt.txt") > "$R/claude.out" 2> "$R/claude.err"
  local seconds=$((SECONDS - started))
  kill "$seed" "$gw" 2>/dev/null
  wait "$seed" "$gw" 2>/dev/null

  # The lease the run calls used: it holds the agent's edits. No run call at all
  # leaves no lease to grade, and the run counts as unresolved.
  lease="$(cd "$STACK" && node "$HERE/prompt_report.mjs" lease --db "$R/audit.db" --state "$R/state")"
  [ -n "$lease" ] && arrived=(--arrived 0)
  if [ -n "$lease" ] && [ -f "$lease/src/flask/blueprints.py" ]; then
    arrived=(--arrived 1)
    src_diff="$(git -C "$lease" diff --shortstat "$BASE_COMMIT" -- src 2>/dev/null | sed 's/^ *//')"
    (
      cd "$lease" || exit 0
      # As SWE-bench grades: the files the test patch touches go back to the
      # base commit, then the official test goes in, whatever the agent did to them.
      mapfile -t touched < <(sed -nE 's#^diff --git a/([^ ]+) b/.*#\1#p' "$TASK/test.patch" | sort -u)
      if git checkout -q "$BASE_COMMIT" -- "${touched[@]}" && git apply --whitespace=nowarn "$TASK/test.patch"; then
        echo "[grade] the test patch is in, on ${touched[*]} at the base commit"
      else
        echo "[grade] the test patch did not apply"
      fi
      mapfile -t F2P < "$TASK/f2p.txt"
      mapfile -t P2P < "$TASK/p2p.txt"
      PYTHONPATH=src "$VENV/bin/python" -m pytest -q -p no:cacheprovider "${F2P[@]}" > "$R/f2p.txt" 2>&1 && touch "$R/f2p.ok"
      PYTHONPATH=src "$VENV/bin/python" -m pytest -q -p no:cacheprovider "${P2P[@]}" > "$R/p2p.txt" 2>&1 && touch "$R/p2p.ok"
    ) > "$R/grade.log" 2>&1
    [ -f "$R/f2p.ok" ] && f2p=1
    [ -f "$R/p2p.ok" ] && p2p=1
  fi
  (cd "$STACK" && node "$HERE/prompt_report.mjs" run --arm "$arm" --repeat "$n" --dir "$R" --f2p "$f2p" --p2p "$p2p" \
    ${arrived[@]+"${arrived[@]}"} --seconds "$seconds" --src-diff "${src_diff:-none}" --python "$PY_VERSION") >> "$OUT/results.jsonl"
  log "$arm #$n: $(tail -1 "$OUT/results.jsonl" | cut -c1-200)"
}

rm -f "$OUT/results.jsonl"
read -r -a arms <<< "$ARMS"
for n in $(seq 1 "$REPEATS"); do
  for i in "${!arms[@]}"; do
    run_one "${arms[$(((i + n - 1) % ${#arms[@]}))]}" "$n"
  done
done
echo
(cd "$STACK" && node "$HERE/prompt_report.mjs" summary "$OUT/results.jsonl")
