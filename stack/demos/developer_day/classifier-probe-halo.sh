#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# How GAS's turn classifier treats an ordinary developer day, on Halo. Read
# only: no gateway, no broker, nothing minted, nothing pushed or posted.
#   1. GAS main from the bundle, its node modules, LAYA and Lemonade checked
#   2. classifier_probe.mjs: 31 everyday prompts through the development default
#      (keyword), the production default (llm, with LAYA's cross-check), the same
#      model without the cross-check, and LAYA alone. For each: the label, the
#      turn envelope, and what the turn runs as with no approver present
#   3. main's labelled set (catalog/selector_eval_large.json) through llm, for
#      comparison
#
# Usage: bash classifier-probe-halo.sh /path/to/gas-main.bundle /path/to/classifier_probe.mjs
# Optional: WORK ($GAS_DEMO_HOME/gas-classifier-probe, ~/gas-demo unless set),
#           NODE_MODULES_FROM=<a GAS checkout's stack/node_modules>,
#           LEMONADE_PORT (13305), AXIS_SELECTOR_MODEL (else LEMON_MODEL, else the
#           selector's default), MODES ("keyword llm llm-nocheck laya"),
#           SKIP_LABELLED=1 (no section 3)
# LAYA downloads its model (about 1.7 GB) on first use if it is not cached yet.
set -uo pipefail

USAGE="usage: $0 /path/to/gas-main.bundle /path/to/classifier_probe.mjs"
BUNDLE="$(realpath "${1:?$USAGE}")"
PROBE="$(realpath "${2:?$USAGE}")"
WORK="${WORK:-${GAS_DEMO_HOME:-$HOME/gas-demo}/gas-classifier-probe}"
OUT="$WORK/out"
read -r -a MODE_LIST <<< "${MODES:-keyword llm llm-nocheck laya}"
# Everything comes from the bundle: never ask for GitHub credentials.
export GIT_TERMINAL_PROMPT=0

problems=0
SUMMARY=()
fail() { echo "  FAIL  $*"; problems=$((problems + 1)); SUMMARY+=("FAIL  $*"); }
note() { SUMMARY+=("$*"); }

echo "== GAS main from the bundle"
mkdir -p "$WORK"
rm -rf "$OUT"
mkdir -p "$OUT"
[ -d "$WORK/GAS/.git" ] || git init -q "$WORK/GAS" || exit 1
git -C "$WORK/GAS" bundle verify "$BUNDLE" >/dev/null || exit 1
HEAD_REF="$(git -C "$WORK/GAS" bundle list-heads "$BUNDLE" | awk 'NR == 1 { print $2 }')"
[ -n "$HEAD_REF" ] || { echo "  the bundle names no head"; exit 1; }
git -C "$WORK/GAS" fetch -q "$BUNDLE" "+$HEAD_REF:refs/bundle/main" || exit 1
SRC="$WORK/main"
[ -d "$SRC" ] || git -C "$WORK/GAS" worktree add -q --detach "$SRC" refs/bundle/main || exit 1
git -C "$SRC" checkout -q --detach refs/bundle/main || exit 1
STACK="$SRC/stack"
note "main $(git -C "$SRC" rev-parse --short HEAD): $(git -C "$SRC" log -1 --format=%s)"

# Halo toolchain: Node from nvm. nvm is not safe under set -u.
set +u
# shellcheck source=/dev/null
source "$STACK/platforms/halo/env.sh"
set -u
note "node $(node --version) on $(uname -r)"

if [ ! -e "$STACK/node_modules" ]; then
  if [ -n "${NODE_MODULES_FROM:-}" ]; then
    ln -s "$(realpath "$NODE_MODULES_FROM")" "$STACK/node_modules" || exit 1
  else
    echo "== npm ci"
    (cd "$STACK" && npm ci --no-audit --no-fund >/dev/null) || {
      echo "  npm ci failed: rerun with NODE_MODULES_FROM=<a GAS checkout's stack/node_modules>"
      exit 1
    }
  fi
fi

echo "== LAYA and Lemonade"
if (cd "$STACK" && node -e 'import("@receptron/laya").then(() => process.exit(0), () => process.exit(1))'); then
  note "LAYA: @receptron/laya is installed"
else
  note "LAYA: @receptron/laya is missing, so llm's cross-check fails and every Testing pick runs ReadOnly"
fi

PORT="${LEMONADE_PORT:-13305}"
MODEL="${AXIS_SELECTOR_MODEL:-${LEMON_MODEL:-Qwen3-Coder-30B-A3B-Instruct-GGUF}}"
MODELS_JSON="$OUT/lemonade-models.json"
if curl -fsS --max-time 10 "http://127.0.0.1:$PORT/api/v1/models" -o "$MODELS_JSON"; then
  LISTED="$(node -e 'const m = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")); console.log((m.data || []).map((x) => x.id).join(" "))' "$MODELS_JSON")"
  case " $LISTED " in
    *" $MODEL "*) note "Lemonade on :$PORT lists $MODEL" ;;
    *) fail "Lemonade on :$PORT does not list $MODEL; it lists: $LISTED (set AXIS_SELECTOR_MODEL)" ;;
  esac
else
  fail "no Lemonade on :$PORT, so the llm modes record selector errors"
fi
export AXIS_SELECTOR_MODEL="$MODEL" LEMONADE_PORT="$PORT"

echo "== The probe"
for mode in "${MODE_LIST[@]}"; do
  echo "-- $mode"
  GAS_STACK="$STACK" PROBE_JSON="$OUT/rows-$mode.json" node "$PROBE" "$mode" 2>&1 | tee "$OUT/probe-$mode.log"
  status=${PIPESTATUS[0]}
  [ "$status" -eq 0 ] || fail "probe $mode exited $status"
done

if [ "${SKIP_LABELLED:-0}" != 1 ]; then
  echo "== Main's labelled set through llm"
  (cd "$STACK" && SELECTOR_EVAL=catalog/selector_eval_large.json node scripts/laya_eval.mjs llm) 2>&1 | tee "$OUT/labelled-llm.log"
  status=${PIPESTATUS[0]}
  # laya_eval.mjs exits 1 when a labelled prompt is missed, after its
  # selector= line: the set is for comparison. Anything else did not finish.
  result="$(grep -m 1 '^selector=' "$OUT/labelled-llm.log")"
  if [ -z "$result" ] || { [ "$status" -ne 0 ] && [ "$status" -ne 1 ]; }; then
    fail "the labelled set did not complete (exit $status; $OUT/labelled-llm.log)"
  else
    note "labelled set (selector_eval_large.json, llm, exit $status): $result"
  fi
fi

echo
echo "SUMMARY (paste from here)"
for s in "${SUMMARY[@]}"; do echo "$s"; done
for mode in "${MODE_LIST[@]}"; do
  [ -f "$OUT/probe-$mode.log" ] && sed -n '/^== /,$p' "$OUT/probe-$mode.log" | sed '/^== Summary$/,$d'
done
echo
echo "rows as JSON: $OUT/rows-<mode>.json"
if [ "$problems" -eq 0 ]; then echo "PROBE COMPLETE"; else echo "$problems problem(s) above"; exit 1; fi
