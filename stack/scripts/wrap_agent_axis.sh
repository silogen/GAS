#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Optional AXIS parent wrap around the Claude CLI process tree (Step 4).
#
# Usage: wrap_agent_axis.sh <command> [args...]
#
# Default (AXIS_WRAP_AGENT unset / 0 / off): exec the command unchanged.
# AXIS_WRAP_AGENT=1: fail-closed if axis, policies, or nested preflight fail.
#
# Nested preflight: parent wrap must still allow per-call
#   axis run --policy $AXIS_POLICY -- bash -c ...
# If that cannot print NEST_OK, we do not start Claude (Landlock fighting
# the child sandbox is not a silent fallback to ungated CLI).
#
# NEST_OK proves the two AXIS layers compose. It does not prove
# mcp__axis__run still works under them. The probe is echo, not a real
# tool call: nested Landlock is an intersection, and the child may need
# paths the parent has narrowed. Do not treat a green preflight as a
# tools-function guarantee. Prove that on Halo with wrap on
# (run_integration), not by folding MCP into this start path.
#
# Parent policy must stay looser than the child. Keep the host deny-list
# narrow (~/.ssh and the listed credential paths). Do not tighten the
# parent allow-list later "to be more secure" — two tight rulesets
# intersecting is the failure mode this echo probe will not catch.
#
# Env:
#   AXIS_WRAP_AGENT     1/true/on/yes to wrap
#   AXIS_BIN            default axis
#   AXIS_POLICY         child (tool) policy — required when wrapping
#   AXIS_HOST_POLICY    parent policy (default: sibling axis-policy-agent-host.yaml)

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

wrap_requested() {
  case "${AXIS_WRAP_AGENT:-}" in
    1 | true | on | yes) return 0 ;;
    *) return 1 ;;
  esac
}

if ! wrap_requested; then
  exec "$@"
fi

if [ "$#" -lt 1 ]; then
  echo "[wrap-agent] FAIL: AXIS_WRAP_AGENT=1 but no command to wrap" >&2
  exit 2
fi

AXIS_BIN="${AXIS_BIN:-axis}"
if ! command -v "$AXIS_BIN" >/dev/null 2>&1; then
  echo "[wrap-agent] FAIL: AXIS_WRAP_AGENT=1 but axis not on PATH ($AXIS_BIN)" >&2
  exit 2
fi

CHILD_POLICY="${AXIS_POLICY:-}"
HOST_POLICY="${AXIS_HOST_POLICY:-}"
if [ -z "$HOST_POLICY" ]; then
  if [ -n "$CHILD_POLICY" ]; then
    HOST_POLICY="$(cd "$(dirname "$CHILD_POLICY")" && pwd)/axis-policy-agent-host.yaml"
  else
    HOST_POLICY="$HERE/../platforms/halo/axis-policy-agent-host.yaml"
  fi
fi

if [ ! -f "$HOST_POLICY" ]; then
  echo "[wrap-agent] FAIL: host policy missing: $HOST_POLICY" >&2
  exit 2
fi
if [ -z "$CHILD_POLICY" ] || [ ! -f "$CHILD_POLICY" ]; then
  echo "[wrap-agent] FAIL: child AXIS_POLICY missing (needed for nested preflight)" >&2
  exit 2
fi

# Compose check only (echo). Not a substitute for mcp__axis__run.
set +e
NEST_OUT="$("$AXIS_BIN" run --policy "$HOST_POLICY" -- \
  "$AXIS_BIN" run --policy "$CHILD_POLICY" -- bash -c 'echo NEST_OK' 2>&1)"
NEST_RC=$?
set -e
if [ "$NEST_RC" -ne 0 ] || ! printf '%s' "$NEST_OUT" | grep -q NEST_OK; then
  echo "[wrap-agent] FAIL: nested axis preflight failed (rc=$NEST_RC)." >&2
  echo "[wrap-agent] parent Landlock must not break per-call axis run. Output:" >&2
  printf '%s\n' "$NEST_OUT" >&2
  exit 2
fi

echo "[wrap-agent] parent policy $HOST_POLICY (nested preflight ok)" >&2
exec "$AXIS_BIN" run --policy "$HOST_POLICY" -- "$@"
