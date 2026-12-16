#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Optional AXIS parent wrap around the Claude CLI process tree (Step 4).
#
# Usage: wrap_agent_axis.sh <command> [args...]
#
# Default (AXIS_WRAP_AGENT unset / 0 / off): exec the command unchanged,
# unless AXIS_WRAP_REQUIRED is set — then wrap-absent fails the launch.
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
# Parent policy is gateway-only (127.0.0.1:13400). It must still be a
# filesystem superset of the child so nested Landlock composes. Do not add
# package-repository endpoints. Intersecting two tight rulesets is the
# failure mode this echo probe will not catch.
#
# Env:
#   AXIS_WRAP_AGENT     1/true/on/yes to wrap
#   AXIS_WRAP_REQUIRED  1/true/on/yes → wrap-absent fails (do not fail-open)
#   AXIS_BIN            default axis
#   AXIS_POLICY         child (tool) policy — required when wrapping
#   AXIS_HOST_POLICY    parent policy (default: sibling axis-policy-agent-host.yaml)
#   AXIS_CHANNEL_SOCK / AXIS_CHANNEL_COOKIE_FILE / AXIS_CHANNEL_PRELOAD
#                   required when wrapping: minted fd, not TCP+bearer.

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -v GAS_EXPERIMENTAL_AXIS_MODE ]]; then
  node "$HERE/profile_setting.mjs" >/dev/null || exit 2
  if [ "$GAS_EXPERIMENTAL_AXIS_MODE" != per_call ]; then
    echo "[wrap-agent] GAS_EXPERIMENTAL_AXIS_MODE requires the Firecracker session launcher" >&2
    exit 2
  fi
fi

wrap_requested() {
  case "${AXIS_WRAP_AGENT:-}" in
    1 | true | on | yes) return 0 ;;
    *) return 1 ;;
  esac
}

wrap_required() {
  case "${AXIS_WRAP_REQUIRED:-}" in
    1 | true | on | yes) return 0 ;;
    *) return 1 ;;
  esac
}

if ! wrap_requested; then
  if wrap_required; then
    echo "[wrap-agent] FAIL: wrap-absent (AXIS_WRAP_REQUIRED=1 but AXIS_WRAP_AGENT is off)" >&2
    exit 2
  fi
  exec "$@"
fi

if [ "$#" -lt 1 ]; then
  echo "[wrap-agent] FAIL: AXIS_WRAP_AGENT=1 but no command to wrap" >&2
  exit 2
fi

# Possession: wrap without a minted channel is cooperating CLI. Checked
# before axis so a missing channel cannot fail-open as "axis not installed."
SOCK="${AXIS_CHANNEL_SOCK:-}"
COOKIE_FILE="${AXIS_CHANNEL_COOKIE_FILE:-}"
PRELOAD="${AXIS_CHANNEL_PRELOAD:-}"
if [ -z "$SOCK" ] || [ -z "$COOKIE_FILE" ] || [ -z "$PRELOAD" ]; then
  echo "[wrap-agent] FAIL: wrap requires AXIS_CHANNEL_SOCK, AXIS_CHANNEL_COOKIE_FILE, AXIS_CHANNEL_PRELOAD (pre-opened fd)" >&2
  exit 2
fi
if [ ! -f "$COOKIE_FILE" ]; then
  echo "[wrap-agent] FAIL: cookie file missing: $COOKIE_FILE" >&2
  exit 2
fi
if [ ! -f "$PRELOAD" ]; then
  echo "[wrap-agent] FAIL: LD_PRELOAD missing: $PRELOAD" >&2
  exit 2
fi
COOKIE="$(tr -d '\r\n' < "$COOKIE_FILE")"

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

WRAP_PID_FILE="${AXIS_CHANNEL_WRAP_PID_FILE:-$(dirname "$SOCK")/wrap.pid}"
CHANNEL_BIN="${AXIS_CHANNEL_BIN:-axis-channel}"
if ! command -v "$CHANNEL_BIN" >/dev/null 2>&1; then
  echo "[wrap-agent] FAIL: axis-channel not on PATH (needed to pin wrap pid+starttime)" >&2
  exit 2
fi
"$CHANNEL_BIN" write-wrap-pid "$WRAP_PID_FILE"
for _i in $(seq 1 100); do
  [ -S "$SOCK" ] && break
  sleep 0.05
done
if [ ! -S "$SOCK" ]; then
  echo "[wrap-agent] FAIL: mint socket not bound: $SOCK" >&2
  exit 2
fi

PORT="${AXIS_CHANNEL_PORT:-13400}"
echo "[wrap-agent] channel mint $SOCK (fd-pass, not TCP)" >&2
exec "$AXIS_BIN" run --policy "$HOST_POLICY" -- \
  env \
  LD_PRELOAD="$PRELOAD" \
  AXIS_CHANNEL_SOCK="$SOCK" \
  AXIS_CHANNEL_COOKIE="$COOKIE" \
  AXIS_CHANNEL_PORT="$PORT" \
  "$@"
