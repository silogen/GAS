#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Phase A: Claude's first seconds with no NIC. Record degrade vs block-on-start
# before startHarness. Invalid-negative: the same binary starts when the
# network is present (otherwise ENETUNREACH is indistinguishable from a
# broken install). unshare -n needs CAP_SYS_ADMIN; unshare -rn is the
# rootless user+net fallback. Skipping either leaves Claude's startup
# telemetry/updater/MCP path unmeasured.
set -uo pipefail

export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export DISABLE_AUTOUPDATER=1
export CLAUDE_CODE_DISABLE_TERMINAL_TITLE=1

CLAUDE_BIN="${CLAUDE_BIN:-$(command -v claude 2>/dev/null || true)}"
if [ -z "$CLAUDE_BIN" ]; then
  echo "claude_nonet_startup_dryrun: SKIP (no claude on PATH)"
  exit 0
fi

SECS="${CLAUDE_DRYRUN_SECS:-8}"
PROMPT="${CLAUDE_DRYRUN_PROMPT:-reply with the single word pong and stop}"

echo "=== invalid-negative: claude starts with a network ==="
if timeout "$SECS" "$CLAUDE_BIN" -p "$PROMPT" --bare >/tmp/claude-net-dryrun.out 2>/tmp/claude-net-dryrun.err; then
  echo "host-network: process exited 0 (started)"
elif [ $? -eq 124 ]; then
  echo "host-network: still running at ${SECS}s (started; timeout is success for this probe)"
else
  echo "host-network: exited $? — install/config may be broken; not an ENETUNREACH result"
  echo "--- stderr ---"; tail -20 /tmp/claude-net-dryrun.err || true
  exit 1
fi

NONET=()
if unshare -n true 2>/dev/null; then
  NONET=(unshare -n)
elif unshare -rn true 2>/dev/null; then
  NONET=(unshare -rn)
else
  echo "FAIL: cannot construct a no-NIC namespace (tried unshare -n and unshare -rn)." >&2
  echo "Claude startup ENETUNREACH is unmeasured. Enable unprivileged user namespaces or run this on a box that can unshare -rn." >&2
  exit 2
fi

echo "=== no-NIC: ${NONET[*]} ==="
if "${NONET[@]}" timeout "$SECS" "$CLAUDE_BIN" -p "$PROMPT" --bare \
  >/tmp/claude-nonet-dryrun.out 2>/tmp/claude-nonet-dryrun.err; then
  echo "no-NIC: process exited 0 (degraded, did not block start)"
else
  rc=$?
  if [ "$rc" -eq 124 ]; then
    echo "no-NIC: still running at ${SECS}s (did not block start)"
  else
    echo "no-NIC: exited $rc — check whether telemetry/updater/MCP discovery blocked start"
    echo "--- stderr ---"; tail -40 /tmp/claude-nonet-dryrun.err || true
    if grep -qiE 'ENETUNREACH|Network is unreachable|getaddrinfo' /tmp/claude-nonet-dryrun.err \
      /tmp/claude-nonet-dryrun.out 2>/dev/null; then
      echo "no-NIC: ENETUNREACH observed; record whether that was fatal (exit $rc)"
    fi
  fi
fi
exit 0
