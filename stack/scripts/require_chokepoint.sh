#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Production jobs abort unless attestation.chokepoint=verified.
# Missing / empty is skipped — the silent hole that produces false evidence.
#
# Usage: source require_chokepoint.sh   (from a runner that already set env)
#    or: bash require_chokepoint.sh     (standalone abort)

require_chokepoint_verified() {
  local c="${ATTESTATION_CHOKEPOINT:-}"
  if [ -z "$c" ]; then
    c="skipped"
  fi
  if [ "$c" != "verified" ]; then
    echo "[chokepoint] FATAL: attestation.chokepoint=${c} — abort the job (failed/skipped is false evidence)" >&2
    if [ -n "${AUDIT_DB:-}" ]; then
      local here
      here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
      node "$here/emit_gating_session_start.mjs" "$c" >/dev/null 2>&1 || \
        echo "[chokepoint] WARN: could not stamp session_start for ${c}" >&2
    fi
    return 1
  fi
  return 0
}

# When executed (not sourced), abort the process.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  require_chokepoint_verified || exit 1
fi
