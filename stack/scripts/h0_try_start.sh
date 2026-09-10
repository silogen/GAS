#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# H0 start gate: ask which policy to load, hash that file, compare to the
# agreed pin (sibling .digest, not a hash of the live yaml). Mismatch →
# do not start. Match → real AXIS run. Same gate as run_swebench_client.sh
# when RUN_CC=1. Does not run Flask. Does not set D0 verified. Chip does
# not mint a lease.
#
# From stack/:
#   bash scripts/h0_try_start.sh
#   bash scripts/h0_try_start.sh /path/to/policy.yaml

set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HERE/.." && pwd)"
cd "$STACK"

# shellcheck source=../platforms/halo/env.sh
source "$STACK/platforms/halo/env.sh"

if [ -z "${AXIS_POLICY:-}" ] || [ ! -f "$AXIS_POLICY" ]; then
  echo "[h0] FATAL: AXIS_POLICY missing after sourcing halo env" >&2
  exit 2
fi

export POLICY_DIGEST_REQUIRED=1
export REQUIRE_TPM_QUOTE="${REQUIRE_TPM_QUOTE:-0}"
export AUDIT_DB="${AUDIT_DB:-$STACK/artifacts/h0/audit.db}"
mkdir -p "$(dirname "$AUDIT_DB")"

if [ -z "${EXPECTED_POLICY_DIGEST:-}" ]; then
  echo "[h0] FATAL: EXPECTED_POLICY_DIGEST missing (need platforms/halo/axis-policy-native.digest)" >&2
  exit 2
fi

echo "[h0] agreed file:   $AXIS_POLICY"
echo "[h0] agreed digest: $EXPECTED_POLICY_DIGEST"

if [ "$#" -ge 1 ]; then
  POLICY_FILE="$1"
else
  if [ ! -r /dev/tty ]; then
    echo "usage: bash scripts/h0_try_start.sh <policy-file>" >&2
    exit 2
  fi
  read -r -p "Policy file to start with: " POLICY_FILE </dev/tty
fi

if [ -z "${POLICY_FILE:-}" ]; then
  echo "[h0] FATAL: no policy file given — will not start" >&2
  exit 2
fi
export POLICY_FILE

echo "[h0] measuring:     $POLICY_FILE"

# shellcheck source=./require_policy_digest.sh
source "$HERE/require_policy_digest.sh"
if ! require_policy_digest_agreed; then
  echo "JOB DID NOT START (H0 abort)"
  exit 1
fi

echo "H0 matched — starting a real AXIS run"
export AXIS_SESSION="${AXIS_SESSION:-h0-start}"
node "$STACK/mcp_probe.mjs" "$STACK/axis_mcp_connector/src/server.js" 'echo H0_JOB_RAN'
