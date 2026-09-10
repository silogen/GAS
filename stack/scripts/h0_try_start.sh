#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# H0 start gate: ask which policy to load, hash that file, compare to the
# digest already agreed. Mismatch → do not start. Match → real AXIS run.
# Same gate as run_swebench_client.sh. Does not run Flask.
# Does not set D0 verified via TPM. Chip does not mint a lease.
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

export ATTESTATION_CHOKEPOINT=verified
export POLICY_DIGEST_REQUIRED=1
export REQUIRE_TPM_QUOTE="${REQUIRE_TPM_QUOTE:-0}"
# Agreed digest is pinned BEFORE we ask. The file you name is what we measure.
if [ -z "${EXPECTED_POLICY_DIGEST:-}" ]; then
  EXPECTED_POLICY_DIGEST="$(node "$STACK/scripts/hash_policy.mjs" "$AXIS_POLICY")"
  export EXPECTED_POLICY_DIGEST
fi
export AUDIT_DB="${AUDIT_DB:-$STACK/artifacts/h0/audit.db}"
mkdir -p "$(dirname "$AUDIT_DB")"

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
