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
export GAS_LAYOUT="${GAS_LAYOUT:-user}"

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
# H0 keeps its own audit DB. platforms/halo/env.sh already exported the shared
# one, so ${AUDIT_DB:-...} would never pick this up and a stale lease graph in
# the shared DB refuses the probe. H0_AUDIT_DB overrides.
export AUDIT_DB="${H0_AUDIT_DB:-$STACK/artifacts/h0/audit.db}"
mkdir -p "$(dirname "$AUDIT_DB")"

# H0 proves the digest gate, not lease authority. Leftover D3/D4 lease ids or a
# synthetic refuse flag in the operator's shell would block the probe and look
# like an H0 failure, so this run mints its own lease.
for leftover in AXIS_LEASE_ID AXIS_LEASE_EPOCH AXIS_PARENT_LEASE_ID \
  AXIS_PARENT_NODE_ID AXIS_CAMPAIGN_ID AXIS_NODE_ID \
  AXIS_LEASE_MINT_COMMAND_ID AXIS_LEASE_RENEW_COMMAND_ID AXIS_SESSION \
  AXIS_ADMISSION_REFUSE AXIS_ADMISSION_REQUIRE_APPROVAL; do
  if [ -n "${!leftover:-}" ]; then
    echo "[h0] ignoring inherited $leftover for this probe"
    unset "$leftover"
  fi
done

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
# A stable session id reuses renew:<session>:0 in this DB. A prior H0 probe
# (or the AUDIT_DB workaround) then payload-mismatches and looks like a revoke.
export AXIS_SESSION="h0-start-$$-$(date +%s)"
probe_out="$(node "$STACK/mcp_probe.mjs" "$STACK/gateway/tool_plane/server.js" 'echo H0_JOB_RAN')"
printf '%s\n' "$probe_out"
if ! printf '%s\n' "$probe_out" | grep -q 'H0_JOB_RAN'; then
  echo "JOB DID NOT START (H0 matched; AXIS admission refused the probe)"
  exit 1
fi
