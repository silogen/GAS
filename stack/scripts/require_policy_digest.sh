#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# H0.1: refuse to start if the loaded policy/gateway file is not the agreed digest.
# Does not replace D0. Does not set ATTESTATION_CHOKEPOINT=verified.
# The TPM quote (PCR 16) is optional proof of the same digest; the chip does
# not mint a lease.
#
# Usage: source require_policy_digest.sh
#    or: bash require_policy_digest.sh
#
# Env:
#   AXIS_POLICY / POLICY_FILE     file to hash (required when POLICY_DIGEST_REQUIRED=1)
#   EXPECTED_POLICY_DIGEST        sha256:<hex> that was agreed
#   POLICY_DIGEST_REQUIRED        1 → missing expected is abort (skipped)
#   REQUIRE_TPM_QUOTE             1 → tpm2_quote must succeed (Halo)
#   AUDIT_DB                      stamp session_start on abort

require_policy_digest_agreed() {
  local here policy actual expected required
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  policy="${POLICY_FILE:-${AXIS_POLICY:-}}"
  required="${POLICY_DIGEST_REQUIRED:-0}"
  expected="${EXPECTED_POLICY_DIGEST:-}"

  # Agreed pin is a sibling .digest file, not a hash of the live policy.
  # Hashing AXIS_POLICY at start would accept a swapped file.
  if [ -z "$expected" ]; then
    local pin=""
    pin="${POLICY_DIGEST_PIN:-}"
    if [ -z "$pin" ] && [ -n "${AXIS_POLICY:-}" ]; then
      pin="${AXIS_POLICY%.yaml}"
      pin="${pin%.yml}.digest"
    fi
    if [ -n "$pin" ] && [ -f "$pin" ]; then
      expected="$(grep -E '^sha256:[0-9a-f]{64}' "$pin" | head -1 | tr -d '\r')"
      export EXPECTED_POLICY_DIGEST="$expected"
    fi
  fi

  if [ -z "$expected" ]; then
    if [ "$required" = "1" ] || [ "$required" = "true" ]; then
      echo "[policy-digest] FATAL: EXPECTED_POLICY_DIGEST missing — abort (skipped is false evidence)" >&2
      if [ -n "${AUDIT_DB:-}" ]; then
        node "$here/emit_policy_digest_session_start.mjs" skipped >/dev/null 2>&1 || true
      fi
      return 1
    fi
    echo "[policy-digest] SKIP: EXPECTED_POLICY_DIGEST unset" >&2
    return 0
  fi

  if [ -z "$policy" ] || [ ! -f "$policy" ]; then
    echo "[policy-digest] FATAL: policy file not found (${policy:-unset})" >&2
    return 1
  fi

  actual="$(node "$here/hash_policy.mjs" --check "$policy" "$expected")" || {
    echo "[policy-digest] FATAL: digest mismatch actual=${actual:-unset} expected=$expected — do not start" >&2
    if [ -n "${AUDIT_DB:-}" ]; then
      POLICY_DIGEST_ACTUAL="${actual:-}" EXPECTED_POLICY_DIGEST="$expected" \
        node "$here/emit_policy_digest_session_start.mjs" mismatch >/dev/null 2>&1 || true
    fi
    return 1
  }
  export POLICY_DIGEST_ACTUAL="$actual"

  echo "[policy-digest] OK actual=$actual" >&2

  # Quote only when asked. Do not extend PCR 16 during unit tests on this shared box.
  if [ "${REQUIRE_TPM_QUOTE:-0}" = "1" ] || [ "${REQUIRE_TPM_QUOTE:-}" = "true" ]; then
    # shellcheck source=./tpm_policy_quote.sh
    source "$here/tpm_policy_quote.sh"
    if ! tpm_quote_policy_digest "$actual"; then
      echo "[policy-digest] FATAL: TPM quote failed — do not start" >&2
      if [ -n "${AUDIT_DB:-}" ]; then
        node "$here/emit_policy_digest_session_start.mjs" tpm_unavailable >/dev/null 2>&1 || true
      fi
      return 1
    fi
  fi
  return 0
}

# With GAS_AUTHORITY_MANIFEST set, the catalog and the policies must be the
# files the signed manifest names; their .digest pins are not read.
require_authority_manifest() {
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  node "$here/verify_authority_manifest.mjs"
}

# Verify every envelope policy against its sibling .digest pin: ReadOnly's and
# ExecuteLocal's, which WriteCapable runs under too. Each lease runs under one
# of these at admission time, so both must match their pins before any job
# starts — H0 generalised to the N-policy set. A single mismatch aborts.
require_envelope_policy_digests() {
  local here dir p yaml pin expected
  if [ -n "${GAS_AUTHORITY_MANIFEST:-}" ]; then require_authority_manifest; return; fi
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  dir="${AXIS_POLICY_DIR:-$here/../platforms/halo}"
  for p in readonly execlocal; do
    yaml="$dir/axis-policy-$p.yaml"
    pin="$dir/axis-policy-$p.digest"
    if [ ! -f "$yaml" ] || [ ! -f "$pin" ]; then
      echo "[policy-digest] FATAL: envelope policy or pin missing for '$p' ($yaml)" >&2
      return 1
    fi
    expected="$(grep -E '^sha256:[0-9a-f]{64}' "$pin" | head -1 | tr -d '\r')"
    if ! node "$here/hash_policy.mjs" --check "$yaml" "$expected" >/dev/null; then
      echo "[policy-digest] FATAL: envelope '$p' digest mismatch — do not start" >&2
      return 1
    fi
    echo "[policy-digest] OK envelope=$p actual=$expected" >&2
  done
  # The named AXIS capabilities catalog rows may grant, and the limits each
  # envelope's leases run under, are pinned the same way.
  for p in axis-capabilities lease-limits; do
    [ -f "$dir/$p.yaml" ] || continue
    expected="$(grep -E '^sha256:[0-9a-f]{64}' "$dir/$p.digest" 2>/dev/null | head -1 | tr -d '\r')"
    if [ -z "$expected" ] || ! node "$here/hash_policy.mjs" --check "$dir/$p.yaml" "$expected" >/dev/null; then
      echo "[policy-digest] FATAL: $p pin missing or mismatched — do not start" >&2
      return 1
    fi
    echo "[policy-digest] OK $p actual=$expected" >&2
  done
  return 0
}

# H0 proves each envelope policy is the agreed file; this proves the AXIS that
# will enforce it loads it and that it contains (probe_envelope_policies.mjs,
# run where the gateway's calls run). A policy AXIS cannot load would fail
# every call that uses it.
require_envelope_policies_load() {
  local here
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  if node "$here/probe_envelope_policies.mjs"; then
    return 0
  fi
  echo "[policy-probe] FATAL: the installed AXIS does not load or contain every envelope policy — do not start" >&2
  if [ -n "${AUDIT_DB:-}" ]; then
    node "$here/emit_policy_digest_session_start.mjs" axis_refused >/dev/null 2>&1 || true
  fi
  return 1
}

# Catalog is the authority alphabet. Pin it the same way as AXIS yaml (H10).
require_catalog_digest() {
  local here catalog pin expected required
  case "${GAS_PROFILE:-}" in
    production) required=1 ;;
    ""|dev) required=0 ;;
    *)
      echo "[policy-digest] FATAL: GAS_PROFILE=\"${GAS_PROFILE}\" is not a profile: set production or dev, or leave it unset for dev" >&2
      return 1
      ;;
  esac
  echo "[policy-digest] profile=${GAS_PROFILE:-dev}" >&2
  if [ -n "${GAS_AUTHORITY_MANIFEST:-}" ]; then require_authority_manifest; return; fi
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  catalog="${AXIS_CATALOG:-$here/../catalog/deskside.catalog.json}"
  pin="${AXIS_CATALOG_DIGEST:-${catalog%.json}.digest}"
  if [ ! -f "$catalog" ]; then
    echo "[policy-digest] FATAL: catalog not found ($catalog)" >&2
    return 1
  fi
  if [ ! -f "$pin" ]; then
    if [ "$required" = "1" ]; then
      echo "[policy-digest] FATAL: catalog pin missing ($pin)" >&2
      return 1
    fi
    echo "[policy-digest] SKIP: catalog pin unset" >&2
    return 0
  fi
  expected="$(grep -E '^sha256:[0-9a-f]{64}' "$pin" | head -1 | tr -d '\r')"
  if ! node "$here/hash_policy.mjs" --check "$catalog" "$expected" >/dev/null; then
    echo "[policy-digest] FATAL: catalog digest mismatch — do not start" >&2
    return 1
  fi
  echo "[policy-digest] OK catalog actual=$expected" >&2
  return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  require_policy_digest_agreed || exit 1
  require_envelope_policy_digests || exit 1
  require_catalog_digest || exit 1
fi
