#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Extend the agreed policy digest into PCR 16 (resettable debug PCR) and quote.
# Does not touch PCR 0–7. Shared Halo: PCR 16 starts empty (all zeros).
# Extend is HASH(old || digest); the PCR value is not equal to the file hash.
# Hardware signs the measurement; software still decides abort vs start.

tpm_quote_policy_digest() {
  local digest="${1:-}"
  local hex work nonce
  hex="$(printf '%s' "$digest" | sed 's/^[Ss][Hh][Aa]256://')"
  if [ "${#hex}" -ne 64 ]; then
    echo "[tpm-quote] FATAL: need sha256 hex, got ${digest:-empty}" >&2
    return 1
  fi
  if ! command -v tpm2_pcrextend >/dev/null 2>&1; then
    echo "[tpm-quote] FATAL: tpm2-tools not on PATH" >&2
    return 1
  fi
  if [ ! -r /dev/tpmrm0 ] && [ ! -r /dev/tpm0 ]; then
    echo "[tpm-quote] FATAL: TPM device not readable" >&2
    return 1
  fi

  work="${TPM_QUOTE_DIR:-${TMPDIR:-/tmp}/tpm-policy-quote-$$}"
  mkdir -p "$work"
  tpm2_flushcontext -t >/dev/null 2>&1 || true
  nonce="$(tpm2_getrandom 16 --hex)" || return 1

  # Reset PCR 16 when the TPM allows it so this lab is repeatable.
  tpm2_pcrreset 16 >/dev/null 2>&1 || true
  tpm2_pcrextend "16:sha256=$hex" || return 1

  if ! tpm2_createprimary -C e -g sha256 -G rsa -c "$work/primary.ctx" >/dev/null 2>&1; then
    tpm2_createprimary -C o -g sha256 -G rsa -c "$work/primary.ctx" >/dev/null || return 1
  fi
  if command -v tpm2_createak >/dev/null 2>&1; then
    tpm2_createak -C "$work/primary.ctx" -c "$work/ak.ctx" -G rsa -g sha256 -s rsassa \
      -u "$work/ak.pub" -n "$work/ak.name" >/dev/null || return 1
  else
    tpm2_create -C "$work/primary.ctx" -g sha256 -G rsa \
      -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign" \
      -u "$work/ak.pub" -r "$work/ak.priv" >/dev/null || return 1
    tpm2_load -C "$work/primary.ctx" -u "$work/ak.pub" -r "$work/ak.priv" \
      -c "$work/ak.ctx" >/dev/null || return 1
  fi
  tpm2_quote -c "$work/ak.ctx" -l sha256:16 -q "$nonce" \
    -m "$work/quote.msg" -s "$work/quote.sig" -o "$work/quote.pcrs" >/dev/null || return 1

  echo "[tpm-quote] OK pcr=16 nonce=$nonce dir=$work" >&2
  export TPM_QUOTE_DIR="$work"
  export TPM_QUOTE_NONCE="$nonce"
  return 0
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  tpm_quote_policy_digest "${1:?usage: tpm_policy_quote.sh sha256:<hex>}" || exit 1
fi
