#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Extend the agreed policy digest into PCR 16 (resettable debug PCR) and quote.
# Does not touch PCR 0–7. Shared Halo: PCR 16 starts empty (all zeros).
# Extend is HASH(old || digest); the PCR value is not equal to the file hash.
# Hardware signs the measurement; software still decides abort vs start.
#
# Evidence levels (H0 is evidence, not authority):
#   1. software digest compare (always, when pinned)
#   2. PCR 16 + TPM-resident restricted signer (Halo path: owner/ecc)
#   3. EK → AK → quote (not this increment)
# Do not call tpm2_createak under a generic createprimary. createak assumes an
# EK template; a plain EH primary fails with TPM_RC_POLICY_FAIL (0x99D).
# That is not a verdict that this fTPM cannot do Level 3.

tpm_load_restricted_signer() {
  local hier="$1" alg="$2" spec="$3"
  rm -f "$work/primary.ctx" "$work/ak.ctx" "$work/ak.pub" "$work/ak.priv"
  tpm2_flushcontext -t >/dev/null 2>&1 || true
  tpm2_createprimary -C "$hier" -g sha256 -G "$alg" -c "$work/primary.ctx" >/dev/null 2>&1 || return 1
  tpm2_create -C "$work/primary.ctx" -g sha256 -G "$spec" \
    -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|restricted|sign" \
    -u "$work/ak.pub" -r "$work/ak.priv" >/dev/null 2>&1 || return 1
  tpm2_load -C "$work/primary.ctx" -u "$work/ak.pub" -r "$work/ak.priv" \
    -c "$work/ak.ctx" >/dev/null 2>&1 || return 1
}

tpm_load_ek_ak() {
  local alg="$1" scheme="$2"
  rm -f "$work/ek.ctx" "$work/ak.ctx" "$work/ak.pub" "$work/ak.name"
  tpm2_flushcontext -t >/dev/null 2>&1 || true
  command -v tpm2_createek >/dev/null 2>&1 || return 1
  tpm2_createek -G "$alg" -c "$work/ek.ctx" >/dev/null 2>&1 || return 1
  tpm2_createak -C "$work/ek.ctx" -c "$work/ak.ctx" -G "$alg" -g sha256 -s "$scheme" \
    -u "$work/ak.pub" -n "$work/ak.name" >/dev/null 2>&1 || return 1
}

tpm_make_quote_key() {
  # Owner-hierarchy restricted signer first: no EK policy, enough for a PCR quote.
  if tpm_load_restricted_signer o rsa rsa; then
    echo "[tpm-quote] signing key: owner/rsa" >&2
    return 0
  fi
  if tpm_load_restricted_signer o ecc ecc:ecdsa:null; then
    echo "[tpm-quote] signing key: owner/ecc" >&2
    return 0
  fi
  if tpm_load_ek_ak rsa rsassa; then
    echo "[tpm-quote] signing key: ek/ak rsa" >&2
    return 0
  fi
  if tpm_load_ek_ak ecc ecdsa; then
    echo "[tpm-quote] signing key: ek/ak ecc" >&2
    return 0
  fi
  echo "[tpm-quote] FATAL: could not create a quoting key" >&2
  return 1
}

tpm_quote_policy_digest() {
  local digest="${1:-}"
  local hex nonce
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

  tpm_make_quote_key || return 1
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
