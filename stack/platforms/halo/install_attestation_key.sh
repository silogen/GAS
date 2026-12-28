#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_attestation_key.sh — the broker's attestation key (AK), in the TPM (needs sudo).
#
#   sudo bash stack/platforms/halo/install_attestation_key.sh <broker-user> [--handle 0x81010022] [--dir /etc/gas]
#                                                             [--ek-cert-url URL] [--force]
#   sudo bash stack/platforms/halo/install_attestation_key.sh --activate <attest-ak.credential> [--handle 0x81010022]
#
# Creates:
#   a persistent ECC P-256 restricted signing key at <handle>, made under the
#     TPM's RSA endorsement key (tpm2_createak). Restricted: it signs only
#     what the TPM itself produced (quotes), never a digest handed to it.
#   <dir>/attest-ak.pub   its public area (TPM2B_PUBLIC). The broker reads it
#                         (GAS_ATTEST_AK_PUB_FILE); IT enrolls it on the witness.
#   <dir>/attest-ek.pub   the endorsement key's public area, for IT.
#   <dir>/attest-ek.crt   the EK certificate the TPM maker issued (DER), when the
#                         TPM holds one (NV 0x01c00002) or --ek-cert-url fetches it.
#
# With an EK certificate IT checks it against the maker's CA, then proves the
# AK sits in that same TPM: witness-admin enroll-ak writes a credential only
# that TPM can open, and --activate opens it here and prints the secret IT
# confirms with witness-admin confirm-ak. The witness records the AK as
# ek-certified. Without a certificate IT can still run the credential step
# against attest-ek.pub, or pin the AK as it is (--owner-pinned); either way
# the witness records it as owner-pinned, which rests on IT having received
# attest-ak.pub from this machine and nothing else.
#
# A software TPM (TPM2TOOLS_TCTI=swtpm:...) needs no root; the tests use one.
# If IT has set an owner hierarchy password, pass it as OWNER_AUTH (a value or
# file:<path>); an endorsement hierarchy password as ENDORSEMENT_AUTH.
set -euo pipefail

HANDLE=0x81010022
DIR=/etc/gas
FORCE=0
ACTIVATE=""
EK_CERT_URL=""
BROKER_USER=""
usage() {
  echo "usage: $0 <broker-user> [--handle H] [--dir D] [--ek-cert-url URL] [--force]" >&2
  echo "       $0 --activate <credential> [--handle H]" >&2
  exit 64
}
[ $# -ge 1 ] || usage
case "$1" in
  --*) ;;
  *) BROKER_USER="$1"; shift ;;
esac
while [ $# -gt 0 ]; do
  case "$1" in
    --handle) HANDLE="${2:?}"; shift 2 ;;
    --dir) DIR="${2:?}"; shift 2 ;;
    --ek-cert-url) EK_CERT_URL="${2:?}"; shift 2 ;;
    --activate) ACTIVATE="${2:?}"; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) echo "unknown option $1" >&2; usage ;;
  esac
done
[ -n "$BROKER_USER" ] || [ -n "$ACTIVATE" ] || usage

ROOT=1
case "${TPM2TOOLS_TCTI:-}" in
  swtpm:*) ROOT=0 ;;
esac
if [ "$ROOT" = 1 ] && [ "$(id -u)" != 0 ]; then
  echo "run with sudo" >&2
  exit 2
fi
for t in tpm2_createek tpm2_createak tpm2_evictcontrol tpm2_readpublic tpm2_quote tpm2_checkquote \
  tpm2_flushcontext tpm2_getekcertificate tpm2_startauthsession tpm2_policysecret tpm2_activatecredential \
  openssl sha256sum xxd; do
  command -v "$t" >/dev/null || { echo "$t not found (install tpm2-tools, openssl and xxd)" >&2; exit 2; }
done
OWNER=()
if [ -n "${OWNER_AUTH:-}" ]; then OWNER=(-P "$OWNER_AUTH"); fi
ENDORSE=()
if [ -n "${ENDORSEMENT_AUTH:-}" ]; then ENDORSE=(-P "$ENDORSEMENT_AUTH"); fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# Without a resource manager (swtpm) every transient object stays loaded until flushed.
flush() {
  tpm2_flushcontext -t >/dev/null 2>&1 || true
  tpm2_flushcontext -s >/dev/null 2>&1 || true
}

if [ -n "$ACTIVATE" ]; then
  [ -f "$ACTIVATE" ] || { echo "no credential at $ACTIVATE" >&2; exit 2; }
  tpm2_readpublic -c "$HANDLE" >/dev/null 2>&1 || { echo "no attestation key at $HANDLE" >&2; exit 2; }
  flush
  tpm2_createek ${ENDORSE[@]+"${ENDORSE[@]}"} -c "$work/ek.ctx" -G rsa >/dev/null
  tpm2_startauthsession --policy-session -S "$work/session.ctx" >/dev/null
  tpm2_policysecret -S "$work/session.ctx" -c e ${ENDORSEMENT_AUTH:+"$ENDORSEMENT_AUTH"} >/dev/null
  if ! tpm2_activatecredential -c "$HANDLE" -C "$work/ek.ctx" -i "$ACTIVATE" -o "$work/secret" \
    -P "session:$work/session.ctx" >/dev/null 2>"$work/err"; then
    tpm2_flushcontext "$work/session.ctx" >/dev/null 2>&1 || true
    flush
    echo "this TPM cannot open that credential: it was not made for the AK at $HANDLE under this TPM's EK" >&2
    tail -1 "$work/err" >&2
    exit 1
  fi
  tpm2_flushcontext "$work/session.ctx" >/dev/null 2>&1 || true
  flush
  echo "secret: $(xxd -p -c 256 "$work/secret")"
  echo "IT confirms it on the witness host with: witness-admin confirm-ak --ledger <ledger id> --secret <that hex> --by <IT person>"
  exit 0
fi

if [ "$ROOT" = 1 ]; then
  id "$BROKER_USER" >/dev/null || { echo "no user $BROKER_USER" >&2; exit 2; }
fi
if tpm2_readpublic -c "$HANDLE" >/dev/null 2>&1; then
  if [ "$FORCE" != 1 ]; then
    echo "a key already exists at $HANDLE; --force replaces it, and IT must then enroll the new AK" >&2
    exit 2
  fi
  tpm2_evictcontrol -C o ${OWNER[@]+"${OWNER[@]}"} -c "$HANDLE" >/dev/null
fi

install -d -m 0755 "$DIR"
AK_PUB="$DIR/attest-ak.pub"
EK_PUB="$DIR/attest-ek.pub"
EK_CRT="$DIR/attest-ek.crt"

flush
tpm2_createek ${ENDORSE[@]+"${ENDORSE[@]}"} -c "$work/ek.ctx" -G rsa -u "$work/ek.pub" >/dev/null
tpm2_createak -C "$work/ek.ctx" -c "$work/ak.ctx" -G ecc -g sha256 -s ecdsa -u "$work/ak.pub" -n "$work/ak.name" >/dev/null
flush
tpm2_evictcontrol -C o ${OWNER[@]+"${OWNER[@]}"} -c "$work/ak.ctx" "$HANDLE" >/dev/null
flush
tpm2_readpublic -c "$HANDLE" -o "$AK_PUB" >/dev/null
cp "$work/ek.pub" "$EK_PUB"
rm -f "$EK_CRT"
if [ -n "$EK_CERT_URL" ]; then
  tpm2_getekcertificate -u "$work/ek.pub" -o "$EK_CRT" "$EK_CERT_URL" >/dev/null 2>"$work/err" || {
    echo "could not fetch the EK certificate from $EK_CERT_URL: $(tail -1 "$work/err")" >&2
    rm -f "$EK_CRT"
  }
else
  tpm2_getekcertificate -o "$EK_CRT" >/dev/null 2>&1 || rm -f "$EK_CRT"
fi
if [ -s "$EK_CRT" ] && ! openssl x509 -inform DER -in "$EK_CRT" -noout >/dev/null 2>&1; then
  echo "what the TPM returned as its EK certificate does not parse; leaving it out" >&2
  rm -f "$EK_CRT"
fi
[ -s "$EK_CRT" ] || rm -f "$EK_CRT"

# Self-test: the persistent AK quotes PCR 15 over a fresh nonce, and the exported public part verifies it.
openssl rand -hex 32 | tr -d '\n' > "$work/nonce"
tpm2_quote -c "$HANDLE" -l sha256:15 -q "$(cat "$work/nonce")" -m "$work/quote.msg" -s "$work/quote.sig" \
  -o "$work/quote.pcrs" -g sha256 >/dev/null
flush
if tpm2_checkquote -u "$AK_PUB" -m "$work/quote.msg" -s "$work/quote.sig" -f "$work/quote.pcrs" -g sha256 \
  -q "$(cat "$work/nonce")" >/dev/null 2>&1; then
  echo "self-test: a quote of PCR 15 verifies with $AK_PUB"
else
  echo "self-test failed: the AK's quote does not verify with $AK_PUB" >&2
  exit 1
fi

if [ "$ROOT" = 1 ]; then chown "$BROKER_USER": "$AK_PUB" "$EK_PUB"; fi
chmod 0644 "$AK_PUB" "$EK_PUB"
if [ -f "$EK_CRT" ]; then
  chmod 0644 "$EK_CRT"
  TRUST="EK certificate $EK_CRT (IT checks it against the TPM maker's CA)"
  SEND="$AK_PUB, $EK_PUB and $EK_CRT"
  ENROLL="--ek-pub attest-ek.pub --ek-cert attest-ek.crt --ek-ca <maker CA certificates>"
else
  TRUST="no EK certificate: the witness will record this AK as owner-pinned"
  SEND="$AK_PUB and $EK_PUB"
  ENROLL="--ek-pub attest-ek.pub"
fi
AK_ID="$(openssl pkey -pubin -in <(tpm2_readpublic -c "$HANDLE" -f pem -o /dev/stdout 2>/dev/null) -outform DER | sha256sum | cut -d' ' -f1)"

cat <<EOF
attestation key  $AK_ID  at TPM handle $HANDLE
send to IT       $SEND
$TRUST

Broker env (install_service_accounts.sh --attest-key $DIR writes these):
  GAS_ATTEST=tpm
  GAS_ATTEST_AK_HANDLE=$HANDLE
  GAS_ATTEST_AK_PUB_FILE=$AK_PUB

IT then runs, on the witness host, first what this desk may run:
  node stack/scripts/attestation_pins.mjs > pins.json     (on a trusted copy of the release)
  node stack/witness/witness-admin.mjs pin --ledger <ledger id> --pins pins.json --anchors authority-anchors.json --by <IT person>
then the AK:
  node stack/witness/witness-admin.mjs enroll-ak --ledger <ledger id> --ak-pub attest-ak.pub $ENROLL --by <IT person> --out attest-ak.credential
and, after sending attest-ak.credential back to this machine:
  sudo bash $0 --activate attest-ak.credential
  node stack/witness/witness-admin.mjs confirm-ak --ledger <ledger id> --secret <printed secret> --by <IT person>
EOF
