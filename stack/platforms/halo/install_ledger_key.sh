#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_ledger_key.sh — the ledger checkpoint signing key, in the TPM (needs sudo).
#
#   sudo bash stack/platforms/halo/install_ledger_key.sh <ledger-user> [--handle 0x81010021] [--dir /etc/gas] [--force]
#
# Creates:
#   a persistent, non-exportable ECC P-256 signing key at <handle>
#     (fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign, owner hierarchy)
#   <dir>/ledger-key.auth     its auth value, 0600, owned by <ledger-user>
#   <dir>/ledger-key.pub.pem  its public key. IT enrolls this on the witness host;
#                             the desk never enrolls itself.
#
# Then start the gateway with:
#   LEDGER_SIGNER=tpm LEDGER_TPM_HANDLE=<handle>
#   LEDGER_TPM_AUTH_FILE=<dir>/ledger-key.auth LEDGER_TPM_PUBKEY_FILE=<dir>/ledger-key.pub.pem
#
# Until the control plane runs under its own service account, <ledger-user> is
# the desk user and can use this key, so a signature only says which TPM
# signed. What catches a rewrite is the witness. If IT has set an owner
# hierarchy password, pass it as OWNER_AUTH (a value or file:<path>).
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
[ $# -ge 1 ] || { echo "usage: $0 <ledger-user> [--handle H] [--dir D] [--force]" >&2; exit 64; }
LEDGER_USER="$1"; shift
HANDLE=0x81010021
DIR=/etc/gas
FORCE=0
while [ $# -gt 0 ]; do
  case "$1" in
    --handle) HANDLE="$2"; shift 2 ;;
    --dir) DIR="$2"; shift 2 ;;
    --force) FORCE=1; shift ;;
    *) echo "unknown option $1" >&2; exit 64 ;;
  esac
done
id "$LEDGER_USER" >/dev/null || { echo "no user $LEDGER_USER" >&2; exit 2; }
for t in tpm2_createprimary tpm2_create tpm2_load tpm2_evictcontrol tpm2_readpublic tpm2_sign tpm2_flushcontext openssl sha256sum; do
  command -v "$t" >/dev/null || { echo "$t not found (install tpm2-tools and openssl)" >&2; exit 2; }
done
OWNER=()
if [ -n "${OWNER_AUTH:-}" ]; then OWNER=(-P "$OWNER_AUTH"); fi

if tpm2_readpublic -c "$HANDLE" >/dev/null 2>&1; then
  if [ "$FORCE" != 1 ]; then
    echo "a key already exists at $HANDLE; --force replaces it, and IT must then enroll the new key and revoke the old one" >&2
    exit 2
  fi
  tpm2_evictcontrol -C o ${OWNER[@]+"${OWNER[@]}"} -c "$HANDLE" >/dev/null
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
install -d -m 0755 "$DIR"
AUTH="$DIR/ledger-key.auth"
PUB="$DIR/ledger-key.pub.pem"
umask 077
# 24 random bytes as 32 base64 characters: inside the TPM's 32-byte auth limit, no newline.
head -c 24 /dev/urandom | base64 | tr -d '\n' > "$AUTH"

tpm2_flushcontext -t >/dev/null 2>&1 || true
tpm2_createprimary -C o ${OWNER[@]+"${OWNER[@]}"} -g sha256 -G ecc256 -c "$work/primary.ctx" >/dev/null
tpm2_create -C "$work/primary.ctx" -g sha256 -G ecc256 \
  -a "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign" \
  -p "file:$AUTH" -u "$work/key.pub" -r "$work/key.priv" >/dev/null
tpm2_load -C "$work/primary.ctx" -u "$work/key.pub" -r "$work/key.priv" -c "$work/key.ctx" >/dev/null
tpm2_evictcontrol -C o ${OWNER[@]+"${OWNER[@]}"} -c "$work/key.ctx" "$HANDLE" >/dev/null
tpm2_flushcontext -t >/dev/null 2>&1 || true
umask 022
tpm2_readpublic -c "$HANDLE" -f pem -o "$PUB" >/dev/null

# Self-test: the persistent key signs a digest that the exported public key verifies.
printf 'gas ledger key self-test %s' "$(date +%s)" > "$work/msg"
openssl dgst -sha256 -binary -out "$work/digest" "$work/msg"
tpm2_sign -c "$HANDLE" -p "file:$AUTH" -g sha256 -s ecdsa -d -f plain -o "$work/sig" "$work/digest" >/dev/null
if openssl dgst -sha256 -verify "$PUB" -signature "$work/sig" "$work/msg" >/dev/null 2>&1; then
  echo "self-test: the TPM signature verifies with $PUB"
elif [ "$(stat -c %s "$work/sig")" = 64 ]; then
  echo "self-test: tpm2_sign wrote raw r||s; the gateway converts it. Confirm with:"
  echo "  LEDGER_SIGNER=tpm LEDGER_TPM_HANDLE=$HANDLE LEDGER_TPM_AUTH_FILE=$AUTH LEDGER_TPM_PUBKEY_FILE=$PUB node stack/scripts/ledger_checkpoint.mjs selftest"
else
  echo "self-test failed: the TPM signature does not verify with $PUB" >&2
  exit 1
fi

chown "$LEDGER_USER": "$AUTH" "$PUB"
chmod 0600 "$AUTH"
chmod 0644 "$PUB"
KEY_ID="$(openssl pkey -pubin -in "$PUB" -outform DER | sha256sum | cut -d' ' -f1)"

cat <<EOF
ledger key  $KEY_ID  at TPM handle $HANDLE
public key  $PUB    (send this file to IT)
auth file   $AUTH   (owned by $LEDGER_USER, 0600)

Gateway env:
  LEDGER_SIGNER=tpm
  LEDGER_TPM_HANDLE=$HANDLE
  LEDGER_TPM_AUTH_FILE=$AUTH
  LEDGER_TPM_PUBKEY_FILE=$PUB
  LEDGER_WITNESS_URL=<the witness IT runs>

The ledger id IT needs comes from the ledger itself:
  AUDIT_DB=<your audit.db> node stack/scripts/ledger_checkpoint.mjs id
IT then runs, on the witness host:
  node stack/witness/witness-admin.mjs enroll --ledger <ledger id> --pubkey ledger-key.pub.pem --desk $(hostname) --owner $LEDGER_USER --by <IT person>
EOF
