#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# service_env.sh — what install_service_accounts.sh writes to /etc/gas/broker.env
# and /etc/gas/gateway.env. Sourced by the installer (and by
# shared/service_env.test.js); it only prints. It reads the installer's
# settings: PROFILE, DESK_USER, OPT, ETC, VAR, BROKER, AUDIT, TPM_HANDLE,
# WITNESS_URL, GW_PORT, NO_DC, DC_API_PORT, CRED, CRED_PORT, APPROVERS and
# EXTRA_ENV, and its uid_of and gid_of.

# A --env setting the broker enforces from its own environment: it goes to
# broker.env as well as gateway.env, or the broker would keep its default.
broker_owned(){
  case "${1%%=*}" in
    GAS_DELEGATE_DEPTH|GAS_DELEGATE_MAX_CHILDREN|GAS_DELEGATE_MAX_LIVE) return 0 ;;
    AXIS_LEASE_TTL_SEC|AXIS_POLICY|AXIS_POLICY_DIR|BROKER_RECEIPT_TTL_S|LEDGER_*) return 0 ;;
    *) return 1 ;;
  esac
}

# --profile chooses GAS_PROFILE. A later --env line would override it, and
# productionGuard would then treat the file as non-production and skip every
# check. The installer refuses --env GAS_PROFILE=... for the same reason.
reserved_env(){
  case "${1%%=*}" in
    GAS_PROFILE) return 0 ;;
    *) return 1 ;;
  esac
}

# The broker runs the production profile whatever --profile says: it is the
# ledger's writer, and the installer always gives it the TPM key and a witness.
broker_env(){
  local kv
  echo "# Written by install_service_accounts.sh; re-run it (with --env KEY=VALUE) to change this."
  echo "GAS_LAYOUT=system"
  echo "GAS_PROFILE=production"
  echo "BROKER_AUDIT_DB=$BROKER/audit.db"
  echo "BROKER_GATEWAY_SOCKET=/run/gas-broker/gateway.sock"
  echo "BROKER_HELPER_SOCKET=/run/gas-broker/helper.sock"
  echo "BROKER_PROXY_SOCKET=/run/gas-broker/proxy.sock"
  echo "BROKER_GATEWAY_GID=$(gid_of gas-broker-gateway)"
  echo "BROKER_HELPER_GID=$(gid_of gas-broker-helper)"
  echo "BROKER_PROXY_GID=$(gid_of gas-broker-proxy)"
  echo "GATEWAY_UID=$(uid_of gas)"
  # The gateway's policies (run_unified.sh's defaults), or receipts will not match.
  echo "AXIS_POLICY_DIR=$OPT/stack/platforms/halo"
  echo "AXIS_POLICY=$OPT/stack/platforms/halo/axis-policy-readonly.yaml"
  echo "LEDGER_SIGNER=tpm"
  echo "LEDGER_TPM_HANDLE=$TPM_HANDLE"
  echo "LEDGER_TPM_AUTH_FILE=$ETC/ledger-key.auth"
  echo "LEDGER_TPM_PUBKEY_FILE=$ETC/ledger-key.pub.pem"
  echo "LEDGER_WITNESS_URL=$WITNESS_URL"
  echo "LEDGER_WITNESS_PUBKEY_FILE=$ETC/witness-key.pub.pem"
  echo "LEDGER_SNAPSHOT_DIR=$AUDIT"
  for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
    reserved_env "$kv" && continue
    if broker_owned "$kv"; then echo "$kv"; fi
  done
}

# $1: the catalog the gateway pins (empty for none); $2: DefenseClaw's token file.
gateway_env(){
  local catalog="$1" token="$2" kv
  echo "# Written by install_service_accounts.sh; re-run it (with --env KEY=VALUE) to change this."
  echo "GAS_LAYOUT=system"
  [ "$PROFILE" = dev ] || echo "GAS_PROFILE=production"
  echo "AXIS_USER=$DESK_USER"
  echo "GATEWAY_SESSION_DOOR=/run/gas-session/door.sock"
  echo "GATEWAY_SESSION_DOOR_GID=$(gid_of gas-session)"
  echo "GAS_PEERCRED_BIN=$OPT/bin/gas-peercred"
  # Only places the wallet and state tree: the ledger is the broker's.
  echo "AUDIT_DB=$VAR/audit.db"
  echo "GAS_BROKER_SOCKET=/run/gas-broker/gateway.sock"
  echo "GATEWAY_BIND=127.0.0.1"
  echo "GATEWAY_PORT=$GW_PORT"
  echo "SANDBOX_SOCKET=/run/gas-sandbox/helper.sock"
  echo "SANDBOX_TREE_BIN=$OPT/bin/sandbox-helper"
  echo "SANDBOX_PROFILE=high_assurance"
  if [ "$NO_DC" = 0 ]; then
    echo "DEFENSECLAW_URL=http://127.0.0.1:$DC_API_PORT"
    echo "DEFENSECLAW_TOKEN_FILE=$token"
    [ "$PROFILE" = dev ] || echo "DEFENSECLAW_CONSULT=enforce"
  else
    echo "GAS_POLICY_ENGINES=amd"
  fi
  [ "${#APPROVERS[@]}" -eq 0 ] || echo "APPROVER_GATEWAY_SOCKET=/run/gas-approver/gateway.sock"
  [ -z "$catalog" ] || echo "AXIS_CATALOG=$catalog"
  if [ "$CRED" = 1 ]; then
    echo "GATEWAY_CREDENTIAL_PROXY=http://127.0.0.1:$CRED_PORT"
    echo "GATEWAY_CREDENTIAL_TICKET_SOCK=/run/gas-cred/ticket.sock"
  fi
  for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
    reserved_env "$kv" && continue
    echo "$kv"
  done
}
