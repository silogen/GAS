#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# service_env.sh — what install_service_accounts.sh writes to /etc/gas/broker.env
# and /etc/gas/gateway.env, and the credential proxy's settings in its unit.
# Sourced by the installer (and by shared/service_env.test.js); it only
# prints. It reads the installer's settings: PROFILE, DESK_USER, OPT, ETC, VAR,
# BROKER, AUDIT, TPM_HANDLE, WITNESS_URL, GW_PORT, NO_DC, DC_API_PORT, CRED,
# CRED_PORT, PERSON, DESK, HARNESS, HARNESS_ARGV, HARNESS_ARGV_DEFAULT,
# HARNESS_LAUNCH, LOCAL_MODEL, SELECTOR_UID, AUTHORITY_MANIFEST,
# AUTHORITY_ANCHORS, APPROVERS, DESK_USERS, REGISTRY_HOP and EXTRA_ENV, and its
# uid_of, gid_of, NODE and STACK.

# The gateway's channel with --harness vm: the sandbox helper (gas-sandbox,
# group gas-channel-socket) connects to http.sock there; private/ (0700, the
# gateway's) holds axis-channel's mint socket, cookie and lease sockets. A
# systemd RuntimeDirectory of the gateway's unit.
CHANNEL_DIR=/run/gas-channel

# The line gateway_env writes before the --env settings. A re-run keeps every
# setting below it, and every line whose key the installer never writes.
KEPT_MARK="# Kept across re-runs: the --env settings, and lines added below this one."

# $1: an env file; $2: a key. Its value as systemd reads it (the last line).
env_last(){ sed -n "s/^[[:blank:]]*$2[[:blank:]]*=[[:blank:]]*//p" "$1" 2>/dev/null | tail -1; }

# The installer writes one assignment per line. Reject ambiguous CLI keys
# before checking which settings the operator is allowed to set.
env_assignment_ok(){
  [[ "$1" =~ ^[A-Za-z_][A-Za-z0-9_]*= && "$1" != *$'\n'* && "$1" != *$'\r'* ]]
}

# A --env setting the broker enforces from its own environment: it goes to
# broker.env as well as gateway.env, or the broker would keep its default.
broker_owned(){
  case "${1%%=*}" in
    GAS_DELEGATE_DEPTH|GAS_DELEGATE_MAX_CHILDREN|GAS_DELEGATE_MAX_LIVE) return 0 ;;
    AXIS_LEASE_TTL_SEC|AXIS_POLICY|AXIS_POLICY_DIR|ADMISSION_RULES|BROKER_RECEIPT_TTL_S|LEDGER_*) return 0 ;;
    *) return 1 ;;
  esac
}

# --profile chooses GAS_PROFILE. A later --env line would override it, and
# productionGuard would then treat the file as non-production and skip every
# check. The installer refuses --env GAS_PROFILE=... for the same reason.
# --harness chooses HARNESS_IN_VM, and with it whether HARNESS_ARGV and its
# launch record (GAS_HARNESS_LAUNCH) are read and where the helper finds the
# gateway's channel; --harness-argv whether it runs on a terminal (HARNESS_TTY).
# --authority-manifest and --authority-anchors choose what the catalog and
# policies are trusted as; --attest-key and --attest-handle the broker's
# attestation key, which the installed broker always uses.
reserved_env(){
  case "${1%%=*}" in
    GAS_EXPERIMENTAL_AXIS_MODE) return 0 ;;
    GAS_PROFILE|HARNESS_IN_VM|HARNESS_ARGV|HARNESS_TTY|GAS_HARNESS_LAUNCH|GAS_AUTHORITY_MANIFEST|GAS_AUTHORITY_ANCHORS) return 0 ;;
    GAS_ATTEST|GAS_ATTEST_*) return 0 ;;
    GATEWAY_CHANNEL|GATEWAY_CHANNEL_GID|AXIS_CHANNEL_DIR|AXIS_CHANNEL_HTTP_SOCK) return 0 ;;
    *) return 1 ;;
  esac
}

# Settings GAS no longer reads (shared/gas_profile.js): the gateway refuses to
# start while one is set. Tests keep this list in sync with startup validation.
REMOVED_ENV_KEYS=(LEMON_CLASSIFY AXIS_TASK AXIS_SELECTOR AXIS_SUBAGENT_TASK LAYA AXIS_SELECTOR_CROSSCHECK)
removed_env(){
  case " ${REMOVED_ENV_KEYS[*]} " in
    *" ${1%%=*} "*) return 0 ;;
    *) return 1 ;;
  esac
}

# A setting GAS reads under another name (shared/gas_profile.js
# RENAMED_SETTINGS): prints the new name. The gateway refuses the old one.
renamed_env(){
  case "${1%%=*}" in
    LEMON_CLASSIFY_MODE) echo GAS_SELECTOR ;;
    *) return 1 ;;
  esac
}

removed_env_notice(){
  case "${1%%=*}" in
    LAYA) echo "removed from GAS; set GAS_SELECTOR=laya to select LAYA" ;;
    AXIS_SELECTOR) echo "removed from GAS; use GAS_SELECTOR to choose the classifier" ;;
    AXIS_SELECTOR_CROSSCHECK) echo "removed from GAS; the llm selector no longer cross-checks its pick" ;;
    *) echo "removed from GAS; each user turn is classified" ;;
  esac
}

# The signed authority manifest (shared/authority_manifest.js), the same for the
# broker and the gateway: both trust the catalog and the policies only as it
# names them.
authority_env(){
  [ -z "${AUTHORITY_MANIFEST:-}" ] && return 0
  echo "GAS_AUTHORITY_MANIFEST=$AUTHORITY_MANIFEST"
  echo "GAS_AUTHORITY_ANCHORS=$AUTHORITY_ANCHORS"
}

# Why --harness-argv $1 cannot be written to gateway.env, or nothing. It goes
# there single-quoted (HARNESS_ARGV='...'): systemd reads a double quote
# anywhere in a value as quoting, and the JSON has them. A single quote would
# end the value and a newline the line. The gateway's start-up check, which the
# installer asks next, says whether it is a JSON array of strings.
harness_argv_refusal(){
  case "$1" in
    *"'"*) echo "--harness-argv: no single quotes (write one inside a JSON string as \\u0027)" ;;
    *$'\n'*|*$'\r'*) echo "--harness-argv: one line, no newlines" ;;
  esac
}

# What a --harness vm install starts when neither --harness-argv nor the last
# install names a harness: Claude Code's own interface from the harness drive,
# on a terminal the desk user attaches to (gas claude), with GAS's tool lists
# (scripts/tool_gating.env.sh, under the --env settings that change them) in
# its default permission mode. The one place the default is chosen. gateway.env
# marks it, so a re-run writes the default of then rather than keeping this one.
HARNESS_ARGV_DEFAULT_MARK="# HARNESS_ARGV: the installer default"
# Two lines: the default's argv, then the launch record axis_guest_claude_tty_argv
# exports with it (GAS_HARNESS_LAUNCH, empty when the launch opens nothing),
# which the gateway writes on axis.session_start. The installer's own
# environment chooses neither: the tool lists and the system prompt follow the
# --env settings the gateway reads, install_packages follows REGISTRY_HOP (the
# GAS_REGISTRY_HOP gateway.env gets, on or off), and project memory, a skill
# set and the developer's skills stay off. The plan runs in an empty directory,
# so the record pins no work of the installer's. A launch with GAS's prompt,
# the default, has a record even when it opens no tool. gateway.env
# holds both single-quoted, and GAS's prompt in the argv has apostrophes: each
# goes in as \u0027, the same JSON once parsed.
default_harness(){ # STACK
  (
    unset AXIS_ALLOWED_TOOLS AXIS_DISALLOWED_TOOLS GAS_HARNESS_LAUNCH GAS_REGISTRY_HOP \
      GAS_SKILLS GAS_SKILLS_DIR GAS_SKILLS_DIGEST GAS_SYSTEM_PROMPT_FILE GAS_DEVELOPER_SKILLS
    # tool_gating.env.sh runs `node`, and sudo's PATH has none or another one;
    # NODE may also be named otherwise (node22).
    # shellcheck disable=SC2329 # tool_gating.env.sh calls it
    [ -z "${NODE:-}" ] || node(){ "$NODE" "$@"; }
    # shellcheck disable=SC2034 # tool_gating.env.sh reads them
    GAS_DELEGATE="$(extra_env_value GAS_DELEGATE)"
    # shellcheck disable=SC2034
    GAS_SERVICE_PORTS="$(extra_env_value GAS_SERVICE_PORTS)"
    # shellcheck disable=SC2034
    GAS_FILE_TOOLS="$(extra_env_value GAS_FILE_TOOLS)"
    # shellcheck disable=SC2034
    GAS_TURN_STAGING="$(extra_env_value GAS_TURN_STAGING)"
    GAS_HARNESS_TOOLS="$(extra_env_value GAS_HARNESS_TOOLS)"
    GAS_HARNESS_PROMPT="$(extra_env_value GAS_HARNESS_PROMPT)"
    GAS_PROJECT_MEMORY=off
    GAS_REGISTRY_HOP="${REGISTRY_HOP:-off}"
    export GAS_HARNESS_TOOLS GAS_HARNESS_PROMPT GAS_PROJECT_MEMORY GAS_REGISTRY_HOP
    WORKDIR="$(mktemp -d)" || exit 1
    export WORKDIR
    sq="'" esc='\u0027' rc=0
    # shellcheck source=../../scripts/tool_gating.env.sh
    . "$1/scripts/tool_gating.env.sh" \
      && axis_guest_claude_tty_argv default >/dev/null \
      && launch="${GAS_HARNESS_LAUNCH:-}" \
      && printf '%s\n%s' "${HARNESS_ARGV//"$sq"/"$esc"}" "${launch//"$sq"/"$esc"}" \
      || rc=$?
    rm -rf "$WORKDIR"
    exit "$rc"
  )
}
default_harness_argv(){ # STACK
  local out
  out="$(default_harness "$1")" || return 1
  printf '%s' "${out%%$'\n'*}"
}

# Whether the harness $1 (HARNESS_ARGV's JSON) runs on a terminal: every one
# but a -p run, which the gateway refuses to start on one.
harness_on_terminal(){
  case "$1" in
    *'"-p"'* | *'"--print"'*) return 1 ;;
    *) return 0 ;;
  esac
}

# Sets HARNESS_ARGV, HARNESS_LAUNCH (its launch record, when known) and
# HARNESS_ARGV_DEFAULT (1 for the default) for --harness vm: --harness-argv if
# given, else the one the last install's gateway.env ($2) wrote, with its
# record, unless that was the default, else the default. $1: the stack.
choose_harness_argv(){ # STACK GATEWAY_ENV
  local out
  HARNESS_ARGV_DEFAULT=0
  HARNESS_LAUNCH=""
  if [ -z "${HARNESS_ARGV:-}" ] && [ -r "$2" ] && ! grep -qxF "$HARNESS_ARGV_DEFAULT_MARK" "$2"; then
    # Keep the installer's single-quoted JSON even with hand-edited whitespace.
    HARNESS_ARGV="$(sed -n "s/^[[:blank:]]*HARNESS_ARGV[[:blank:]]*=[[:blank:]]*'\([^']*\)'[[:space:]]*\$/\1/p" "$2" | tail -1)"
    HARNESS_LAUNCH="$(sed -n "s/^[[:blank:]]*GAS_HARNESS_LAUNCH[[:blank:]]*=[[:blank:]]*'\([^']*\)'[[:space:]]*\$/\1/p" "$2" | tail -1)"
  fi
  if [ -z "${HARNESS_ARGV:-}" ]; then
    out="$(default_harness "$1")" || return 1
    HARNESS_ARGV="${out%%$'\n'*}"
    # $(...) drops the newline before an empty record.
    HARNESS_LAUNCH=""
    case "$out" in *$'\n'*) HARNESS_LAUNCH="${out#*$'\n'}" ;; esac
    [ -n "$HARNESS_ARGV" ] || return 1
    HARNESS_ARGV_DEFAULT=1
  fi
}

# Whether $1 can go into gateway.env as a model id: one line of letters,
# digits and ._:/@+-. The installer may take it from Lemonade's health answer,
# which anyone on the port can give, and a newline there would add a setting
# of its own.
model_id_ok(){
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$ ]]
}

# The value the last --env $1=... gives, or nothing. Trim blank padding
# outside the value, as systemd does; keep the contents within quotes.
extra_env_value(){
  local kv v=""
  for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
    if [ "${kv%%=*}" = "$1" ]; then v="${kv#*=}"; fi
  done
  v="${v#"${v%%[![:blank:]]*}"}"
  printf '%s' "${v%"${v##*[![:blank:]]}"}"
}

# Whether some --env sets $1, even to nothing.
extra_env_given(){
  local kv
  for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
    [ "${kv%%=*}" != "$1" ] || return 0
  done
  return 1
}

# Why the --env settings cannot go together, or nothing. GAS_HARNESS_TOOLS=
# planning hands Claude Code's permission prompts to the gateway's permission
# tool (--permission-prompt-tool), which the gateway serves only with planning
# on (GAS_PLANNING or GAS_PLAN_FIRST). A kept line may have its value in quotes,
# which systemd and the gateway take off.
extra_env_is(){ # NAME VALUE
  local v
  v="$(extra_env_value "$1")"
  [ "$v" = "$2" ] || [ "$v" = "'$2'" ] || [ "$v" = "\"$2\"" ]
}

# The launcher's developerSkillsConfig trims the value and defaults empty to
# off. Saved EnvironmentFile values may also have one pair of outer quotes.
developer_skills_mode(){
  local v
  v="$(extra_env_value GAS_DEVELOPER_SKILLS)"
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  case "$v" in \'*\'|\"*\") v="${v:1:-1}" ;; esac
  v="${v#"${v%%[![:space:]]*}"}"
  v="${v%"${v##*[![:space:]]}"}"
  printf '%s' "${v:-off}"
}

extra_env_refusal(){
  if extra_env_is GAS_HARNESS_TOOLS planning \
    && ! extra_env_is GAS_PLANNING on && ! extra_env_is GAS_PLAN_FIRST on; then
    echo "--env GAS_HARNESS_TOOLS=planning needs --env GAS_PLANNING=on or GAS_PLAN_FIRST=on: without either the gateway does not serve the permission tool the harness asks"
  fi
  local mode
  mode="$(developer_skills_mode)"
  case "$mode" in
    on|off) ;;
    *) echo "--env GAS_DEVELOPER_SKILLS is on or off, not $mode" ;;
  esac
}

# The session microVM helper's backend line for --env GAS_DEVELOPER_SKILLS=on,
# or nothing: with it the helper packs the developer's set the gateway sends
# under /skills/.developer (shared/developer_skills.js); without it the gateway
# refuses that set (session_vm_has_no_developer_skills).
helper_developer_skills_json(){
  if [ "$(developer_skills_mode)" = on ]; then
    printf '\n    "developer_skills": true,'
  fi
}

# The broker runs the production profile whatever --profile says: it is the
# ledger's writer, and the installer always gives it the TPM key and a witness.
# $1: the catalog the gateway pins (empty for none): the broker mints from
# this file, stamps each lease with the digest of the row it grants, and
# revokes the leases a later edit no longer fits (shared/authority_epoch.js).
broker_env(){
  local catalog="${1:-}" kv
  echo "# Written by install_service_accounts.sh; re-run it (with --env KEY=VALUE) to change this."
  echo "GAS_LAYOUT=system"
  echo "GAS_PROFILE=production"
  echo "BROKER_AUDIT_DB=$BROKER/audit.db"
  echo "BROKER_GATEWAY_SOCKET=/run/gas-broker/gateway.sock"
  echo "BROKER_HELPER_SOCKET=/run/gas-broker/helper.sock"
  echo "BROKER_PROXY_SOCKET=/run/gas-broker/proxy.sock"
  echo "BROKER_APPROVER_SOCKET=/run/gas-broker/approver.sock"
  echo "BROKER_GATEWAY_GID=$(gid_of gas-broker-gateway)"
  echo "BROKER_HELPER_GID=$(gid_of gas-broker-helper)"
  echo "BROKER_PROXY_GID=$(gid_of gas-broker-proxy)"
  echo "BROKER_APPROVER_GID=$(gid_of gas-broker-approver)"
  echo "GATEWAY_UID=$(uid_of gas)"
  # The gateway's policies (run_unified.sh's defaults), or receipts will not match.
  echo "AXIS_POLICY_DIR=$OPT/stack/platforms/halo"
  echo "AXIS_POLICY=$OPT/stack/platforms/halo/axis-policy-readonly.yaml"
  [ -z "$catalog" ] || echo "AXIS_CATALOG=$catalog"
  authority_env
  echo "LEDGER_SIGNER=tpm"
  echo "LEDGER_TPM_HANDLE=$TPM_HANDLE"
  echo "LEDGER_TPM_AUTH_FILE=$ETC/ledger-key.auth"
  echo "LEDGER_TPM_PUBKEY_FILE=$ETC/ledger-key.pub.pem"
  echo "LEDGER_WITNESS_URL=$WITNESS_URL"
  echo "LEDGER_WITNESS_PUBKEY_FILE=$ETC/witness-key.pub.pem"
  echo "LEDGER_SNAPSHOT_DIR=$AUDIT"
  # What the witness cosigns is attested: the broker measures itself into PCR 15 and quotes it (broker/attestation.js).
  echo "GAS_ATTEST=tpm"
  echo "GAS_ATTEST_AK_HANDLE=${ATTEST_HANDLE:-0x81010022}"
  echo "GAS_ATTEST_AK_PUB_FILE=$ETC/attest-ak.pub"
  for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
    reserved_env "$kv" && continue
    if broker_owned "$kv"; then echo "$kv"; fi
  done
}

# $1: the catalog the gateway pins (empty for none); $2: DefenseClaw's token
# file; $3: the outside MCP server list (empty for none).
gateway_env(){
  local catalog="$1" token="$2" servers="${3:-}" kv developer_skills_set=0
  echo "# Written by install_service_accounts.sh; re-run it (with --env KEY=VALUE) to change this."
  echo "GAS_LAYOUT=system"
  [ "$PROFILE" = dev ] || echo "GAS_PROFILE=production"
  authority_env
  echo "AXIS_USER=$DESK_USER"
  echo "GATEWAY_SESSION_DOOR=/run/gas-session/door.sock"
  echo "GATEWAY_SESSION_DOOR_GID=$(gid_of gas-session)"
  echo "GAS_PEERCRED_BIN=$OPT/bin/gas-peercred"
  # Read on every start, so --add-desk-user changes who may start without a restart.
  echo "GATEWAY_DESK_USERS_FILE=$ETC/desk-users"
  # Only places the wallet and state tree: the ledger is the broker's.
  echo "AUDIT_DB=$VAR/audit.db"
  echo "GAS_BROKER_SOCKET=/run/gas-broker/gateway.sock"
  echo "GATEWAY_BIND=127.0.0.1"
  echo "GATEWAY_PORT=$GW_PORT"
  echo "SANDBOX_SOCKET=/run/gas-sandbox/helper.sock"
  echo "SANDBOX_TREE_BIN=$OPT/bin/sandbox-helper"
  echo "SANDBOX_PROFILE=high_assurance"
  case "$HARNESS" in
    # Claude Code runs on the host, its tools in the session microVM.
    host) echo "HARNESS_IN_VM=0" ;;
    # The session microVM starts HARNESS_ARGV; the gateway serves only its
    # channel socket, where the helper splices the guest's HTTP.
    vm)
      echo "HARNESS_IN_VM=1"
      echo "GATEWAY_CHANNEL=1"
      echo "AXIS_CHANNEL_DIR=$CHANNEL_DIR/private"
      echo "AXIS_CHANNEL_HTTP_SOCK=$CHANNEL_DIR/http.sock"
      echo "GATEWAY_CHANNEL_GID=$(gid_of gas-channel-socket)"
      echo "AXIS_CHANNEL_BIN=$OPT/bin/axis-channel"
      echo "AXIS_CHANNEL_PRELOAD=$OPT/bin/libaxis_channel.so"
      if [ -n "${HARNESS_ARGV:-}" ]; then
        [ "${HARNESS_ARGV_DEFAULT:-0}" = 0 ] || echo "$HARNESS_ARGV_DEFAULT_MARK"
        echo "HARNESS_ARGV='$HARNESS_ARGV'"
        case "${HARNESS_LAUNCH:-}" in
          "" | *"'"* | *$'\n'* | *$'\r'*) ;;
          *) echo "GAS_HARNESS_LAUNCH='$HARNESS_LAUNCH'" ;;
        esac
        # A person types to it, so a call to a tool the gateway did not offer
        # stops the session's model calls; an --env line below cannot loosen
        # that, as the gateway refuses to start it.
        if harness_on_terminal "$HARNESS_ARGV"; then
          echo "HARNESS_TTY=1"
          echo "GAS_UNGOVERNED_TOOLS=refuse"
        fi
      fi
      ;;
  esac
  if [ "$NO_DC" = 0 ]; then
    echo "DEFENSECLAW_URL=http://127.0.0.1:$DC_API_PORT"
    echo "DEFENSECLAW_TOKEN_FILE=$token"
    [ "$PROFILE" = dev ] || echo "DEFENSECLAW_CONSULT=enforce"
  else
    echo "GAS_POLICY_ENGINES=amd"
  fi
  [ "${#APPROVERS[@]}" -eq 0 ] || echo "APPROVER_GATEWAY_SOCKET=/run/gas-approver/gateway.sock"
  [ -z "$catalog" ] || echo "AXIS_CATALOG=$catalog"
  # The registry hop as the installer resolved it for this catalog: the default
  # harness above lists install_packages by the same value.
  [ -z "${REGISTRY_HOP:-}" ] || echo "GAS_REGISTRY_HOP=$REGISTRY_HOP"
  [ -z "$servers" ] || echo "GAS_MCP_SERVERS=$servers"
  # The git hop is the App's; the ticket socket also hands out people's tokens
  # and their desk servers' header values.
  [ "$CRED" = 0 ] || echo "GATEWAY_CREDENTIAL_PROXY=http://127.0.0.1:$CRED_PORT"
  if [ "$CRED" = 1 ] || [ "${PERSON:-0}" = 1 ] || [ "${DESK:-0}" = 1 ]; then
    echo "GATEWAY_CREDENTIAL_TICKET_SOCK=/run/gas-cred/ticket.sock"
  fi
  if [ "${PERSON:-0}" = 1 ] || [ "${DESK:-0}" = 1 ]; then echo "GAS_SIGNIN_SOCK=/run/gas-cred/signin.sock"; fi
  # Claude Code asks for claude-*, and Lemonade answers 404 for a model it does
  # not serve: the gateway sends its local calls as LOCAL_MODEL, in Lemonade's
  # OpenAI form. --env LEMON_TRANSLATE_LOCAL=0 for an Anthropic-native
  # LEMON_UPSTREAM, --env LEMON_MODEL for another model; a later line wins.
  echo "LEMON_TRANSLATE_LOCAL=1"
  if [ -n "${LOCAL_MODEL:-}" ] && model_id_ok "$LOCAL_MODEL"; then echo "LEMON_MODEL=$LOCAL_MODEL"; fi
  [ -z "${SELECTOR_UID:-}" ] || echo "AXIS_SELECTOR_UID=$SELECTOR_UID"
  echo "$KEPT_MARK"
  for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
    reserved_env "$kv" && continue
    if [ "${kv%%=*}" = GAS_DEVELOPER_SKILLS ]; then
      developer_skills_set=1
      continue
    fi
    echo "$kv"
  done
  if [ "$developer_skills_set" = 1 ]; then
    echo "GAS_DEVELOPER_SKILLS=$(developer_skills_mode)"
  fi
}

# Every key gateway_env writes itself, in any configuration.
installer_keys(){
  (
    # shellcheck disable=SC2034 # gateway_env reads them
    EXTRA_ENV=() APPROVERS=(approver) CRED=1 PERSON=1 DESK=1 PROFILE=production HARNESS=host LOCAL_MODEL=model SELECTOR_UID=0 REGISTRY_HOP=off
    AUTHORITY_MANIFEST=manifest AUTHORITY_ANCHORS=anchors
    for NO_DC in 0 1; do gateway_env catalog token servers; done
    HARNESS=vm HARNESS_ARGV='["claude"]' HARNESS_LAUNCH='{}' NO_DC=0
    gateway_env catalog token servers
  ) | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | sort -u
}

# $1: the gateway.env an earlier install wrote. The settings a re-run keeps,
# one KEY=VALUE per key with its last value, as systemd reads it: every line
# below KEPT_MARK, and every line whose key the installer does not write. A
# file from before KEPT_MARK has its --env lines after the installer's own, so
# there a key written twice keeps its last line, and a GAS_MCP_SERVERS other
# than $ETC/mcp-servers.json was an --env line too.
kept_env(){
  [ -r "$1" ] || return 0
  awk -v mark="$KEPT_MARK" -v owned="$(installer_keys | tr '\n' ' ')" -v servers="$ETC/mcp-servers.json" '
    BEGIN { n = split(owned, o, " "); for (i = 1; i <= n; i++) own[o[i]] = 1 }
    $0 == mark { below = 1; marked = 1; next }
    /^[[:blank:]]*[A-Za-z_][A-Za-z0-9_]*[[:blank:]]*=/ {
      eq = index($0, "=")
      k = substr($0, 1, eq - 1)
      sub(/^[[:blank:]]+/, "", k); sub(/[[:blank:]]+$/, "", k)
      if (!(k in seen)) keys[++count] = k
      seen[k]++; last[k] = k substr($0, eq)
      if (below) mine[k] = 1
    }
    END {
      for (i = 1; i <= count; i++) {
        k = keys[i]
        if (!(k in own) || (k in mine) \
            || (!marked && seen[k] > 1) \
            || (!marked && k == "GAS_MCP_SERVERS" && last[k] != k "=" servers)) print last[k]
      }
    }' "$1"
}

# The model Lemonade at $1 has loaded, from its /api/v1/health, or nothing,
# also for an answer that is not a model id (model_id_ok).
lemonade_loaded_model(){
  local model
  model="$(curl -sf -m 3 "$1/api/v1/health" 2>/dev/null \
    | "$NODE" -e 'let s="";process.stdin.on("data",(d)=>(s+=d)).on("end",()=>{try{process.stdout.write(String(JSON.parse(s).model_loaded||""))}catch{}})' 2>/dev/null)" \
    || true
  if model_id_ok "$model"; then printf '%s' "$model"; fi
}

# Read these single-line settings the same way after an upgrade keeps their
# quotes in EXTRA_ENV. Mode and uid callers also ignore padding inside quotes.
selector_env_value(){
  local v
  v="$(extra_env_value "$1")"
  case "$v" in \'*\'|\"*\") v="${v:1:${#v}-2}" ;; esac
  if [ "${2:-}" = trim ]; then
    v="${v#"${v%%[![:space:]]*}"}"
    v="${v%"${v##*[![:space:]]}"}"
  fi
  printf '%s' "$v"
}

# The HTTP port the gateway's LLM selector asks, as llmSelectorConfig reads it:
# --env AXIS_SELECTOR_URL, else LEMONADE_BASE_URL, else 127.0.0.1:LEMONADE_PORT.
selector_port(){
  local url port
  url="$(selector_env_value AXIS_SELECTOR_URL)"
  url="${url:-$(selector_env_value LEMONADE_BASE_URL)}"
  port="$(selector_env_value LEMONADE_PORT)"
  "$NODE" -e '
    const [url, port] = process.argv.slice(1);
    const u = new URL(url || `http://127.0.0.1:${(port || "13305").trim()}`);
    if (u.protocol !== "http:") process.exit(1);
    console.log(u.port || 80);' "$url" "$port" 2>/dev/null
}

# Whether the gateway asks the LLM selector: --env GAS_SELECTOR=llm, or
# none under the production profile, whose default it is (turn_classify.js).
selector_is_llm(){
  local mode
  mode="$(selector_env_value GAS_SELECTOR trim)"
  [ "$mode" = llm ] || { [ -z "$mode" ] && [ "$PROFILE" = production ]; }
}

# The uids listening on TCP port $1, one per line, as the gateway reads them
# (shared/selector_owner.js, from /proc/net/tcp and tcp6): ss prints no uid
# for root's sockets. Fails when the tables cannot be read.
listener_uids(){
  "$NODE" --input-type=module -e '
    const [mod, port] = process.argv.slice(1);
    const { pathToFileURL } = await import("node:url");
    const { listenerUids } = await import(pathToFileURL(mod).href);
    for (const uid of [...listenerUids(Number(port))].sort((a, b) => a - b)) console.log(uid);' \
    "$STACK/shared/selector_owner.js" "$1"
}

# Why the gateway must not take the selector's answers from uid $1, or nothing:
# a uid with no account, one of GAS's own accounts or a desk user, whose
# processes include the agent's and the developer's, or any login account
# (UID_MIN and up).
selector_uid_refusal(){
  local uid="$1" name min u
  [[ "$uid" =~ ^[0-9]+$ ]] || { echo "AXIS_SELECTOR_UID=$uid, which is not a uid"; return 0; }
  name="$({ getent passwd "$uid" || true; } | cut -d: -f1)"
  [ -n "$name" ] || { echo "uid $uid, which has no account"; return 0; }
  case "$name" in gas|gas-*) echo "uid $uid ($name), one of GAS's own accounts"; return 0 ;; esac
  for u in ${DESK_USERS[@]+"${DESK_USERS[@]}"}; do
    [ "$name" != "$u" ] || { echo "uid $uid ($name), a desk user"; return 0; }
  done
  min="$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null)"
  [ "$uid" -lt "${min:-1000}" ] || echo "uid $uid ($name), a login account"
}

# The credential proxy's settings (gas-cred, scripts/credential_proxy_server.mjs):
# the App's key and catalog with an App (CRED=1), people's sign-in with a
# person server in the list (PERSON=1), and desk users' header values for their
# own MCP servers with --desk-secrets on (DESK=1).
cred_env(){
  echo "GAS_LAYOUT=system"
  echo "GATEWAY_UID=$(uid_of gas)"
  echo "CREDENTIAL_TICKET_SOCK=/run/gas-cred/ticket.sock"
  echo "CREDENTIAL_TICKET_GID=$(gid_of gas-ticket-socket)"
  echo "GAS_BROKER_PROXY_SOCKET=/run/gas-broker/proxy.sock"
  echo "GAS_BROKER_UID=$(uid_of gas-broker)"
  if [ "$CRED" = 1 ]; then
    echo "GITHUB_APP_PRIVATE_KEY_FILE=$ETC/github-app.pem"
    echo "CATALOG_PATH=$ETC/catalog.json"
  fi
  [ "${PERSON:-0}" = 0 ] || echo "GAS_MCP_SERVERS=$ETC/mcp-servers.json"
  [ "${DESK:-0}" = 0 ] || echo "CREDENTIAL_DESK_SECRETS=on"
  if [ "${PERSON:-0}" = 1 ] || [ "${DESK:-0}" = 1 ]; then
    echo "CREDENTIAL_PERSON_STORE=/var/lib/gas-cred/person-tokens.json"
    echo "CREDENTIAL_SIGNIN_SOCK=/run/gas-cred/signin.sock"
    echo "CREDENTIAL_SIGNIN_GID=$(gid_of gas-signin)"
    echo "GAS_PEERCRED_BIN=$OPT/bin/gas-peercred"
  fi
}

# Prints gas-approver when the approver unit $1 serves its requester socket to
# the group whose gid is $2, the two lines install_approver.sh writes; then
# gas-approver belongs in that group. Anything else prints nothing.
approver_requester_member(){ # UNIT GID
  [ -n "$2" ] \
    && grep -qx "Environment=APPROVER_REQUESTER_SOCKET=/run/gas-approver/requester.sock" "$1" 2>/dev/null \
    && grep -qx "Environment=APPROVER_REQUESTER_GID=$2" "$1" 2>/dev/null \
    && echo gas-approver
  return 0
}

# Names in a desk-users file: one account per line, # comments and blank lines
# ignored. A missing file prints nothing. A symlink, or a line that is not one
# account name, fails. The session door accepts the same names.
desk_users_in(){
  [ -e "$1" ] || return 0
  if [ -L "$1" ]; then echo "desk-users file $1 is a symlink" >&2; return 1; fi
  awk '
    /^[[:space:]]*(#|$)/ { next }
    {
      gsub(/^[[:space:]]+|[[:space:]]+$/, "")
      if ($0 !~ /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/) {
        print "not a desk user name: " $0 > "/dev/stderr"
        bad = 1
        next
      }
      if (!seen[$0]++) print
    }
    END { exit bad ? 1 : 0 }
  ' "$1"
}

# $1 is the file; the other arguments are the account names, in order. The
# gateway reads it on every start (GATEWAY_DESK_USERS_FILE).
write_desk_users(){
  local dest="$1" tmp name; shift
  if [ -L "$dest" ]; then echo "desk-users file $dest is a symlink" >&2; return 1; fi
  tmp="${dest}.new.$$"
  echo "# Desk users who may start a session at this gateway. One account per line." > "$tmp"
  for name in "$@"; do
    if ! [[ "$name" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]]; then
      echo "not a desk user name: $name" >&2
      rm -f "$tmp"
      return 1
    fi
    printf '%s\n' "$name" >> "$tmp"
  done
  chmod 0644 "$tmp"
  mv -f "$tmp" "$dest"
}
