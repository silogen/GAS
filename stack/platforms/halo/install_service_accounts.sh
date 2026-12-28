#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# install_service_accounts.sh — run GAS as protected system services (needs sudo).
# This is GAS_LAYOUT=system (shared/gas_layout.js): nothing running as the desk
# user can change GAS code, policies, keys or the ledger. Root still can; the
# witness (stack/witness/README.md) is what catches that.
#
#   sudo NODE="$(command -v node)" bash stack/platforms/halo/install_service_accounts.sh \
#     --desk-user <user> [--desk-user <user>]... --ledger-key <dir> --witness-url <url> --witness-pubkey <file> \
#     --attest-key <dir> --authority-manifest <manifest.json> --authority-anchors <anchors.json> \
#     [--tpm-handle 0x81010021] [--attest-handle 0x81010022] [--microvm <dir>] [--helper <sandbox-helper>] \
#     [--defenseclaw <halo-toolchain dir> | --no-defenseclaw] [--approver <user>]... \
#     [--self-approve off|ExecuteLocal|WriteCapable|catalog] \
#     [--port 13400] [--defenseclaw-port 18970] [--promote <old AUDIT_DB>] [--env KEY=VALUE]... \
#     [--github-app-id <id> --github-app-installation <id> --github-app-key <pem>] \
#     [--catalog interactive|production|<catalog.json>] [--cred-port 13410] [--mcp-servers <servers.json>] \
#     [--desk-secrets on|off] \
#     [--publish-repo <owner/name> --publish-repository-id <id> --publish-ref <branch>] \
#     [--profile production|dev] [--harness vm|host] [--harness-argv '<JSON array>'] \
#     [--unset KEY]... [--fresh | --upgrade] [--dry-run]
#   sudo NODE="$(command -v node)" bash stack/platforms/halo/install_service_accounts.sh --upgrade [--dry-run]
#   sudo bash stack/platforms/halo/install_service_accounts.sh --add-desk-user <user> [--add-desk-user <user>]... [--dry-run]
#   sudo bash stack/platforms/halo/install_service_accounts.sh --uninstall
#
# Run it from a checkout you trust, after `npm ci` and the microVM build: it
# copies this stack. It says first whether it installs fresh or upgrades an
# install (an /etc/gas/gateway.env and a gas-gateway unit), and prints its
# plan before it changes anything; --fresh and --upgrade refuse the other
# case, and --dry-run stops after the plan.
#
# An upgrade keeps the install: the ledger, the tokens, the GitHub App, the
# catalog and the server list, and the settings. A flag it is not given keeps
# its installed value (the desk user, the ledger key and the witness, the TPM
# handle, the ports, the profile, DefenseClaw or not, the approvers and
# --self-approve, the most a developer may approve for their own session), so
# `--upgrade` alone installs this checkout over it, whoever runs it. The
# microVM artifacts and DefenseClaw come from --microvm and --defenseclaw, or
# else the desk user's ~/halo-toolchain, the operator's (the sudo caller's),
# and on an upgrade the copies in /opt/gas, in that order. In both cases a re-run
# keeps every setting in gateway.env that it does not write itself: earlier
# --env lines and lines added by hand (FRONTIER_* and the like). A new
# --env KEY=VALUE replaces one, --unset KEY drops one, and the old file stays
# as gateway.env.previous. The plan names each kept setting, not its value.
#
# --desk-user may be repeated. Every account is a desk user of this one
# gateway, and on an upgrade a --desk-user adds to the accounts already
# installed rather than replacing them. Another account later, without a
# re-install and without restarting the gateway:
#   sudo bash stack/platforms/halo/install_service_accounts.sh --add-desk-user <user>
# It puts the account in the session door's group, the audit snapshots'
# group and, when it exists, sign-in's, and appends it to
# /etc/gas/desk-users, which the running gateway reads on the next start. The
# account logs in again first, so the new group applies. One gateway is still
# one session: while another desk user's session is live, a start is refused.
#
# --port is the gateway's loopback port,
# --defenseclaw-port DefenseClaw's API (its guardrail proxy takes the next
# port), --cred-port the credential proxy's git hop; all must be free. A
# service that does not get ready fails the install, DefenseClaw included:
# gas-policy must answer /health (as start_defenseclaw.sh waits) before the
# gateway starts. The others are still started, and the install ends with
# every unit's state; the gateway is not started without what it requires.
#
# The gateway runs GAS_PROFILE=production, as the broker does: before anything
# changes the installer asks the gateway's production check about the settings
# it would write, and refuses with what it names. Production needs DefenseClaw
# (so not --no-defenseclaw), --env AXIS_SELECTOR_MODEL=<the selector model>,
# and the uid serving the selector's port: the one listening there now (start
# Lemonade first), or --env AXIS_SELECTOR_UID=<uid>; never a uid with no
# account, a GAS account, desk user or login account. --profile dev checks it
# only with --env GAS_SELECTOR=llm. A --catalog is pinned when it is
# installed. --profile dev runs the
# gateway with the development defaults instead, for a test install; the
# broker stays production. A fresh install without --profile, at a terminal,
# asks which. --env goes to gateway.env, and a setting the broker
# enforces (GAS_DELEGATE_*, AXIS_LEASE_TTL_SEC, AXIS_POLICY*, BROKER_RECEIPT_TTL_S,
# LEDGER_*) to broker.env as well (service_env.sh). --env cannot set
# GAS_PROFILE: only --profile does, or a later line would turn the production
# check off.
#
# Claude Code asks for claude-* models, and Lemonade serves only its own, so the
# gateway sends its local model calls (every call, with the router off and no
# frontier forced) to Lemonade as one Lemonade model: --env LEMON_MODEL, else
# --env AXIS_SELECTOR_MODEL, else the model Lemonade (--env LEMON_UPSTREAM,
# default http://127.0.0.1:13305) has loaded when the installer runs. --env
# LEMON_TRANSLATE_LOCAL=0 forwards them as the harness names them instead.
#
# --harness says where the harness runs. vm, the default, has the session
# microVM start it as uid 10000 when --desk-user starts the session: the
# command --harness-argv names, a JSON array of strings (scripts/tool_gating.env.sh
# axis_guest_claude_argv prints Claude's), from the Claude harness tree
# install_microvm.sh packs beside the microVM artifacts (--microvm). Without
# --harness-argv it is Claude Code's own interface with GAS's tool lists
# (default_harness in service_env.sh), on a terminal --desk-user attaches to
# with `gas claude`, and its launch record (GAS_HARNESS_LAUNCH) goes into
# gateway.env with it. Every harness but a -p run starts on a terminal
# (HARNESS_TTY=1, with GAS_UNGOVERNED_TOOLS=refuse). The gateway
# then binds no TCP port: it serves /run/gas-channel/http.sock, which only gas
# and gas-sandbox (group gas-channel-socket) can reach, and the helper splices
# the guest's HTTP to it. host runs Claude Code on this machine as --desk-user,
# its tool calls in the session microVM (HARNESS_IN_VM=0). A re-run without
# --harness keeps host if the last install wrote it, and without --harness-argv
# keeps the last one it named; a default it wrote becomes the default of the
# re-run's stack. --env cannot set HARNESS_IN_VM, HARNESS_ARGV or the
# channel's settings, and the gateway's own start-up check runs before anything
# changes, whatever --profile.
#
# --env GAS_DEVELOPER_SKILLS=on gives the session microVM helper
# backend.developer_skills, so a launch that lists the developer's own skills
# finds them packed at /skills/.developer. The default harness still lists
# none (default_harness in service_env.sh). With off or unset, preflight
# refuses a retained custom harness launch that still lists developer skills.
#
# --catalog says what work runs without an approver. interactive
# (catalog/interactive.catalog.json), the default of a fresh install, is the
# developer desk's: reading, changing, building and testing code in the
# workspace need none, and a push needs one. production
# (catalog/deskside.catalog.json) is for unattended jobs: every code change and
# every push waits for an approver. A file is an operator's own catalog. Either
# way the gateway runs the same --profile, and the catalog is pinned. An
# upgrade without --catalog keeps the installed one, or, with none installed,
# the production catalog the gateway already runs under.
#
# The registry hop (install_packages) follows the catalog: on when one of its
# rows names a registry, as interactive's Development row names PyPI, off
# otherwise. gateway.env gets the result, and the default harness lists the
# tool by it. --env GAS_REGISTRY_HOP=on or off forces it either way.
#
# Publishing to GitHub needs a GitHub App: its id, its installation id and its
# private key, and a catalog whose github egress row names the repository and
# its repository_id. --publish-repo, --publish-repository-id and --publish-ref
# pin the catalog's one github row to them (remote origin), so a shipped
# catalog serves too; without --catalog they pin the one the upgrade keeps. The
# credential proxy then runs as gas-cred: neither the
# desk user nor the gateway's account can read the key or the proxy's memory,
# and only gas can ask it for tickets. Without an App there is no publish.
#
# The broker and the gateway trust the catalog and the policies only as a
# signed authority manifest names them (shared/authority_manifest.js), and the
# broker, always production, mints nothing without one. --authority-manifest is
# the manifest, with its .sig beside it, and --authority-anchors the keys that
# may sign it; scripts/sign_authority_manifest.mjs makes both, over the catalog
# and the policies as this install will have them. Both are required for every
# install and every upgrade, --profile dev included; a re-run without the two
# keeps the installed pair. Before anything changes, the catalog this install
# will keep and the policies in this tree are checked against that manifest
# (scripts/verify_authority_manifest.mjs), and a file that differs is named so
# it can be re-signed at a higher version. --env cannot set
# GAS_AUTHORITY_MANIFEST or GAS_AUTHORITY_ANCHORS.
#
# --mcp-servers is the GAS_MCP_SERVERS list (gateway/outside_mcp.js), kept as
# /etc/gas/mcp-servers.json for the gateway and the credential proxy alike; a
# re-run keeps it, and --mcp-servers none removes it. An
# HTTP server in it with "auth": "person" is reached with the token of whoever
# started the session: the desk user signs in to it once, on the host
# (scripts/gas_signin.mjs), and gas-cred keeps the tokens in /var/lib/gas-cred,
# with or without an App.
#
# --desk-secrets on lets the desk user give header values (an API key) for the
# HTTPS MCP servers they add themselves (scripts/gas_mcp.mjs,
# gateway/desk_mcp.js): gas-cred keeps them beside people's tokens, set on the
# same sign-in socket, and the gateway gets them one request at a time. Off,
# a desk server takes no header. A re-run keeps the installed value.
#
# --self-approve is what the desk user may approve for their own session, on
# the approver service (so it needs --approver): off, the most a plan may need
# (ExecuteLocal or WriteCapable), or catalog, where a catalog row that says
# approver: self makes what it holds theirs, up to the row's own envelope, and
# gas claude asks them in its terminal. A fresh install with --profile dev and
# an --approver defaults to catalog, anything else to off; an upgrade keeps the
# installed value.
#
# Creates:
#   /opt/gas            root, read-only: this stack (no Rust build, no ledgers), its
#                       node_modules, Node, sandbox-helper, the microVM artifacts,
#                       DefenseClaw and its rule packs, the gas command (gas.sh), and
#                       .gas-ref (the commit); with --harness vm also axis-channel,
#                       libaxis_channel.so and the Claude harness tree
#   /usr/local/bin/gas  a link to /opt/gas/bin/gas, unless something else is there
#   /etc/gas            root: gateway.env (and gateway.env.previous) and broker.env
#                       (0600, systemd reads them), desk-users (0644: one account
#                       per line, read on every session start),
#                       sandbox-helper.json, ledger-key.auth (gas-broker, 0600; the copy
#                       in --ledger-key is removed), attest-ak.pub, attest-ek.pub and,
#                       when the TPM has one, attest-ek.crt (0644, from --attest-key:
#                       public parts only), mcp-token (root, 0600: the gateway
#                       reads it as a credential; it opens nothing once a session starts),
#                       defenseclaw.token (gas, 0600), github-app.pem (gas-cred, 0600;
#                       the --github-app-key file is removed), credential-proxy.env,
#                       catalog.json and its pin, mcp-servers.json; authority/ and trust/
#                       (root, 0755): authority.manifest.json and its .sig, and
#                       authority-anchors.json (root, 0644)
#   /var/lib/gas-broker gas-broker, 0700: the ledger; only the broker writes it
#   /var/lib/gas        gas, 0700: the gateway's wallet and state tree
#   /var/lib/gas-sandbox gas-sandbox, 0700: the microVMs' disks and the snapshot template
#   /var/lib/gas-audit  gas-broker:gas-audit, 2750: read-only ledger snapshots
#   /var/lib/gas-policy gas-policy, 0700: DefenseClaw's home
#   /var/lib/gas-cred   gas-cred, 0700: people's tokens for "auth": "person" servers, and
#                       with --desk-secrets on the header values of desk users' own servers
#   accounts            gas (gateway), gas-broker (the broker: the ledger's only writer;
#                       joins the TPM group), gas-sandbox (sandbox helper and its
#                       Firecracker VMMs; joins the kvm group), gas-policy (DefenseClaw),
#                       gas-cred (the credential proxy); group gas-audit (may read
#                       snapshots), given to every --desk-user. gas-users, which an
#                       earlier install gave them for the /mcp token, is emptied.
#   socket groups       one per socket, holding its server and its one client:
#                       gas-helper-socket (helper; gas), gas-broker-gateway (broker; gas),
#                       gas-broker-helper (broker; gas-sandbox), gas-broker-proxy (broker;
#                       gas-cred), gas-broker-approver (broker; gas-approver, where the
#                       approver records each turn it approves and the broker mints
#                       against), gas-ticket-socket (credential proxy; gas), and with
#                       --harness vm gas-channel-socket (gateway's channel; gas-sandbox).
#                       Node cannot see a unix-socket caller's uid, so the group is the
#                       whole check.
#   session door        /run/gas-session/door.sock (gas:gas-session, 0660), where a
#                       desk user starts the gateway's session: gas-session holds gas
#                       and every --desk-user, and the gateway reads which uid asked
#                       with SO_PEERCRED through /opt/gas/bin/gas-peercred (built here
#                       from stack/shared/peercred.c). The session is that account's.
#                       /etc/gas/desk-users names who of them may start it.
#   sign-in             /run/gas-cred/signin.sock (gas-cred:gas-signin, 0660), with a person
#                       server or --desk-secrets on: gas-signin holds gas-cred and
#                       every --desk-user, and the proxy reads who signs in the same way
#   units               gas-broker, gas-sandbox, gas-policy, gas-gateway, gas-cred with an
#                       App, a person server or --desk-secrets on, and gas-approver (install_approver.sh)
#                       when --approver is given
#
# The sandbox helper cannot open the gateway's state tree: the gateway packs a
# lease directory itself and sends the tar, and applies the sandbox's tar at
# sync-back itself (SANDBOX_TREE_BIN, the helper binary run as gas). Every VMM
# still runs as gas-sandbox; a uid per VM comes with Firecracker's jailer.
#
# The broker (broker/brokerd.mjs) is the ledger's only writer: it checks STATE
# against the authority log, signs the checkpoints with the TPM key and sends
# them to the witness. The gateway reaches the ledger only through it.
#
# The ledger key is the one install_ledger_key.sh made, so its key id and the
# witness enrollment stay. The attestation key is the one
# install_attestation_key.sh made: at each start the broker measures this
# stack, the catalog and the policies into PCR 15, and quotes it with every
# checkpoint it sends, so the witness cosigns only what IT pinned (witness/README.md). --promote moves an existing single-user ledger in
# (promote_ledger.sh, freeze §8.6); stop its gateway with Ctrl-C first. A
# ledger an earlier install gave the gateway moves to the broker the same way.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HALO_DIR/../.." && pwd)"
OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas AUDIT=/var/lib/gas-audit POLICY=/var/lib/gas-policy SANDBOX=/var/lib/gas-sandbox
BROKER=/var/lib/gas-broker
UNITS=/etc/systemd/system
GAS_LINK=/usr/local/bin/gas
say(){ printf '\n\033[1;36m[gas-install]\033[0m %s\n' "$*"; }
die(){ echo "install_service_accounts: $*" >&2; exit 2; }

uninstall(){
  for u in gas-gateway gas-cred gas-policy gas-sandbox gas-broker; do
    systemctl disable --now "$u.service" 2>/dev/null || true
    rm -f "$UNITS/$u.service"
  done
  systemctl daemon-reload
  [ "$(readlink "$GAS_LINK" 2>/dev/null)" != "$OPT/bin/gas" ] || rm -f "$GAS_LINK"
  rm -rf "$OPT"
  echo "removed the gas-gateway, gas-cred, gas-policy, gas-sandbox and gas-broker units, $OPT and $GAS_LINK"
  echo "kept: $ETC (with the App key and the authority manifest), $BROKER (the ledger), $VAR, $AUDIT, $POLICY, $SANDBOX, the accounts, and gas-approver if installed"
}

ATTEST_KEY="" ATTEST_HANDLE=""
DESK_USER="" GIVEN_DESK_USERS=() ADD_DESK_USERS=() LEDGER_KEY="" WITNESS_URL="" WITNESS_PUB="" MICROVM="" HELPER="" DC_TOOLS="" NO_DC="" PROMOTE=""
TPM_HANDLE="" GW_PORT="" DC_API_PORT="" PROFILE=""
APP_ID="" APP_INSTALL="" APP_KEY="" CATALOG="" CRED_PORT="" SERVERS_FILE=""
PUBLISH_REPO="" PUBLISH_ID="" PUBLISH_REF=""
HARNESS="" HARNESS_ARGV="" MANIFEST_SRC="" ANCHORS_SRC="" DESK_SECRETS=""
APPROVERS=() EXTRA_ENV=() UNSET=() WANT_MODE="" DRY_RUN=0 SELF_APPROVE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall) uninstall; exit 0 ;;
    --upgrade) WANT_MODE=upgrade; shift ;;
    --fresh) WANT_MODE=fresh; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --unset) UNSET+=("$2"); shift 2 ;;
    --desk-user) GIVEN_DESK_USERS+=("$2"); shift 2 ;;
    --add-desk-user) ADD_DESK_USERS+=("$2"); shift 2 ;;
    --ledger-key) LEDGER_KEY="$2"; shift 2 ;;
    --tpm-handle) TPM_HANDLE="$2"; shift 2 ;;
    --attest-key) ATTEST_KEY="$2"; shift 2 ;;
    --attest-handle) ATTEST_HANDLE="$2"; shift 2 ;;
    --witness-url) WITNESS_URL="$2"; shift 2 ;;
    --witness-pubkey) WITNESS_PUB="$2"; shift 2 ;;
    --microvm) MICROVM="$2"; shift 2 ;;
    --helper) HELPER="$2"; shift 2 ;;
    --defenseclaw) DC_TOOLS="$2"; shift 2 ;;
    --no-defenseclaw) NO_DC=1; shift ;;
    --approver) APPROVERS+=("$2"); shift 2 ;;
    --self-approve) SELF_APPROVE="$2"; shift 2 ;;
    --port) GW_PORT="$2"; shift 2 ;;
    --defenseclaw-port) DC_API_PORT="$2"; shift 2 ;;
    --promote) PROMOTE="$2"; shift 2 ;;
    --env) EXTRA_ENV+=("$2"); shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --harness) HARNESS="$2"; shift 2 ;;
    --harness-argv) HARNESS_ARGV="$2"; shift 2 ;;
    --github-app-id) APP_ID="$2"; shift 2 ;;
    --github-app-installation) APP_INSTALL="$2"; shift 2 ;;
    --github-app-key) APP_KEY="$2"; shift 2 ;;
    --catalog) CATALOG="$2"; shift 2 ;;
    --publish-repo) PUBLISH_REPO="$2"; shift 2 ;;
    --publish-repository-id) PUBLISH_ID="$2"; shift 2 ;;
    --publish-ref) PUBLISH_REF="$2"; shift 2 ;;
    --cred-port) CRED_PORT="$2"; shift 2 ;;
    --mcp-servers) SERVERS_FILE="$2"; shift 2 ;;
    --desk-secrets) DESK_SECRETS="$2"; shift 2 ;;
    --authority-manifest) MANIFEST_SRC="$2"; shift 2 ;;
    --authority-anchors) ANCHORS_SRC="$2"; shift 2 ;;
    *) die "unknown option $1 (see the header of $0)" ;;
  esac
done
# shellcheck source=service_env.sh
. "$HALO_DIR/service_env.sh"
# shellcheck source=wait_http.sh
. "$HALO_DIR/wait_http.sh"
uid_of(){ id -u "$1"; }
gid_of(){ getent group "$1" | cut -d: -f3; }

# A desk user is a person's login. A service account, or an account that can
# reach a service socket or approve turns, is refused.
check_desk_account(){
  local u="$1" g
  [[ "$u" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || die "$u is not an account name the session door accepts"
  id "$u" >/dev/null 2>&1 || die "no user $u"
  case "$u" in
    root|gas|gas-*) die "$u is not a desk user: it is a service account" ;;
  esac
  for g in gas gas-broker gas-sandbox gas-cred gas-helper-socket gas-broker-gateway gas-broker-helper gas-broker-proxy gas-broker-approver gas-ticket-socket gas-channel-socket gas-approvers; do
    if id -nG "$u" | tr ' ' '\n' | grep -qx "$g"; then
      die "$u is in group $g, so it could reach a GAS service's socket or files, or approve its own turns (gpasswd -d $u $g)"
    fi
  done
}

# Adds accounts to an installed gateway: groups and /etc/gas/desk-users. The
# running gateway reads that file on the next start.
add_desk_users(){
  local file="$ETC/desk-users" names u got added=() current=() merged=()
  if [ ! -s "$OLD_GW" ] || [ ! -f "$UNITS/gas-gateway.service" ]; then
    die "--add-desk-user: nothing is installed here (no $OLD_GW and gas-gateway unit); install first"
  fi
  got="$(env_last "$OLD_GW" GATEWAY_DESK_USERS_FILE)"
  [ "$got" = "$file" ] || die "--add-desk-user: this gateway reads '${got:-no desk-user list}' rather than $file. Upgrade it from this checkout first (install_service_accounts.sh --upgrade), then add the account"
  if [ -e "$file" ]; then
    names="$(desk_users_in "$file")" || die "cannot read $file"
    [ -n "$names" ] || die "$file names no desk user"
    mapfile -t current <<< "$names"
  else
    names="$(env_last "$OLD_GW" AXIS_USER)"
    [ -n "$names" ] || die "--add-desk-user: no desk user in $OLD_GW (AXIS_USER) and no $file"
    current=("$names")
  fi
  for u in "${current[@]}" "${ADD_DESK_USERS[@]}"; do
    check_desk_account "$u"
    case " ${merged[*]-} " in *" $u "*) ;; *) merged+=("$u") ;; esac
  done
  for u in "${ADD_DESK_USERS[@]}"; do
    case " ${current[*]} " in *" $u "*) ;; *) added+=("$u") ;; esac
  done
  if [ "$DRY_RUN" = 1 ]; then
    echo "dry run: desk users would be: ${merged[*]}"
    if [ "${#added[@]}" -eq 0 ]; then echo "dry run: ${ADD_DESK_USERS[*]} already a desk user"
    else echo "dry run: would add ${added[*]} to gas-session, gas-audit, and gas-signin when that group exists"; fi
    echo "dry run: nothing changed. The same command without --dry-run does the above."
    exit 0
  fi
  getent group gas-session >/dev/null || die "no group gas-session: the install is incomplete"
  getent group gas-audit >/dev/null || die "no group gas-audit: the install is incomplete"
  for u in "${merged[@]}"; do
    usermod -aG gas-session,gas-audit "$u"
    if getent group gas-signin >/dev/null; then usermod -aG gas-signin "$u"; fi
  done
  install -d -m 0755 "$ETC"
  write_desk_users "$file" "${merged[@]}"
  chown root:root "$file"
  echo "desk users: ${merged[*]}"
  if [ "${#added[@]}" -eq 0 ]; then echo "already a desk user: ${ADD_DESK_USERS[*]}"
  else echo "added: ${added[*]}"; fi
  echo "Each added account logs in again before the session door's group applies."
  echo "The running gateway reads $file on the next start, so this does not re-install and it does not restart the gateway."
  echo "One gateway is one session. While another desk user's session is live, a start is refused (session_belongs_to_another_user)."
}

# --- fresh install or upgrade ---
OLD_GW="$ETC/gateway.env" OLD_BROKER="$ETC/broker.env"
MODE=fresh
[ -s "$OLD_GW" ] && [ -f "$UNITS/gas-gateway.service" ] && MODE=upgrade
case "$WANT_MODE:$MODE" in
  upgrade:fresh) die "--upgrade: nothing is installed here (no $OLD_GW and gas-gateway unit); install without --upgrade first" ;;
  fresh:upgrade) die "--fresh: GAS is installed here; --upgrade installs this checkout over it, keeping its settings (or --uninstall first)" ;;
esac
if [ "${#ADD_DESK_USERS[@]}" -gt 0 ]; then
  # shellcheck disable=SC2031 # installer_keys sets these only in its own subshell
  if [ -n "$WANT_MODE" ] || [ "${#GIVEN_DESK_USERS[@]}" -gt 0 ] || [ -n "${LEDGER_KEY}${ATTEST_KEY}${ATTEST_HANDLE}${WITNESS_URL}${WITNESS_PUB}${MICROVM}${HELPER}${DC_TOOLS}${NO_DC}${PROMOTE}${TPM_HANDLE}${GW_PORT}${DC_API_PORT}${PROFILE}${APP_ID}${APP_INSTALL}${APP_KEY}${CATALOG}${CRED_PORT}${SERVERS_FILE}${HARNESS}" ] \
    || [ "${#APPROVERS[@]}" -gt 0 ] || [ "${#EXTRA_ENV[@]}" -gt 0 ] || [ "${#UNSET[@]}" -gt 0 ]; then
    die "--add-desk-user only adds a desk user to the installed gateway (it may be repeated, with --dry-run). It is not an install or an upgrade"
  fi
  add_desk_users
  exit 0
fi
# The plan says where each value came from: a flag, the install, or the default.
declare -A FROM=()
given(){ local v; for v in "$@"; do [ -z "${!v}" ] || FROM[$v]=flag; done; }
given LEDGER_KEY ATTEST_KEY ATTEST_HANDLE WITNESS_URL WITNESS_PUB TPM_HANDLE GW_PORT DC_API_PORT PROFILE NO_DC HARNESS DESK_SECRETS SELF_APPROVE
[ "${#APPROVERS[@]}" -eq 0 ] || FROM[APPROVERS]=flag
installed(){ # VAR VALUE: VALUE for a flag the upgrade was not given
  [ -z "${!1}" ] && [ -n "$2" ] || return 0
  printf -v "$1" '%s' "$2"; FROM[$1]=installed
}
keep_profile(){ # PATH: the installed gateway.env, for an upgrade without --profile
  [ -z "$PROFILE" ] || return 0
  local value
  value="$("$NODE" "$STACK/scripts/profile_setting.mjs" "$1")" \
    || die "cannot keep the installed profile from $1: give --profile production|dev"
  installed PROFILE "$value"
}
if [ "$MODE" = upgrade ]; then
  [ ! -s "$ETC/ledger-key.auth" ] || installed LEDGER_KEY "$ETC"
  [ ! -s "$ETC/attest-ak.pub" ] || installed ATTEST_KEY "$ETC"
  installed ATTEST_HANDLE "$(env_last "$OLD_BROKER" GAS_ATTEST_AK_HANDLE)"
  installed WITNESS_URL "$(env_last "$OLD_BROKER" LEDGER_WITNESS_URL)"
  [ ! -s "$ETC/witness-key.pub.pem" ] || installed WITNESS_PUB "$ETC/witness-key.pub.pem"
  installed TPM_HANDLE "$(env_last "$OLD_BROKER" LEDGER_TPM_HANDLE)"
  installed GW_PORT "$(env_last "$OLD_GW" GATEWAY_PORT)"
  old_dc="$(env_last "$OLD_GW" DEFENSECLAW_URL)"
  [ -z "$old_dc" ] || installed DC_API_PORT "${old_dc##*:}"
  if [ -n "$DC_TOOLS" ] || [ -n "$old_dc" ]; then installed NO_DC 0; else installed NO_DC 1; fi
  if grep -qx 'Environment=CREDENTIAL_DESK_SECRETS=on' "$UNITS/gas-cred.service" 2>/dev/null; then installed DESK_SECRETS on; else installed DESK_SECRETS off; fi
  if [ "${#APPROVERS[@]}" -eq 0 ] && [ -n "$(env_last "$OLD_GW" APPROVER_GATEWAY_SOCKET)" ]; then
    for u in $(getent group gas-approvers | cut -d: -f4 | tr ',' ' '); do
      [ "$u" = gas-approver ] || APPROVERS+=("$u")
    done
    [ "${#APPROVERS[@]}" -eq 0 ] || FROM[APPROVERS]=installed
  fi
  installed SELF_APPROVE "$(sed -n 's/^Environment=APPROVER_SELF_APPROVE=//p' "$UNITS/gas-approver.service" 2>/dev/null | tail -1)"
fi
# A fresh install without --profile asks which one, when someone is at the
# terminal. With no terminal (a script, CI) it is production, as before.
choose_profile(){
  local a
  printf '%s\n' "" "Which profile should the gateway run? (--profile production|dev skips this question)" \
    "  1) production  every call judged by DefenseClaw and the AMD rules; needs DefenseClaw and --env AXIS_SELECTOR_MODEL" \
    "  2) dev         for a test install: DefenseClaw is not required, and replay and the keyword selector are allowed; the broker stays production" >&2
  while :; do
    printf 'profile [1]: ' >&2
    IFS= read -r a || die "no profile chosen: give --profile production|dev"
    case "$a" in
      ""|1|production) PROFILE=production; break ;;
      2|dev) PROFILE=dev; break ;;
      *) echo "  1 (production) or 2 (dev)" >&2 ;;
    esac
  done
  FROM[PROFILE]=asked
}
pick_profile(){ # --profile or the installed one, else the question at a terminal, else production
  [ -n "$PROFILE" ] || [ ! -t 0 ] || [ ! -t 2 ] || choose_profile
  : "${PROFILE:=production}"
}
pick_self_approve(){ # --self-approve or the installed one, else catalog on a fresh dev desk with an approver, else off
  [ -z "$SELF_APPROVE" ] || return 0
  if [ "$MODE" = fresh ] && [ "$PROFILE" = dev ] && [ "${#APPROVERS[@]}" -gt 0 ]; then SELF_APPROVE=catalog; else SELF_APPROVE=off; fi
}
: "${TPM_HANDLE:=0x81010021}" "${ATTEST_HANDLE:=0x81010022}" "${GW_PORT:=13400}" "${DC_API_PORT:=18970}" "${NO_DC:=0}" "${DESK_SECRETS:=off}"
case "$DESK_SECRETS" in on) DESK=1 ;; off) DESK=0 ;; *) die "--desk-secrets is on or off" ;; esac

# --- the settings: what gateway.env kept, then this run's --env ---
for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
  env_assignment_ok "$kv" || die "--env requires KEY=VALUE on one line, with no whitespace around the key"
done
for k in ${UNSET[@]+"${UNSET[@]}"}; do
  [[ "$k" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || die "--unset $k: give a setting's name"
done
NEW_ENV=(${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}) KEPT=() DROPPED=() OVERRIDES=()
OWNED=" $(installer_keys | tr '\n' ' ') "
OLD_KEPT="$(kept_env "$OLD_GW")"
selector_source=none
if grep -q '^LEMON_CLASSIFY_MODE=' <<< "$OLD_KEPT"; then
  # Before the rename, only a nonblank GAS_SELECTOR overrode the old name.
  [ -x "${NODE:-}" ] || die 'set NODE to Node 22: sudo NODE="$(command -v node)" bash ...'
  selector_source="$("$NODE" --input-type=module -e '
    import { readFileSync } from "node:fs";
    const lines = readFileSync(0, "utf8").split("\n");
    const set = (key) => {
      const raw = lines.find((line) => line.startsWith(key + "="))?.slice(key.length + 1) ?? "";
      // Quoted blanks and escaped unquoted whitespace are blank in systemd.
      return !/^(["\x27])\s*\1$/.test(raw.trim()) && /\S/.test(raw.replace(/\\(\s)/g, "$1"));
    };
    console.log(set("GAS_SELECTOR") ? "current" : set("LEMON_CLASSIFY_MODE") ? "legacy" : "none");
  ' <<< "$OLD_KEPT")" || die "cannot read the installed classifier setting from $OLD_GW"
fi
while IFS= read -r kv; do
  [ -n "$kv" ] || continue
  k="${kv%%=*}"
  renamed_from=""
  if [ "$k:$selector_source" = GAS_SELECTOR:legacy ] && [[ " ${UNSET[*]-} " != *" LEMON_CLASSIFY_MODE "* ]]; then
    continue # A blank assignment must not overwrite the value migrated below.
  fi
  case " ${UNSET[*]-} " in *" $k "*) DROPPED+=("$k (--unset)"); continue ;; esac
  if removed_env "$kv"; then DROPPED+=("$k ($(removed_env_notice "$kv"))"); continue; fi
  if now="$(renamed_env "$kv")"; then
    case "$selector_source" in
      current) DROPPED+=("$k (renamed $now, which is set)"); continue ;;
      none) DROPPED+=("$k (renamed $now, but blank)"); continue ;;
    esac
    case " ${UNSET[*]-} " in *" $now "*) DROPPED+=("$now (--unset)" "$k (renamed $now)"); continue ;; esac
    renamed_from="$k"
    kv="$now=${kv#*=}" k="$now"
  fi
  if reserved_env "$kv"; then
    case "$k" in
      GAS_EXPERIMENTAL_AXIS_MODE) DROPPED+=("$k (experiment only)") ;;
      GAS_PROFILE) DROPPED+=("$k (only --profile sets it)") ;;
      GAS_ATTEST|GAS_ATTEST_*) DROPPED+=("$k (only --attest-key and --attest-handle set it)") ;;
      *) DROPPED+=("$k (only --harness sets it)") ;;
    esac
    continue
  fi
  replaced=0
  for n in ${NEW_ENV[@]+"${NEW_ENV[@]}"}; do [ "${n%%=*}" != "$k" ] || replaced=1; done
  if [ "$replaced" = 1 ]; then
    [ -z "$renamed_from" ] || DROPPED+=("$renamed_from (renamed $k, overridden by --env)")
    continue
  fi
  [ -z "$renamed_from" ] || DROPPED+=("$renamed_from (renamed: kept as $k)")
  KEPT+=("$kv")
  case "$OWNED" in *" $k "*) OVERRIDES+=("$k") ;; esac
done <<< "$OLD_KEPT"
for k in ${UNSET[@]+"${UNSET[@]}"}; do
  case " ${DROPPED[*]-} " in *" $k (--unset)"*) ;; *) DROPPED+=("$k (--unset: was not set)") ;; esac
done
EXTRA_ENV=(${KEPT[@]+"${KEPT[@]}"} ${NEW_ENV[@]+"${NEW_ENV[@]}"})
from_env(){ case " ${NEW_ENV[*]-} " in *" $1="*) echo "--env $1" ;; *) echo "the $1 kept from $OLD_GW" ;; esac; }

# --- what has to be there before anything changes ---
command -v systemctl >/dev/null || die "systemd is required"
# The first --desk-user is who the toolchain is taken from. An upgrade keeps
# every account already installed and adds any --desk-user given this time.
DESK_USERS=()
desk_add(){ local n; for n in "$@"; do [ -n "$n" ] || continue; case " ${DESK_USERS[*]-} " in *" $n "*) ;; *) DESK_USERS+=("$n") ;; esac; done; }
if [ "$MODE" = upgrade ]; then
  if [ -e "$ETC/desk-users" ]; then
    names="$(desk_users_in "$ETC/desk-users")" || die "cannot read $ETC/desk-users"
    [ -n "$names" ] || die "$ETC/desk-users names no desk user"
    mapfile -t installed_desk <<< "$names"
    desk_add "${installed_desk[@]}"
  else
    one="$(env_last "$OLD_GW" AXIS_USER)"
    [ -z "$one" ] || desk_add "$one"
  fi
  [ "${#DESK_USERS[@]}" -eq 0 ] || FROM[DESK_USER]=installed
fi
if [ "${#GIVEN_DESK_USERS[@]}" -gt 0 ]; then
  desk_add "${GIVEN_DESK_USERS[@]}"
  if [ "${FROM[DESK_USER]:-}" = installed ]; then FROM[DESK_USER]="installed, and --desk-user"; else FROM[DESK_USER]=flag; fi
fi
[ "${#DESK_USERS[@]}" -gt 0 ] || die "--desk-user is required"
for u in "${DESK_USERS[@]}"; do check_desk_account "$u"; done
DESK_USER="${DESK_USERS[0]}"
DESK_HOME="$(getent passwd "$DESK_USER" | cut -d: -f6)"
TOOLS="$DESK_HOME/halo-toolchain"
NODE="${NODE:-}"
[ -n "$NODE" ] && [ -x "$NODE" ] || die 'set NODE to Node 22: sudo NODE="$(command -v node)" bash ...'
[ "$("$NODE" -p 'Number(process.versions.node.split(".")[0])')" -ge 22 ] || die "NODE must be Node 22 or newer"
[ -d "$STACK/node_modules/better-sqlite3" ] || die "run npm ci in $STACK first"
# The microVM artifacts and DefenseClaw are in the toolchain of whoever built
# them: the desk user's, or the operator's running this when that is someone
# else. An upgrade given neither reinstalls the copies $OPT already has.
TOOLCHAINS=("$TOOLS") TOOLCHAIN_OF=("$DESK_USER")
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ] && [ "$SUDO_USER" != "$DESK_USER" ]; then
  op_home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"
  [ -z "$op_home" ] || { TOOLCHAINS+=("$op_home/halo-toolchain"); TOOLCHAIN_OF+=("$SUDO_USER"); }
fi
pick_tool(){ # VAR SUBDIR FILE...: the first toolchain (then $OPT on an upgrade) with every FILE under SUBDIR
  local var="$1" sub="$2" i f ok; shift 2
  for i in "${!TOOLCHAINS[@]}"; do
    ok=1; for f in "$@"; do [ -e "${TOOLCHAINS[$i]}$sub/$f" ] || ok=0; done
    [ "$ok" = 1 ] && { printf -v "$var" '%s' "${TOOLCHAINS[$i]}$sub"; FROM[$var]="${TOOLCHAIN_OF[$i]}'s halo-toolchain"; return; }
  done
  if [ "$MODE" = upgrade ]; then
    ok=1; for f in "$@"; do [ -e "$OPT$sub/$f" ] || ok=0; done
    [ "$ok" = 1 ] && { printf -v "$var" '%s' "$OPT$sub"; FROM[$var]="installed: the copies $OPT has now"; return; }
  fi
  printf -v "$var" '%s' "$TOOLS$sub"
}
if [ -n "$MICROVM" ]; then FROM[MICROVM]=flag; else pick_tool MICROVM /microvm firecracker vmlinux rootfs.ext4; fi
for f in firecracker vmlinux rootfs.ext4; do
  [ -s "$MICROVM/$f" ] || die "no $MICROVM/$f (bash stack/platforms/halo/install_microvm.sh, or --microvm)"
done
HELPER="${HELPER:-$STACK/isolation_sandbox/target/release/sandbox-helper}"
[ -x "$HELPER" ] || die "no sandbox-helper at $HELPER (./install.sh --toolchain builds it, or --helper)"
# A release installs its sandbox-helper and axis-channel only as it packed them.
if [ "$HELPER" = "$STACK/isolation_sandbox/target/release/sandbox-helper" ] && [ -d "$STACK/../prebuilt" ]; then
  . "$HALO_DIR/prebuilt.sh"
  prebuilt_verify "$STACK/../prebuilt" || die "the release's sandbox-helper or axis-channel changed since it was packed: unpack the release again, or --helper"
fi
[ -x /usr/bin/bwrap ] || die "bubblewrap is missing (apt install bubblewrap)"
# On Ubuntu 24.04 bwrap jails no microVM until an AppArmor profile is loaded;
# the install loads it (bwrap_userns.sh exits 3 for that case).
BWRAP_PROFILE=0
bwrap_out="$(BWRAP=/usr/bin/bwrap bash "$HALO_DIR/bwrap_userns.sh" 2>&1)" || case $? in
  3) BWRAP_PROFILE=1 ;;
  *) die "$bwrap_out" ;;
esac
[ -e /dev/kvm ] || die "/dev/kvm is missing"
command -v cc >/dev/null || die "no C compiler (cc): it builds gas-peercred, which reads the session door's caller"
[ -n "$LEDGER_KEY" ] || die "--ledger-key <dir with ledger-key.auth and ledger-key.pub.pem> is required"
for f in ledger-key.auth ledger-key.pub.pem; do
  [ -s "$LEDGER_KEY/$f" ] || die "no $LEDGER_KEY/$f (install_ledger_key.sh)"
done
# The broker runs production, which refuses to start without it (broker/attestation.js).
[ -n "$ATTEST_KEY" ] || die "--attest-key <dir with attest-ak.pub and attest-ek.pub> is required (sudo bash $HALO_DIR/install_attestation_key.sh gas-broker)"
for f in attest-ak.pub attest-ek.pub; do
  [ -s "$ATTEST_KEY/$f" ] || die "no $ATTEST_KEY/$f (install_attestation_key.sh)"
done
[ -n "$WITNESS_URL" ] || die "--witness-url is required"
[ -s "$WITNESS_PUB" ] || die "--witness-pubkey <the witness's public key file> is required"
if [ "$MODE" = upgrade ]; then keep_profile "$OLD_GW"; fi
pick_profile
case "$PROFILE" in production|dev) ;; *) die "--profile is production or dev" ;; esac
refusal="$(extra_env_refusal)"
[ -z "$refusal" ] || die "$refusal"
[ "$PROFILE" = dev ] || [ "$NO_DC" = 0 ] \
  || die "--no-defenseclaw: production judges every call with DefenseClaw and the AMD rules; install DefenseClaw, or --profile dev"
if [ "$NO_DC" = 0 ]; then
  if [ -n "$DC_TOOLS" ]; then FROM[DC_TOOLS]=flag; else pick_tool DC_TOOLS "" bin/defenseclaw-gateway repos/defenseclaw/policies; fi
  [ -x "$DC_TOOLS/bin/defenseclaw-gateway" ] || die "no DefenseClaw in $DC_TOOLS (install_defenseclaw.sh), or --no-defenseclaw"
  [ -d "$DC_TOOLS/repos/defenseclaw/policies" ] || die "no DefenseClaw rule packs in $DC_TOOLS/repos/defenseclaw"
fi
for u in ${APPROVERS[@]+"${APPROVERS[@]}"}; do
  for d in "${DESK_USERS[@]}"; do
    [ "$u" != "$d" ] || die "--approver $u: the desk user's processes would approve their own turns"
  done
done
pick_self_approve
case "$SELF_APPROVE" in off|ExecuteLocal|WriteCapable|catalog) ;; *) die "--self-approve is off, ExecuteLocal, WriteCapable or catalog, not $SELF_APPROVE" ;; esac
[ "$SELF_APPROVE" = off ] || [ "${#APPROVERS[@]}" -gt 0 ] || die "--self-approve $SELF_APPROVE: the developer approves on the approver service, which needs --approver"
[ -z "$PROMOTE" ] || [ -s "$PROMOTE" ] || die "no ledger at $PROMOTE"
CRED_ENV="$ETC/credential-proxy.env"
saved(){ [ -r "$CRED_ENV" ] || return 0; sed -n "s/^$1=//p" "$CRED_ENV" | tail -1; }
if [ -n "$APP_ID$APP_INSTALL$APP_KEY" ]; then
  [ -n "$APP_ID" ] && [ -n "$APP_INSTALL" ] && [ -n "$APP_KEY" ] \
    || die "--github-app-id, --github-app-installation and --github-app-key go together"
  [[ "$APP_ID" =~ ^[0-9]+$ ]] && [[ "$APP_INSTALL" =~ ^[0-9]+$ ]] || die "the App id and installation id are numbers"
  [ -f "$APP_KEY" ] && [ ! -L "$APP_KEY" ] || die "no App key file at $APP_KEY"
  grep -q -- '-----BEGIN .*PRIVATE KEY-----' "$APP_KEY" || die "$APP_KEY is not a PEM private key"
  CRED=1
elif [ -s "$CRED_ENV" ] && [ -s "$ETC/github-app.pem" ]; then
  APP_ID="$(saved GITHUB_APP_ID)" APP_INSTALL="$(saved GITHUB_APP_INSTALLATION_ID)"
  CRED=1
else
  CRED=0
fi
CRED_PORT="${CRED_PORT:-$(saved CREDENTIAL_PROXY_PORT)}"
CRED_PORT="${CRED_PORT:-13410}"
if [ -n "$CATALOG" ]; then FROM[CATALOG]=flag; elif [ "$MODE" = fresh ]; then CATALOG=interactive; fi
CATALOG_SHOWN="$CATALOG"
case "$CATALOG" in
  interactive|production)
    CATALOG="$("$NODE" --input-type=module -e "import { shippedCatalogPath } from '$STACK/shared/catalog.js'; console.log(shippedCatalogPath(process.argv[1]));" "$CATALOG")" \
      || die "no shipped catalog $CATALOG"
    ;;
esac
sign_cmd(){ # CATALOG
  echo "AXIS_POLICY_DIR=$HALO_DIR${1:+ AXIS_CATALOG=$1} $NODE $STACK/scripts/sign_authority_manifest.mjs --key <pem> --key-id <id> --version <n> --out <manifest.json>"
}
# An installed catalog from before every row said its project. Kept, it keeps
# what the desk configured (a GitHub App's pinned repository_id among it); a
# shipped one has no repository_id, so on an App desk it needs --publish-* too.
legacy_catalog_advice(){ # CATALOG CRED
  printf '%s' "$1 is not a catalog this GAS loads: every row now says \"project\": \"local\" or \"publish\". To keep it, copy it, add \"project\" to each row of the copy (\"publish\" only on a row whose work changes the project's files, never on a ReadOnly row; \"local\" on every other), sign over the copy: $(sign_cmd "<copy>"), and re-run with --catalog <copy> and that --authority-manifest/--authority-anchors pair"
  if [ "$2" = 1 ]; then
    printf '%s' ". The copy keeps this desk's GitHub App destination; --catalog interactive|production would replace the catalog with one that has none, so give it only with --publish-repo, --publish-repository-id and --publish-ref to pin it again"
  else
    printf '%s' ". Or replace it with a shipped one: --catalog interactive|production"
  fi
}
# The upgrade keeps the installed catalog unless --catalog names another: this
# GAS must load it, before --publish-* pins it.
if [ -z "$CATALOG" ] && [ -s "$ETC/catalog.json" ]; then
  "$NODE" --input-type=module -e "import { loadCatalogFile } from '$STACK/shared/catalog.js'; loadCatalogFile(process.argv[1]);" "$ETC/catalog.json" \
    || die "$(legacy_catalog_advice "$ETC/catalog.json" "$CRED")"
fi
if [ -n "$PUBLISH_REPO$PUBLISH_ID$PUBLISH_REF" ]; then
  [ -n "$PUBLISH_REPO" ] && [ -n "$PUBLISH_ID" ] && [ -n "$PUBLISH_REF" ] \
    || die "--publish-repo, --publish-repository-id and --publish-ref go together"
  # Without --catalog, the catalog the gateway runs: the one installed, or with
  # none installed its default (production).
  if [ -n "$CATALOG" ]; then
    publish_src="$CATALOG"
  elif [ -s "$ETC/catalog.json" ]; then
    publish_src="$ETC/catalog.json"
    FROM[CATALOG]=installed
  else
    publish_src="$("$NODE" --input-type=module -e "import { defaultCatalogPath } from '$STACK/shared/catalog.js'; console.log(defaultCatalogPath());")" \
      || die "--publish-repo: cannot find the gateway's own catalog"
    CATALOG_SHOWN="catalog/deskside.catalog.json (production)"
    FROM[CATALOG]="none installed: the gateway's own"
  fi
  [ -s "$publish_src" ] || die "--publish-repo: no catalog to pin at $publish_src; give --catalog interactive|production|<file>"
  # In /tmp, not a TMPDIR the operator who signs may not reach (keep_pinned).
  CATALOG_TMP="$(mktemp -d /tmp/gas-catalog.XXXXXX)"
  trap 'rm -rf "$CATALOG_TMP"' EXIT
  "$NODE" --input-type=module -e "
    import { writeFileSync } from 'node:fs';
    import { loadCatalogFile, pinGithubDest } from '$STACK/shared/catalog.js';
    const [src, out, repo, repository_id, ref] = process.argv.slice(1);
    writeFileSync(out, JSON.stringify(pinGithubDest(loadCatalogFile(src), { repo, repository_id, ref }), null, 2) + '\n');" \
    "$publish_src" "$CATALOG_TMP/catalog.json" "$PUBLISH_REPO" "$PUBLISH_ID" "$PUBLISH_REF" \
    || die "--publish-repo: cannot pin the publish row of $publish_src"
  CATALOG="$CATALOG_TMP/catalog.json"
  CATALOG_SHOWN="${CATALOG_SHOWN:-$ETC/catalog.json}, publishing to $PUBLISH_REPO $PUBLISH_REF (repository_id $PUBLISH_ID)"
fi
# The registry hop: --env GAS_REGISTRY_HOP=on|off, else auto, on when the
# catalog this install keeps has a registry row (scripts/registry_hop_setting.mjs).
# Resolved before the default harness, which lists install_packages by it.
hop_catalog=""
if [ -n "$CATALOG" ]; then hop_catalog="$CATALOG"
elif [ -s "$ETC/catalog.json" ]; then hop_catalog="$ETC/catalog.json"
fi
hop_asked="$(extra_env_value GAS_REGISTRY_HOP)"
hop_asked="${hop_asked#[\"\']}" hop_asked="${hop_asked%[\"\']}"
REGISTRY_HOP="$(GAS_REGISTRY_HOP="$hop_asked" AXIS_CATALOG="$hop_catalog" \
  "$NODE" "$STACK/scripts/registry_hop_setting.mjs" 2>/dev/null)" \
  || die "$(from_env GAS_REGISTRY_HOP) is '$hop_asked': it is on, off or auto"
case "${hop_asked:-auto}:$REGISTRY_HOP" in
  auto:on) say "the registry hop is on: the catalog names a registry, and the agent installs from it with install_packages (--env GAS_REGISTRY_HOP=off turns it off)" ;;
  auto:off) say "the registry hop is off: the catalog names no registry" ;;
  *) say "the registry hop is $REGISTRY_HOP ($(from_env GAS_REGISTRY_HOP))" ;;
esac
# A re-run without --harness keeps host if the last install wrote it, and
# without --harness-argv the argv it wrote, unless that was the default.
if [ -z "$HARNESS" ] && [ -r "$ETC/gateway.env" ] \
  && [ "$(sed -n 's/^HARNESS_IN_VM=//p' "$ETC/gateway.env" | tail -1)" = 0 ]; then
  installed HARNESS host
fi
HARNESS="${HARNESS:-vm}"
HARNESS_ARGV_DEFAULT=0
case "$HARNESS" in
  host) [ -z "$HARNESS_ARGV" ] || die "--harness-argv goes with --harness vm" ;;
  vm)
    given_argv="$HARNESS_ARGV"
    choose_harness_argv "$STACK" "$ETC/gateway.env" \
      || die "--harness vm: no --harness-argv, and the default harness could not be made from $STACK/scripts/tool_gating.env.sh (it needs python3, and NODE); give --harness-argv '<JSON array>', or --harness host"
    if [ -n "$given_argv" ]; then
      say "the session microVM starts the harness --harness-argv names"
    elif [ "$HARNESS_ARGV_DEFAULT" = 1 ]; then
      say "the session microVM starts the default harness: Claude Code on a terminal, which $DESK_USER attaches to with gas claude (--harness-argv names another)"
    else
      say "the session microVM starts the harness the last install named (--harness-argv names another)"
    fi
    refusal="$(harness_argv_refusal "$HARNESS_ARGV")"
    [ -z "$refusal" ] || die "$refusal"
    CHANNEL_BIN="$(dirname "$HELPER")/axis-channel"
    for f in "$CHANNEL_BIN" "$(dirname "$HELPER")/libaxis_channel.so"; do
      [ -s "$f" ] || die "--harness vm: no $f, beside the helper (./install.sh --toolchain builds both beside the default helper)"
    done
    HARNESS_TREE="$MICROVM/claude-harness"
    for f in claude node; do
      [ -x "$HARNESS_TREE/bin/$f" ] || die "--harness vm: no $HARNESS_TREE/bin/$f (install_microvm.sh packs the Claude harness tree when claude is on PATH)"
    done
    ;;
  *) die "--harness is vm or host" ;;
esac
# The broker, always production, mints only under a signed authority manifest,
# and the gateway trusts the catalog and the policies only as it names them. A
# re-run without the options keeps the installed pair.
AUTHORITY_MANIFEST="$ETC/authority/authority.manifest.json"
AUTHORITY_ANCHORS="$ETC/trust/authority-anchors.json"
if [ -n "$MANIFEST_SRC$ANCHORS_SRC" ]; then
  [ -n "$MANIFEST_SRC" ] && [ -n "$ANCHORS_SRC" ] || die "--authority-manifest and --authority-anchors go together"
elif [ -s "$AUTHORITY_MANIFEST" ] && [ -s "$AUTHORITY_ANCHORS" ]; then
  MANIFEST_SRC="$AUTHORITY_MANIFEST" ANCHORS_SRC="$AUTHORITY_ANCHORS"
else
  die "--authority-manifest <manifest.json> (its .sig beside it) and --authority-anchors <anchors.json> are required: the broker mints only under a signed authority manifest (scripts/sign_authority_manifest.mjs)"
fi
[ -s "$MANIFEST_SRC" ] && [ -s "$MANIFEST_SRC.sig" ] || die "no signed manifest at $MANIFEST_SRC (and $MANIFEST_SRC.sig)"
[ -s "$ANCHORS_SRC" ] || die "no trust anchors at $ANCHORS_SRC"
"$NODE" --input-type=module -e "
  import { loadAuthority } from '$STACK/shared/authority_manifest.js';
  const a = loadAuthority({ GAS_AUTHORITY_MANIFEST: process.argv[1], GAS_AUTHORITY_ANCHORS: process.argv[2] });
  if (!a.ok) { console.error(a.error || a.reason); process.exit(1); }" "$MANIFEST_SRC" "$ANCHORS_SRC" \
  || die "$MANIFEST_SRC is not a manifest $ANCHORS_SRC verifies"
if [ -n "$CATALOG" ]; then
  [ -s "$CATALOG" ] || die "no catalog at $CATALOG"
  "$NODE" --input-type=module -e "import { loadCatalogFile } from '$STACK/shared/catalog.js'; loadCatalogFile(process.argv[1]);" "$CATALOG" \
    || die "$CATALOG is not a catalog GAS loads"
fi
# A pinned catalog is the file to sign, so a refusal naming it keeps it past
# this run, readable by the operator who signs (it holds no secret, and stays
# root's); the same --publish-* options pin the same catalog again.
pinned=""
keep_pinned(){ # CATALOG
  if [ -n "${CATALOG_TMP:-}" ] && [ "$1" = "$CATALOG_TMP/catalog.json" ] \
    && chmod 0755 "$CATALOG_TMP" && chmod 0644 "$1"; then
    trap - EXIT
    pinned=". The pinned catalog is kept at $1: sign over it, then re-run with the same --publish-* options and the new pair"
  fi
}
# A catalog at schema_version 2 (a row's approver) is signed into a manifest at
# 2, which a broker or gateway from before that version refuses.
kept_catalog="${CATALOG:-$ETC/catalog.json}"
if [ -s "$kept_catalog" ]; then
  "$NODE" --input-type=module -e "
    import { loadAuthority } from '$STACK/shared/authority_manifest.js';
    import { catalogSchemaVersion, loadCatalogFile } from '$STACK/shared/catalog.js';
    const v = catalogSchemaVersion(loadCatalogFile(process.argv[1]));
    const a = loadAuthority({ GAS_AUTHORITY_MANIFEST: process.argv[2], GAS_AUTHORITY_ANCHORS: process.argv[3] });
    if (a.schema_version < v) { console.error('catalog schema_version ' + v + ', manifest schema_version ' + a.schema_version); process.exit(1); }" \
    "$kept_catalog" "$MANIFEST_SRC" "$ANCHORS_SRC" \
    || { keep_pinned "$kept_catalog"; die "$kept_catalog needs an authority manifest at its schema_version: sign a higher version over it and pass that pair: $(sign_cmd "$kept_catalog")$pinned"; }
fi
# GAS_TURN_STAGING (on unless it says off, as shared/turn_staging.js reads it)
# enforces a row's project, which a GAS reading a catalog below
# schema_version 3 ignores; the gateway would refuse to start.
staging_setting="$(extra_env_value GAS_TURN_STAGING | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
if [ "$staging_setting" != off ]; then
  staging_catalog="$kept_catalog"; [ -s "$staging_catalog" ] || staging_catalog=""
  "$NODE" --input-type=module -e "
    import { defaultCatalogPath, loadCatalogFile, stagingCatalogRefusal } from '$STACK/shared/catalog.js';
    const why = stagingCatalogRefusal(loadCatalogFile(process.argv[1] || defaultCatalogPath()));
    if (why) { console.error(why); process.exit(1); }" "$staging_catalog" \
    || { keep_pinned "$kept_catalog"; die "staging (GAS_TURN_STAGING, on unless --env GAS_TURN_STAGING=off) needs a catalog at schema_version 3: set \"schema_version\": 3 in a copy of the catalog, sign an authority manifest over the copy (it signs at 3), and re-run with --catalog <copy> and that pair: $(sign_cmd "<copy>")$pinned; or keep this catalog with --env GAS_TURN_STAGING=off"; }
fi
if [ "$CRED" = 1 ]; then
  dest_catalog="${CATALOG:-$ETC/catalog.json}"
  [ -s "$dest_catalog" ] || die "the App needs a catalog whose github egress row has a repository_id: --publish-repo, --publish-repository-id and --publish-ref, or --catalog <file>"
  dest="$("$NODE" --input-type=module -e "
    import { githubCatalogDest, loadCatalogFile } from '$STACK/shared/catalog.js';
    const d = githubCatalogDest(loadCatalogFile(process.argv[1]));
    if (!d.ok) { console.error(d.reason); process.exit(1); }
    console.log(d.repo + ' (repository_id ' + d.repository_id + ')');" "$dest_catalog")" \
    || die "$dest_catalog has no single github dest with a repository_id; --publish-repo, --publish-repository-id and --publish-ref pin it"
fi
# The outside MCP servers: the gateway and the credential proxy read one list.
SERVERS="$ETC/mcp-servers.json"
servers_src="$SERVERS_FILE"
if [ "$SERVERS_FILE" = none ]; then
  servers_src=""
elif [ -n "$SERVERS_FILE" ]; then
  [ -s "$SERVERS_FILE" ] || die "no server list at $SERVERS_FILE"
  "$NODE" --input-type=module -e "import { outsideServersFromEnv } from '$STACK/gateway/outside_mcp.js'; outsideServersFromEnv({ GAS_MCP_SERVERS: process.argv[1] });" "$SERVERS_FILE" \
    || die "$SERVERS_FILE is not a GAS_MCP_SERVERS list the gateway loads"
elif [ -s "$SERVERS" ]; then
  servers_src="$SERVERS"
fi
has_person(){ "$NODE" --input-type=module -e "import { personServersFromEnv } from '$STACK/shared/person_auth.js'; process.exit(personServersFromEnv({ GAS_MCP_SERVERS: process.argv[1] }).length ? 0 : 1);" "$1"; }
for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
  case "$kv" in
    GAS_MCP_SERVERS=*)
      # The gateway and the credential proxy read one list, $SERVERS.
      if [ -n "$SERVERS_FILE" ] && [ "$SERVERS_FILE" != none ]; then
        die "$(from_env GAS_MCP_SERVERS) beside --mcp-servers: the gateway and the credential proxy read one list; give it once, with --mcp-servers$(case " ${NEW_ENV[*]-} " in *" GAS_MCP_SERVERS="*) ;; *) echo ", and --unset GAS_MCP_SERVERS" ;; esac)"
      elif [ -n "$servers_src" ]; then
        die "$(from_env GAS_MCP_SERVERS): this install keeps its server list in $SERVERS (an earlier --mcp-servers), which the credential proxy reads too; replace it with --mcp-servers <file>, or remove it with --mcp-servers none"
      fi
      ! has_person "${kv#GAS_MCP_SERVERS=}" 2>/dev/null \
        || die "$(from_env GAS_MCP_SERVERS) lists an \"auth\": \"person\" server: give the list with --mcp-servers, so the credential proxy reads it too"
      ;;
  esac
done
PERSON=0
if [ -n "$servers_src" ] && has_person "$servers_src"; then PERSON=1; fi
# gas-cred runs for the App, for people's sign-in, for desk servers' header
# values, or any of them; the sign-in socket for the last two.
PROXY=0 SIGNIN=0
if [ "$PERSON" = 1 ] || [ "$DESK" = 1 ]; then SIGNIN=1; fi
if [ "$CRED" = 1 ] || [ "$SIGNIN" = 1 ]; then PROXY=1; fi
for p in "$GW_PORT" "$DC_API_PORT" "$CRED_PORT"; do
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 1024 ] && [ "$p" -lt 65535 ] || die "port $p: want 1025-65534"
done
# With --harness vm the gateway binds no TCP port, only its channel socket.
ports=()
[ "$HARNESS" = vm ] || ports+=("$GW_PORT")
[ "$NO_DC" = 1 ] || ports+=("$DC_API_PORT" "$((DC_API_PORT + 1))")
[ "$CRED" = 0 ] || ports+=("$CRED_PORT")
# Refused here, before anything changes, unless these services hold the port
# (they are stopped below).
for p in ${ports[@]+"${ports[@]}"}; do
  held="$(ss -ltnpH "sport = :$p" 2>/dev/null)" || true
  for pid in $(printf '%s\n' "$held" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    owner="$(stat -c %U "/proc/$pid" 2>/dev/null)"
    case "$owner" in
      gas|gas-*) ;;
      *) die "port $p is in use by ${owner:-another account} (pid $pid): pick another with --port / --defenseclaw-port / --cred-port, or --no-defenseclaw" ;;
    esac
  done
done
for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
  case "${kv%%=*}" in
    GAS_EXPERIMENTAL_AXIS_MODE) die "--env cannot set GAS_EXPERIMENTAL_AXIS_MODE on an installed desk" ;;
    GAS_PROFILE) chooser="--profile production|dev" ;;
    GAS_AUTHORITY_*) chooser="--authority-manifest and --authority-anchors" ;;
    GAS_ATTEST|GAS_ATTEST_*) chooser="--attest-key and --attest-handle" ;;
    *) chooser="--harness vm|host and --harness-argv" ;;
  esac
  reserved_env "$kv" &&     die "--env cannot set ${kv%%=*}; use $chooser"
  removed_env "$kv" && die "--env ${kv%%=*}: $(removed_env_notice "$kv")"
  now="$(renamed_env "$kv")" && die "--env ${kv%%=*} was renamed $now: give --env $now=${kv#*=}"
done
# The local model the gateway asks Lemonade for (service_env.sh): --env
# LEMON_MODEL, else the selector's model, else the one Lemonade has loaded.
LOCAL_MODEL="$(extra_env_value LEMON_MODEL)"
LOCAL_MODEL="${LOCAL_MODEL:-$(extra_env_value AXIS_SELECTOR_MODEL)}"
[ -z "$LOCAL_MODEL" ] || model_id_ok "$LOCAL_MODEL" \
  || die "--env LEMON_MODEL or AXIS_SELECTOR_MODEL: '$LOCAL_MODEL' is not a model id (one line of letters, digits and ._:/@+-)"
lemonade="$(extra_env_value LEMON_UPSTREAM)"
lemonade="${lemonade:-http://127.0.0.1:13305}"
LOCAL_MODEL="${LOCAL_MODEL:-$(lemonade_loaded_model "$lemonade")}"
if [ "$(extra_env_value LEMON_TRANSLATE_LOCAL)" = 0 ]; then
  say "the gateway forwards local model calls to $lemonade as the harness names them (--env LEMON_TRANSLATE_LOCAL=0)"
elif [ -n "$LOCAL_MODEL" ]; then
  say "the gateway sends local model calls to $lemonade as $LOCAL_MODEL"
else
  say "no model loaded in Lemonade at $lemonade and no --env AXIS_SELECTOR_MODEL: the gateway will ask it for its default, Qwen3-Coder-30B-A3B-Instruct-GGUF (--env LEMON_MODEL=<id> names another)"
fi
# The gateway takes the LLM selector's answers only from the account serving
# its port (AXIS_SELECTOR_UID, shared/selector_owner.js), which production
# requires: --env AXIS_SELECTOR_UID, else the one listening now. With another
# selector the port is not asked, and not checked here.
if extra_env_given AXIS_SELECTOR_UID && [ -z "$(selector_env_value AXIS_SELECTOR_UID trim)" ]; then
  die "--env AXIS_SELECTOR_UID= is empty, which would leave the selector's port unchecked: give the uid serving it, or leave it out (--unset AXIS_SELECTOR_UID drops one kept from an earlier install)"
fi
SELECTOR_PORT="" SELECTOR_UID=""
if selector_is_llm; then
  SELECTOR_PORT="$(selector_port)" || die "the selector's URL must use http and be valid: give --env AXIS_SELECTOR_URL=http://127.0.0.1:<port>"
  SELECTOR_HELD="$(listener_uids "$SELECTOR_PORT")" || die "cannot read who listens on the selector's port $SELECTOR_PORT (/proc/net/tcp)"
  SELECTOR_UID="$(selector_env_value AXIS_SELECTOR_UID trim)"
  if [ -n "$SELECTOR_UID" ]; then
    FROM[SELECTOR_UID]="env"
    [ -z "$SELECTOR_HELD" ] || [ "$SELECTOR_HELD" = "$SELECTOR_UID" ] \
      || die "the selector's port $SELECTOR_PORT is held by uid $(echo $SELECTOR_HELD), not --env AXIS_SELECTOR_UID=$SELECTOR_UID (kept from an earlier install, it goes with --unset AXIS_SELECTOR_UID)"
  else
    case "$(printf '%s' "$SELECTOR_HELD" | grep -c . || true)" in
      1) SELECTOR_UID="$SELECTOR_HELD"; FROM[SELECTOR_UID]=listening ;;
      0) [ "$PROFILE" = dev ] || die "nothing listens on the selector's port $SELECTOR_PORT, so who serves it is unknown: start Lemonade (systemctl start lemond), or give --env AXIS_SELECTOR_UID=<the uid it runs as>" ;;
      *) die "the selector's port $SELECTOR_PORT is held by more than one account (uids $(echo $SELECTOR_HELD)): stop the one that is not Lemonade" ;;
    esac
  fi
  if [ -n "$SELECTOR_UID" ]; then
    why="$(selector_uid_refusal "$SELECTOR_UID")"
    [ -z "$why" ] || die "the gateway would take the selector's answers from $why: run Lemonade under its own system account, or give --env AXIS_SELECTOR_UID=<that account's uid>"
  fi
fi
# Check the planned harness and the helper setting together, whatever
# --profile, before touching the installed services.
harness_check="$(mktemp)"
gateway_env "" "" "" > "$harness_check"
if ! reasons="$("$NODE" "$STACK/scripts/harness_env_check.mjs" "$harness_check" "--helper-developer-skills=$(developer_skills_mode)")"; then
  rm -f "$harness_check"
  die "the gateway would refuse to start: ${reasons//$'\n'/; }"
fi
rm -f "$harness_check"

# --- the plan, before anything changes ---
gitc(){ git -c safe.directory='*' -C "$STACK" "$@" 2>/dev/null; }
# A release (get-gas.sh) records its commit in .gas-ref; it is not a git tree.
if [ -f "$STACK/../.gas-ref" ]; then NEW_REF="$(cat "$STACK/../.gas-ref")"
else
  NEW_REF="$(gitc rev-parse --short=12 HEAD || echo "a tree outside git")"
  [ -z "$(gitc status --porcelain --untracked-files=no)" ] || NEW_REF="$NEW_REF with uncommitted changes"
fi
OLD_REF="$(cat "$OPT/.gas-ref" 2>/dev/null || echo "a commit it did not record")"
planned_catalog="" planned_servers=""
[ ! -s "${CATALOG:-$ETC/catalog.json}" ] || planned_catalog="$ETC/catalog.json"
[ -z "$servers_src" ] || planned_servers="$SERVERS"
PLANNED="$(gateway_env "$planned_catalog" "$ETC/defenseclaw.token" "$planned_servers")"
UNIT_LIST=(gas-broker gas-sandbox)
[ "$NO_DC" = 1 ] || UNIT_LIST+=(gas-policy)
[ "$PROXY" = 0 ] || UNIT_LIST+=(gas-cred)
UNIT_LIST+=(gas-gateway)
[ "${#APPROVERS[@]}" -eq 0 ] || UNIT_LIST+=(gas-approver)
plan(){ printf '  %-13s %s\n' "$1" "$2"; }
src(){ echo "(${FROM[$1]:-default})"; }
keys_of(){ local kv out=(); for kv in "$@"; do out+=("${kv%%=*}"); done; echo "${out[*]-}"; }
if [ "$MODE" = upgrade ]; then
  say "upgrade: the installed services, from $OLD_REF to $NEW_REF"
else
  say "fresh install, from $NEW_REF"
fi
plan "desk users" "${DESK_USERS[*]} $(src DESK_USER)"
plan "ledger key" "$LEDGER_KEY $(src LEDGER_KEY), TPM handle $TPM_HANDLE $(src TPM_HANDLE)"
plan "attestation key" "$ATTEST_KEY $(src ATTEST_KEY), TPM handle $ATTEST_HANDLE $(src ATTEST_HANDLE), measured into PCR 15"
plan "witness" "$WITNESS_URL $(src WITNESS_URL), key $WITNESS_PUB $(src WITNESS_PUB)"
plan "profile" "$PROFILE $(src PROFILE)"
if [ -n "$SELECTOR_UID" ]; then
  plan "selector" "answers taken from uid $SELECTOR_UID ($(getent passwd "$SELECTOR_UID" | cut -d: -f1)) on port $SELECTOR_PORT $(src SELECTOR_UID)"
elif [ -n "$SELECTOR_PORT" ]; then
  plan "selector" "port $SELECTOR_PORT not checked: nothing listens there (dev)"
else
  plan "selector" "not the LLM selector, so its port is not checked (dev)"
fi
plan "harness" "$HARNESS $(src HARNESS)"
plan "ports" "gateway $GW_PORT $(src GW_PORT)$([ "$NO_DC" = 1 ] || echo ", DefenseClaw $DC_API_PORT-$((DC_API_PORT + 1)) $(src DC_API_PORT)")$([ "$CRED" = 0 ] || echo ", git hop $CRED_PORT")"
plan "microVM" "$MICROVM $(src MICROVM)"
[ "$BWRAP_PROFILE" = 0 ] || plan "" "AppArmor blocks bubblewrap's user namespace: loads /etc/apparmor.d/bwrap-userns-restrict"
plan "DefenseClaw" "$([ "$NO_DC" = 1 ] && echo "none $(src NO_DC)" || echo "from $DC_TOOLS $(src DC_TOOLS)")"
plan "approvers" "${APPROVERS[*]:-none} $(src APPROVERS)"
[ "${#APPROVERS[@]}" -eq 0 ] || plan "self-approve" "$SELF_APPROVE $(src SELF_APPROVE)"
if [ -n "$CATALOG_SHOWN" ]; then plan "catalog" "$CATALOG_SHOWN $(src CATALOG)"
elif [ -s "$ETC/catalog.json" ]; then plan "catalog" "$ETC/catalog.json (installed)"
else plan "catalog" "none installed: the gateway's own, catalog/deskside.catalog.json (production)"; fi
plan "publish" "$([ "$CRED" = 1 ] && echo "GitHub App $APP_ID" || echo "no GitHub App")"
plan "MCP servers" "$([ -n "$servers_src" ] && echo "$SERVERS$([ -z "$SERVERS_FILE" ] || echo " from $SERVERS_FILE")" || echo none)"
plan "desk secrets" "$DESK_SECRETS $(src DESK_SECRETS)"
kept_keys="$(keys_of ${KEPT[@]+"${KEPT[@]}"})"
plan "settings" "kept: ${kept_keys:-none}"
[ "${#NEW_ENV[@]}" -eq 0 ] || plan "" "set by --env: $(keys_of "${NEW_ENV[@]}")"
[ "${#DROPPED[@]}" -eq 0 ] || plan "" "dropped: $(IFS=,; echo "${DROPPED[*]}" | sed 's/,/, /g')"
[ "${#OVERRIDES[@]}" -eq 0 ] || plan "" "kept, and in place of the installer's own value: ${OVERRIDES[*]}"
if [ "$MODE" = upgrade ]; then
  for k in $OWNED; do
    case " ${OVERRIDES[*]-} $(keys_of ${NEW_ENV[@]+"${NEW_ENV[@]}"}) " in *" $k "*) continue ;; esac
    was="$(env_last "$OLD_GW" "$k")" now="$(printf '%s\n' "$PLANNED" | sed -n "s/^$k=//p" | tail -1)"
    [ "$was" = "$now" ] || plan "" "the installer's $k: ${was:-unset} -> ${now:-unset}"
  done
  plan "services" "stopped while their files change, then started: ${UNIT_LIST[*]}"
  [ "$PROXY" = 1 ] || [ ! -f "$UNITS/gas-cred.service" ] || plan "" "gas-cred is removed: no GitHub App, no person server and --desk-secrets off"
else
  plan "services" "${UNIT_LIST[*]}"
fi
[ -z "$PROMOTE" ] || plan "ledger" "moves $PROMOTE to the broker"
# The broker is production on every install, including --profile dev. Test
# the files in that profile. Source anchors may live in the operator's home;
# verify them in the same root-owned form that the broker will read.
broker_authority_report(){
  (
    local staged
    staged="$(mktemp -d /tmp/gas-authority-check.XXXXXX)" || exit 1
    trap 'rm -rf -- "$staged"' EXIT
    install -m 0644 "$ANCHORS_SRC" "$staged/anchors.json" || exit 1
    export GAS_PROFILE=production GAS_AUTHORITY_MANIFEST="$MANIFEST_SRC" \
      GAS_AUTHORITY_ANCHORS="$staged/anchors.json" AXIS_POLICY_DIR="$HALO_DIR"
    if [ -n "$1" ]; then export AXIS_CATALOG="$1"; else unset AXIS_CATALOG; fi
    "$NODE" "$STACK/scripts/verify_authority_manifest.mjs" 2>&1
  )
}
# The broker reads policies from this tree and the catalog it will keep.
authority_catalog=""
if [ -n "$CATALOG" ]; then authority_catalog="$CATALOG"
elif [ -s "$ETC/catalog.json" ]; then authority_catalog="$ETC/catalog.json"
fi
authority_report="$(broker_authority_report "$authority_catalog")" || {
  named="$(printf '%s\n' "$authority_report" | sed -n 's/^\[authority\] FATAL: //p' | tr '\n' ';')"
  named="${named%;}"
  keep_pinned "$authority_catalog"
  die "the broker would refuse this tree: ${named:-$authority_report}. Sign a higher version over these files and pass that pair: $(sign_cmd "$authority_catalog")$pinned"
}
# The gateway refuses GAS_PROFILE=production without what productionGuard
# names. Ask it now, with the settings written below, so a refusal changes
# nothing; the token and the catalog's pin it checks are made further down.
if [ "$PROFILE" = production ]; then
  check="$(mktemp -d)"
  catalog_check=""
  if [ -s "${CATALOG:-$ETC/catalog.json}" ]; then
    catalog_check="$check/catalog.json"
    cp "${CATALOG:-$ETC/catalog.json}" "$catalog_check"
    "$NODE" --input-type=module -e "import { digestFile } from '$STACK/shared/policy_digest.js'; console.log(digestFile(process.argv[1]));" \
      "$catalog_check" > "$check/catalog.digest"
  fi
  : > "$check/defenseclaw.token"
  servers_check=""
  if [ -n "$servers_src" ]; then servers_check="$check/mcp-servers.json"; cp "$servers_src" "$servers_check"; fi
  # Root's copies in root's folder, as the anchors will be once installed.
  cp "$MANIFEST_SRC" "$check/authority.manifest.json"; cp "$MANIFEST_SRC.sig" "$check/authority.manifest.json.sig"
  cp "$ANCHORS_SRC" "$check/authority-anchors.json"
  chmod 0644 "$check/authority.manifest.json" "$check/authority.manifest.json.sig" "$check/authority-anchors.json"
  AUTHORITY_MANIFEST="$check/authority.manifest.json" AUTHORITY_ANCHORS="$check/authority-anchors.json" \
    gateway_env "$catalog_check" "$check/defenseclaw.token" "$servers_check" > "$check/gateway.env"
  if ! reasons="$("$NODE" "$STACK/scripts/production_env_check.mjs" "$check/gateway.env")"; then
    rm -rf "$check"
    die "the gateway would refuse GAS_PROFILE=production: ${reasons//$'\n'/; }. Give it what it names (--env AXIS_SELECTOR_MODEL=<the selector model>, ...), or install with --profile dev$([ "${#KEPT[@]}" -eq 0 ] || echo ". A setting kept from $OLD_GW ($(keys_of "${KEPT[@]}")) changes with --env KEY=VALUE, or goes with --unset KEY")"
  fi
  rm -rf "$check"
fi
if [ "$DRY_RUN" = 1 ]; then
  echo
  echo "dry run: nothing changed. The same command without --dry-run does the above."
  exit 0
fi

if [ "$BWRAP_PROFILE" = 1 ]; then
  say "AppArmor profile for bubblewrap"
  bash "$HALO_DIR/bwrap_userns.sh" --install || die "bubblewrap still cannot jail the microVMs (see above)"
fi

say "accounts"
# Earlier installs let every desk user read the gateway's /mcp token through
# gas-users. With more than one desk user that is a way into another's
# session, so the group is emptied: a session's token comes from the door.
if getent group gas-users >/dev/null; then
  for u in $(getent group gas-users | cut -d: -f4 | tr ',' ' '); do gpasswd -d "$u" gas-users >/dev/null; done
fi
getent group gas-audit >/dev/null || groupadd --system gas-audit
id gas >/dev/null 2>&1 || useradd --system --home-dir "$VAR" --no-create-home --shell /usr/sbin/nologin gas
id gas-broker >/dev/null 2>&1 || useradd --system --home-dir "$BROKER" --no-create-home --shell /usr/sbin/nologin gas-broker
id gas-sandbox >/dev/null 2>&1 || useradd --system --home-dir "$SANDBOX" --no-create-home --shell /usr/sbin/nologin gas-sandbox
id gas-policy >/dev/null 2>&1 || useradd --system --home-dir "$POLICY" --no-create-home --shell /usr/sbin/nologin gas-policy
[ "$PROXY" = 0 ] || id gas-cred >/dev/null 2>&1 || useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin gas-cred
# Earlier installs handed every socket to gas's own group, so each service
# that joined it could reach the others' sockets.
for u in gas-sandbox gas-cred gas-broker; do
  id "$u" >/dev/null 2>&1 && gpasswd -d "$u" gas >/dev/null 2>&1 || true
done
# A socket's group holds its server, which must be in it to give the socket
# that group, and its one client.
socket_group(){
  local g="$1" u; shift
  getent group "$g" >/dev/null || groupadd --system "$g"
  for u in "$@"; do usermod -aG "$g" "$u"; done
  for u in $(getent group "$g" | cut -d: -f4 | tr ',' ' '); do
    case " $* " in *" $u "*) ;; *) gpasswd -d "$u" "$g" >/dev/null ;; esac
  done
}
socket_group gas-helper-socket gas-sandbox gas
socket_group gas-broker-gateway gas-broker gas
socket_group gas-broker-helper gas-broker gas-sandbox
if [ "$PROXY" = 1 ]; then
  socket_group gas-broker-proxy gas-broker gas-cred
  socket_group gas-ticket-socket gas-cred gas
else
  socket_group gas-broker-proxy gas-broker
fi
if [ "${#APPROVERS[@]}" -gt 0 ]; then
  # install_approver.sh, later, keeps this account.
  id gas-approver >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gas-approver
  socket_group gas-broker-approver gas-broker gas-approver
else
  socket_group gas-broker-approver gas-broker
fi
# The gateway's channel: the helper splices the guest harness's HTTP to it.
if [ "$HARNESS" = vm ]; then
  socket_group gas-channel-socket gas gas-sandbox
elif getent group gas-channel-socket >/dev/null; then
  socket_group gas-channel-socket gas
fi
# The session door's group says who may open it; the kernel says who asked,
# and desk-users says which of them may start the session.
socket_group gas-session gas "${DESK_USERS[@]}"
# The same for the credential proxy's sign-in socket.
[ "$SIGNIN" = 0 ] || socket_group gas-signin gas-cred "${DESK_USERS[@]}"
for pair in /dev/kvm:gas-sandbox /dev/tpmrm0:gas-broker; do
  dev="${pair%%:*}" who="${pair#*:}"
  [ -e "$dev" ] || continue
  g="$(stat -c %G "$dev")"
  if [ "$g" = root ]; then echo "warning: $dev belongs to group root; $who cannot open it" >&2; continue; fi
  usermod -aG "$g" "$who"
  # Earlier installs gave the gateway's account the VMMs' group and the TPM's.
  if id -nG gas | tr ' ' '\n' | grep -qx "$g"; then gpasswd -d gas "$g" >/dev/null; fi
done
for u in "${DESK_USERS[@]}"; do usermod -aG gas-audit "$u"; done

say "stopping the services while their files change"
systemctl stop gas-gateway.service gas-cred.service gas-sandbox.service gas-policy.service 2>/dev/null || true
systemctl stop gas-broker.service 2>/dev/null || true
for p in ${ports[@]+"${ports[@]}"}; do
  if held="$(ss -ltnpH "sport = :$p" 2>/dev/null)" && [ -n "$held" ]; then
    die "port $p is still in use with the services stopped: $held"
  fi
done

say "code in $OPT (root-owned, read-only)"
rm -rf "$OPT.new"
install -d -m 0755 "$OPT.new" "$OPT.new/bin" "$OPT.new/stack" "$OPT.new/microvm"
tar -C "$STACK" --exclude=./isolation_sandbox/target --exclude=./.git \
  --exclude='./*.db' --exclude='./*.db-wal' --exclude='./*.db-shm' --exclude='./*.wallet.json' --exclude='./*.state' \
  -cf - . | tar -C "$OPT.new/stack" --no-same-owner -xf -
install -m 0755 "$NODE" "$OPT.new/bin/node"
install -m 0755 "$STACK/platforms/halo/gas.sh" "$OPT.new/bin/gas"
install -m 0755 "$HELPER" "$OPT.new/bin/sandbox-helper"
install -m 0755 "$MICROVM/firecracker" "$OPT.new/microvm/firecracker"
install -m 0644 "$MICROVM/vmlinux" "$OPT.new/microvm/vmlinux"
install -m 0644 "$MICROVM/rootfs.ext4" "$OPT.new/microvm/rootfs.ext4"
# The file applier's hardening (shared/peercred.js compilePeercred).
cc -O2 -std=c11 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie \
  -Wl,-z,relro,-z,now -o "$OPT.new/bin/gas-peercred" "$STACK/shared/peercred.c"
echo "$NEW_REF" > "$OPT.new/.gas-ref"
if [ "$HARNESS" = vm ]; then
  install -m 0755 "$CHANNEL_BIN" "$OPT.new/bin/axis-channel"
  install -m 0644 "$(dirname "$HELPER")/libaxis_channel.so" "$OPT.new/bin/libaxis_channel.so"
  # Dereferenced: the helper (ProtectHome) reads it from here, not the desk user's home.
  cp -rL "$HARNESS_TREE" "$OPT.new/microvm/claude-harness"
fi
if [ "$NO_DC" = 0 ]; then
  install -m 0755 "$DC_TOOLS/bin/defenseclaw-gateway" "$OPT.new/bin/defenseclaw-gateway"
  install -d -m 0755 "$OPT.new/repos/defenseclaw"
  cp -r "$DC_TOOLS/repos/defenseclaw/policies" "$OPT.new/repos/defenseclaw/policies"
fi
chown -R root:root "$OPT.new"
chmod -R u+rwX,go+rX,go-w "$OPT.new"
rm -rf "$OPT.old"
[ ! -d "$OPT" ] || mv "$OPT" "$OPT.old"
mv "$OPT.new" "$OPT"
rm -rf "$OPT.old"
# The desk's people run gas from their PATH; a gas that is not this one stays.
GAS_CMD="$OPT/bin/gas"
if [ ! -e "$GAS_LINK" ] && [ ! -L "$GAS_LINK" ] || [ "$(readlink "$GAS_LINK" 2>/dev/null)" = "$OPT/bin/gas" ]; then
  ln -sfn "$OPT/bin/gas" "$GAS_LINK"
  GAS_CMD=gas
else
  echo "warning: $GAS_LINK is not GAS's; the gas command is $OPT/bin/gas" >&2
fi

say "config in $ETC"
install -d -m 0755 "$ETC"
write_desk_users "$ETC/desk-users" "${DESK_USERS[@]}"
chown root:root "$ETC/desk-users"
if [ "$(realpath "$LEDGER_KEY")" = "$ETC" ]; then
  chown gas-broker:gas-broker "$ETC/ledger-key.auth"; chmod 0600 "$ETC/ledger-key.auth"; chmod 0644 "$ETC/ledger-key.pub.pem"
else
  install -o gas-broker -g gas-broker -m 0600 "$LEDGER_KEY/ledger-key.auth" "$ETC/ledger-key.auth"
  install -m 0644 "$LEDGER_KEY/ledger-key.pub.pem" "$ETC/ledger-key.pub.pem"
  if cmp -s "$LEDGER_KEY/ledger-key.auth" "$ETC/ledger-key.auth"; then
    rm -f "$LEDGER_KEY/ledger-key.auth"
    echo "moved ledger-key.auth into $ETC: with it, a desk user could sign checkpoints with the ledger key"
  fi
fi
[ "$(realpath "$WITNESS_PUB")" = "$ETC/witness-key.pub.pem" ] || install -m 0644 "$WITNESS_PUB" "$ETC/witness-key.pub.pem"
if [ "$(realpath "$ATTEST_KEY")" != "$ETC" ]; then
  for f in attest-ak.pub attest-ek.pub attest-ek.crt; do
    if [ -s "$ATTEST_KEY/$f" ]; then install -o root -g root -m 0644 "$ATTEST_KEY/$f" "$ETC/$f"; else rm -f "$ETC/$f"; fi
  done
fi
chown root:root "$ETC/attest-ak.pub" "$ETC/attest-ek.pub"
chmod 0644 "$ETC/attest-ak.pub" "$ETC/attest-ek.pub"
# Root's alone, in folders only root can change: production refuses anchors
# anyone else could have written (shared/authority_manifest.js).
install -d -o root -g root -m 0755 "$ETC/authority" "$ETC/trust"
if [ "$(realpath "$MANIFEST_SRC")" != "$AUTHORITY_MANIFEST" ]; then
  install -o root -g root -m 0644 "$MANIFEST_SRC.sig" "$AUTHORITY_MANIFEST.sig.new"
  install -o root -g root -m 0644 "$MANIFEST_SRC" "$AUTHORITY_MANIFEST.new"
  mv "$AUTHORITY_MANIFEST.sig.new" "$AUTHORITY_MANIFEST.sig"; mv "$AUTHORITY_MANIFEST.new" "$AUTHORITY_MANIFEST"
fi
[ "$(realpath "$ANCHORS_SRC")" = "$AUTHORITY_ANCHORS" ] || install -o root -g root -m 0644 "$ANCHORS_SRC" "$AUTHORITY_ANCHORS"
chown root:root "$AUTHORITY_MANIFEST" "$AUTHORITY_MANIFEST.sig" "$AUTHORITY_ANCHORS"
chmod 0644 "$AUTHORITY_MANIFEST" "$AUTHORITY_MANIFEST.sig" "$AUTHORITY_ANCHORS"
token(){ [ -s "$1" ] || (umask 077; od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$1"); }
token "$ETC/mcp-token"; chown root:root "$ETC/mcp-token"; chmod 0600 "$ETC/mcp-token"
if [ "$NO_DC" = 0 ]; then token "$ETC/defenseclaw.token"; chown gas:gas "$ETC/defenseclaw.token"; chmod 0600 "$ETC/defenseclaw.token"; fi
if [ -n "$CATALOG" ]; then install -m 0644 "$CATALOG" "$ETC/catalog.json.new"; mv "$ETC/catalog.json.new" "$ETC/catalog.json"; fi
if [ -s "$ETC/catalog.json" ]; then
  chown root:root "$ETC/catalog.json"; chmod 0644 "$ETC/catalog.json"
  "$OPT/bin/node" --input-type=module -e "import { digestFile } from '$OPT/stack/shared/policy_digest.js'; console.log(digestFile(process.argv[1]));" \
    "$ETC/catalog.json" > "$ETC/catalog.digest"
  chmod 0644 "$ETC/catalog.digest"
fi
# Root's alone: it says where a person's token may go.
if [ "$SERVERS_FILE" = none ]; then rm -f "$SERVERS"
elif [ -n "$SERVERS_FILE" ]; then install -m 0644 "$SERVERS_FILE" "$SERVERS.new"; mv "$SERVERS.new" "$SERVERS"; fi
[ ! -s "$SERVERS" ] || { chown root:root "$SERVERS"; chmod 0644 "$SERVERS"; }
if [ "$CRED" = 1 ]; then
  if [ -n "$APP_KEY" ] && [ "$(realpath "$APP_KEY")" != "$ETC/github-app.pem" ]; then
    install -o gas-cred -g gas-cred -m 0600 "$APP_KEY" "$ETC/github-app.pem"
    if cmp -s "$APP_KEY" "$ETC/github-app.pem"; then
      rm -f "$APP_KEY"
      echo "moved the App key into $ETC: with it, a desk user could mint push tokens for the App's repositories"
    fi
  fi
  chown gas-cred:gas-cred "$ETC/github-app.pem"; chmod 0600 "$ETC/github-app.pem"
  {
    echo "# Written by install_service_accounts.sh; re-run it to change this."
    echo "GITHUB_APP_ID=$APP_ID"
    echo "GITHUB_APP_INSTALLATION_ID=$APP_INSTALL"
    echo "CREDENTIAL_PROXY_PORT=$CRED_PORT"
  } > "$CRED_ENV.new"
  chmod 0644 "$CRED_ENV.new"; mv "$CRED_ENV.new" "$CRED_ENV"
fi

installed_catalog=""
[ ! -s "$ETC/catalog.json" ] || installed_catalog="$ETC/catalog.json"
broker_env "$installed_catalog" > "$ETC/broker.env.new"
chmod 0600 "$ETC/broker.env.new"; mv "$ETC/broker.env.new" "$ETC/broker.env"

installed_servers=""
[ ! -s "$SERVERS" ] || installed_servers="$SERVERS"
gateway_env "$installed_catalog" "$ETC/defenseclaw.token" "$installed_servers" > "$ETC/gateway.env.new"
chmod 0600 "$ETC/gateway.env.new"
# The settings came over in EXTRA_ENV (kept_env); what the new file lacks is
# what --unset dropped or the installer no longer writes.
if [ -f "$ETC/gateway.env" ]; then
  keys(){ sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$1" | sort -u; }
  dropped="$(comm -23 <(keys "$ETC/gateway.env") <(keys "$ETC/gateway.env.new") | tr '\n' ' ')"
  install -m 0600 "$ETC/gateway.env" "$ETC/gateway.env.previous"
  [ -z "$dropped" ] || echo "not in the new gateway.env: ${dropped% }; the old file is $ETC/gateway.env.previous"
fi
mv "$ETC/gateway.env.new" "$ETC/gateway.env"

# "broker": every exec carries the broker's run receipt, the start gate's
# probe calls too (scripts/probe_envelope_policies.mjs).
# --harness vm: the helper splices each VM's harness HTTP to the gateway's
# channel, and gives it the Claude tree as its read-only harness drive, sized
# as scripts/halo_claude_harness_vm_e2e.sh sizes it.
harness_json="" harness_backend=""
if [ "$HARNESS" = vm ]; then
  tree_mib="$(du -sm "$OPT/microvm/claude-harness" | cut -f1)"
  harness_mib=$((tree_mib + 128))
  [ "$harness_mib" -ge 512 ] || harness_mib=512
  mem_mib=1024
  [ "$tree_mib" -le 200 ] || mem_mib=2048
  harness_json="
  \"harness_http_unix\": \"$CHANNEL_DIR/http.sock\","
  harness_backend="
    \"harness_source\": \"$OPT/microvm/claude-harness\",
    \"harness_size_mib\": $harness_mib,
    \"mem_mib\": $mem_mib,"
fi
cat > "$ETC/sandbox-helper.json" <<EOF
{
  "control_socket": "/run/gas-sandbox/helper.sock",
  "control_socket_group": $(gid_of gas-helper-socket),
  "allowed_uids": [$(id -u gas)],
  "broker": { "socket": "/run/gas-broker/helper.sock", "uid": $(id -u gas-broker) },
  "state_dir": "$SANDBOX/vms",
  "export_root": "$SANDBOX/exports",
  "require_enforcement": true,
  "profile": "high_assurance",$harness_json
  "backend": {$harness_backend$(helper_developer_skills_json)
    "kind": "firecracker",
    "firecracker_bin": "$OPT/microvm/firecracker",
    "kernel": "$OPT/microvm/vmlinux",
    "kernel_sha256": "$(sha256sum "$OPT/microvm/vmlinux" | cut -d' ' -f1)",
    "rootfs": "$OPT/microvm/rootfs.ext4",
    "rootfs_sha256": "$(sha256sum "$OPT/microvm/rootfs.ext4" | cut -d' ' -f1)",
    "snapshot_template": true
  }
}
EOF
chmod 0644 "$ETC/sandbox-helper.json"

say "the ledger in $BROKER, state in $VAR, the microVMs in $SANDBOX, snapshots in $AUDIT"
install -d -o gas-broker -g gas-broker -m 0700 "$BROKER"
install -d -o gas -g gas -m 0700 "$VAR"
install -d -o gas-sandbox -g gas-sandbox -m 0700 "$SANDBOX"
# The helper kept its VMs here while it ran as gas; it recreates them at start.
rm -rf "$VAR/sandbox"
install -d -o gas-broker -g gas-audit -m 2750 "$AUDIT"
chown -R gas-broker:gas-audit "$AUDIT"

if [ "$NO_DC" = 0 ]; then
  say "DefenseClaw for gas-policy in $POLICY"
  install -d -o gas-policy -g gas-policy -m 0700 "$POLICY"
  HALO_TOOLS="$OPT" DEFENSECLAW_HOME="$POLICY" DEFENSECLAW_OWNER=gas-policy DC_PORT="$DC_API_PORT" DC_GUARDRAIL_PORT="$((DC_API_PORT + 1))" \
    bash "$OPT/stack/platforms/halo/start_defenseclaw.sh" --write-config
  chown gas-policy:gas-policy "$POLICY/home"
  chown -R root:gas-policy "$POLICY/policies" "$POLICY/config.yaml"
  chmod -R u+rwX,g+rX,g-w,o-rwx "$POLICY/policies"; chmod 0640 "$POLICY/config.yaml"
fi

is_ledger(){ [ -f "$1" ] && head -c 15 "$1" | grep -q "SQLite format"; }
if [ -n "$PROMOTE" ]; then
  say "moving the ledger at $PROMOTE in"
  bash "$OPT/stack/platforms/halo/promote_ledger.sh" "$PROMOTE"
elif is_ledger "$VAR/audit.db"; then
  # An earlier install's gateway wrote it; past this, its path is a tombstone.
  is_ledger "$BROKER/audit.db" && die "both $VAR/audit.db and $BROKER/audit.db are ledgers; keep one (promote_ledger.sh)"
  say "moving the gateway's ledger to the broker"
  bash "$OPT/stack/platforms/halo/promote_ledger.sh" "$VAR/audit.db"
fi

say "systemd units"
HARDEN="NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077
LimitCORE=0
CapabilityBoundingSet=
LockPersonality=yes
ProtectKernelModules=yes"

cat > "$UNITS/gas-broker.service" <<EOF
[Unit]
Description=GAS broker (the ledger's only writer: run receipts, ticket and apply checks, checkpoints)
After=network.target

[Service]
User=gas-broker
Group=gas-broker
RuntimeDirectory=gas-broker
RuntimeDirectoryMode=0755
WorkingDirectory=$BROKER
EnvironmentFile=$ETC/broker.env
Environment=PATH=$OPT/bin:/usr/bin:/bin
ExecStart=$OPT/bin/node $OPT/stack/broker/brokerd.mjs
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure
ReadWritePaths=$BROKER $AUDIT
ProtectControlGroups=yes
RestrictSUIDSGID=yes
$HARDEN

[Install]
WantedBy=multi-user.target
EOF

cat > "$UNITS/gas-sandbox.service" <<EOF
[Unit]
Description=GAS session sandbox helper (Firecracker microVMs)
Wants=gas-broker.service
After=network.target gas-broker.service

[Service]
User=gas-sandbox
Group=gas-sandbox
RuntimeDirectory=gas-sandbox
RuntimeDirectoryMode=0711
Environment=RUST_LOG=info
ExecStart=$OPT/bin/sandbox-helper --config $ETC/sandbox-helper.json
Restart=on-failure
ReadWritePaths=$SANDBOX
# No RestrictSUIDSGID here: its filter answers openat2 with ENOSYS, and bubblewrap
# then cannot build the Firecracker jail ("Can't mkdir parents for /dev").
$HARDEN

[Install]
WantedBy=multi-user.target
EOF

if [ "$NO_DC" = 0 ]; then
cat > "$UNITS/gas-policy.service" <<EOF
[Unit]
Description=GAS policy authority (DefenseClaw)
After=network.target

[Service]
User=gas-policy
Group=gas-policy
Environment=DEFENSECLAW_HOME=$POLICY
Environment=HOME=$POLICY/home
LoadCredential=token:$ETC/defenseclaw.token
ExecStart=/bin/sh $OPT/stack/platforms/halo/defenseclaw_service.sh
Restart=on-failure
ReadWritePaths=$POLICY
ProtectControlGroups=yes
RestrictSUIDSGID=yes
$HARDEN

[Install]
WantedBy=multi-user.target
EOF
fi

if [ "$PROXY" = 1 ]; then
cat > "$UNITS/gas-cred.service" <<EOF
[Unit]
Description=GAS credential proxy (the GitHub App key, people's sign-ins to outside MCP servers, desk servers' header values)
Wants=network-online.target gas-broker.service
After=network-online.target gas-broker.service

[Service]
User=gas-cred
Group=gas-cred
RuntimeDirectory=gas-cred
RuntimeDirectoryMode=0711
$([ "$SIGNIN" = 0 ] || printf 'StateDirectory=gas-cred\nStateDirectoryMode=0700')
$([ "$CRED" = 0 ] || echo "EnvironmentFile=$CRED_ENV")
$(cred_env | sed 's/^/Environment=/')
ExecStart=$OPT/bin/node $OPT/stack/scripts/credential_proxy_server.mjs
Restart=on-failure
RestartSec=5
ProtectControlGroups=yes
RestrictSUIDSGID=yes
$HARDEN

[Install]
WantedBy=multi-user.target
EOF
else
  systemctl disable --now gas-cred.service 2>/dev/null || true
  rm -f "$UNITS/gas-cred.service"
fi

cat > "$UNITS/gas-gateway.service" <<EOF
[Unit]
Description=GAS gateway (inference and /mcp; the ledger through the broker)
Requires=gas-broker.service gas-sandbox.service$([ "$NO_DC" = 1 ] || echo " gas-policy.service")
$([ "$PROXY" = 0 ] || echo "Wants=gas-cred.service")
After=network.target gas-broker.service gas-sandbox.service$([ "$NO_DC" = 1 ] || echo " gas-policy.service")$([ "$PROXY" = 0 ] || echo " gas-cred.service")$([ "${#APPROVERS[@]}" -eq 0 ] || echo " gas-approver.service")

[Service]
User=gas
Group=gas
RuntimeDirectory=gas-session$([ "$HARNESS" != vm ] || echo " ${CHANNEL_DIR#/run/}")
RuntimeDirectoryMode=0711
WorkingDirectory=$VAR
EnvironmentFile=$ETC/gateway.env
Environment=PATH=$OPT/bin:/usr/bin:/bin
LoadCredential=mcp-token:$ETC/mcp-token
$([ "$HARNESS" != vm ] || echo "Environment=GAS_SESSION_ENDS_WITH_HARNESS=on")
ExecStart=/bin/bash $OPT/stack/gateway/run_unified.sh
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=always
RestartSec=1
ReadWritePaths=$VAR
ProtectControlGroups=yes
RestrictSUIDSGID=yes
$HARDEN

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload

if [ "${#APPROVERS[@]}" -gt 0 ]; then
  say "approver for gas"
  GAS_PEERCRED_BIN="$OPT/bin/gas-peercred" NODE="$OPT/bin/node" STACK="$OPT/stack" REQUESTER_GROUP=gas-session APPROVER_SELF_APPROVE="$SELF_APPROVE" \
    APPROVER_BROKER_SOCKET=/run/gas-broker/approver.sock GAS_BROKER_UID="$(uid_of gas-broker)" \
    bash "$OPT/stack/platforms/halo/install_approver.sh" gas "${APPROVERS[@]}"
  systemctl restart gas-approver.service
fi

say "starting"
# A service that never gets ready fails the install, after what it logged and
# after the others have been started too: it ends with every unit's state.
FAILED=()
not_ready(){
  systemctl --no-pager --lines=20 status "$1.service" || true
  echo "install_service_accounts: $1 did not get ready: $2 (journalctl -u $1)" >&2
  FAILED+=("$1")
}
failed(){ case " ${FAILED[*]-} " in *" $1 "*) return 0 ;; esac; return 1; }
wait_for(){ # UNIT TRIES TEST...: TEST passes within TRIES x 0.2 s, while UNIT runs
  local unit="$1" tries="$2"; shift 2
  for _ in $(seq 1 "$tries"); do
    "$@" && return 0
    systemctl is-active --quiet "$unit.service" || break
    sleep 0.2
  done
  "$@"
}
units_state(){
  local u
  for u in "${UNIT_LIST[@]}"; do printf '  %-13s %s\n' "$u" "$(systemctl is-active "$u.service" 2>/dev/null || true)"; done
}
systemctl enable --now gas-broker.service || true
# The broker serves once the ledger is checked against its log and the witness.
wait_for gas-broker 150 test -S /run/gas-broker/gateway.sock \
  || not_ready gas-broker "no /run/gas-broker/gateway.sock"
systemctl enable --now gas-sandbox.service || true
# The helper binds its socket after it has built the snapshot template (and
# with --harness vm the harness drive), which takes 20 to 30 s on a nested-KVM
# host: up to two minutes while it runs.
wait_for gas-sandbox 600 test -S /run/gas-sandbox/helper.sock \
  || not_ready gas-sandbox "no /run/gas-sandbox/helper.sock"
if [ "$NO_DC" = 0 ]; then
  systemctl enable --now gas-policy.service || true
  wait_http "http://127.0.0.1:$DC_API_PORT/health" 100 "systemctl is-active --quiet gas-policy.service" \
    || not_ready gas-policy "nothing answers on http://127.0.0.1:$DC_API_PORT/health"
fi
if [ "$PROXY" = 1 ]; then
  systemctl enable --now gas-cred.service || true
  cred_ready(){ [ -S /run/gas-cred/ticket.sock ] && { [ "$SIGNIN" = 0 ] || [ -S /run/gas-cred/signin.sock ]; }; }
  if ! wait_for gas-cred 75 test -S /run/gas-cred/ticket.sock; then not_ready gas-cred "no /run/gas-cred/ticket.sock"
  elif ! wait_for gas-cred 75 cred_ready; then not_ready gas-cred "no /run/gas-cred/signin.sock"; fi
fi
# With --harness vm the gateway serves only its channel socket.
if [ "$HARNESS" = vm ]; then
  gw_where="$CHANNEL_DIR/http.sock"
  gw_ask=(--unix-socket "$gw_where" http://localhost/mcp)
else
  gw_where="http://127.0.0.1:$GW_PORT"
  gw_ask=("$gw_where/mcp")
fi
needs=()
for u in gas-broker gas-sandbox gas-policy; do ! failed "$u" || needs+=("$u"); done
if [ "${#needs[@]}" -gt 0 ]; then
  systemctl enable gas-gateway.service
  echo "install_service_accounts: gas-gateway not started: it requires ${needs[*]}" >&2
  FAILED+=(gas-gateway)
else
  systemctl enable --now gas-gateway.service || true
  if ! wait_for gas-gateway 150 curl -s -m 1 -o /dev/null "${gw_ask[@]}"; then
    not_ready gas-gateway "nothing answers /mcp on $gw_where"
  elif [ "$HARNESS" = vm ]; then
    got="$(stat -c '%U %G %a' "$CHANNEL_DIR" "$gw_where" "$CHANNEL_DIR/private" | paste -sd ' ' -)"
    if [ "$got" != "gas gas-channel-socket 710 gas gas-channel-socket 660 gas gas 700" ]; then
      not_ready gas-gateway "$CHANNEL_DIR, its http.sock and private/ are '$got', not gas:gas-channel-socket 0710 and 0660, and gas:gas 0700"
    elif [ ! -S "$CHANNEL_DIR/private/mint.sock" ]; then
      not_ready gas-gateway "axis-channel did not bind $CHANNEL_DIR/private/mint.sock"
    fi
  fi
fi
if [ "${#FAILED[@]}" -gt 0 ]; then
  echo
  echo "services:"
  units_state
  die "not ready: ${FAILED[*]}. The files are in place (the old gateway.env is $ETC/gateway.env.previous); fix what the log above names, then run this again with --upgrade"
fi
systemctl --no-pager --lines=8 status gas-gateway.service || true

cat <<EOF

GAS runs as protected services (GAS_LAYOUT=system), $([ "$MODE" = upgrade ] && echo "upgraded from $OLD_REF to $NEW_REF" || echo "installed from $NEW_REF").
$(units_state)
  settings    kept: ${kept_keys:-none}$([ "${#NEW_ENV[@]}" -eq 0 ] || echo "; set by --env: $(keys_of "${NEW_ENV[@]}")")
$(if [ "$HARNESS" = vm ]; then
  echo "  gateway     $gw_where (no TCP port; gas and gas-sandbox only)    logs: journalctl -u gas-gateway -f"
else
  echo "  gateway     $gw_where    logs: journalctl -u gas-gateway -f"
fi)
  ledger      $BROKER/audit.db, written by gas-broker alone    logs: journalctl -u gas-broker -f
$(if [ "$HARNESS" = vm ]; then
  echo "  harness     vm: the session microVM starts $(printf '%s' "$HARNESS_ARGV" | cut -c1-60)... as uid 10000"
  echo "              once a desk user starts the session (HARNESS_IN_VM=1; --harness-argv to change it)"
else
  echo "  harness     host: Claude Code runs on this machine as the desk user who started the session, its tool calls in the session microVM (HARNESS_IN_VM=0)"
fi)
$(if [ "$CRED" = 1 ]; then
  echo "  publish     gas-cred holds the App key for $dest; git hop 127.0.0.1:$CRED_PORT, logs: journalctl -u gas-cred -f"
else
  echo "  publish     none: no GitHub App (--github-app-id, --github-app-installation, --github-app-key)"
fi)
$(if [ "$PERSON" = 1 ]; then
  echo "  sign-in     as a desk user (${DESK_USERS[*]}), once per \"auth\": \"person\" server, before the session that uses it:"
  echo "              $OPT/bin/node $OPT/stack/scripts/gas_signin.mjs <server>   (and --status, --signout <server>)"
  echo "              (group gas-signin: log in again first; gas-cred keeps the tokens in /var/lib/gas-cred)"
fi)
  desk MCP    as a desk user: $OPT/bin/node $OPT/stack/scripts/gas_mcp.mjs add --name <name> --url https://...$([ "$DESK" = 0 ] || echo " [--header <name>]")
              (and list, remove --name <name>); a mid-session add needs GAS_DESK_MCP_ORIGINS in gateway.env (--env)$([ "$DESK" = 1 ] || echo "
              --desk-secrets on lets a desk server take a header such as an API key")
$(if [ "$HARNESS" = vm ] && harness_on_terminal "$HARNESS_ARGV"; then
  echo "  claude      as a desk user: $GAS_CMD claude    starts the session and puts the terminal on"
  echo "              Claude Code in the session microVM; Ctrl-Space (or GAS_DETACH_KEY=ctrl-], say) detaches,"
  echo "              $GAS_CMD claude attaches again"
  echo "              ($GAS_CMD status: the services and the session; $GAS_CMD log: what it did;"
  echo "              approvers: $GAS_CMD approve; $GAS_CMD help lists them all)"
fi)
  session     as a desk user (${DESK_USERS[*]}): $OPT/bin/node $OPT/stack/scripts/session_door.mjs start --door /run/gas-session/door.sock
              (group gas-session: log in again first; the gateway runs nothing until then,
              and the session is the account the kernel names; --new-work for new work
              or --resume <root> for one of that account's while the ledger holds live work;
              gas claude takes the same two. One gateway is one session: another desk user
              is refused while it is live)
$(if [ "$HARNESS" = vm ]; then
  echo "  token       the gateway gives the session's own token to the harness in the session microVM;"
  echo "              with no TCP port, nothing on this machine reaches /mcp or the model route,"
  echo "              and $ETC/mcp-token opens nothing once the session has started"
else
  echo "  token       the start above writes the session's own token to \$XDG_RUNTIME_DIR/gas-session-token"
  echo "              (0600; --token-file to choose). It is the /mcp bearer, and model calls need"
  echo "              it too, so a client sends ANTHROPIC_AUTH_TOKEN=\"\$(cat \$XDG_RUNTIME_DIR/gas-session-token)\""
  echo "              with ANTHROPIC_BASE_URL=http://127.0.0.1:$GW_PORT, or gets 401 (and every"
  echo "              call gets 403 session_not_started until the session is started, above)."
  echo "              Another desk user gets no token for this session, and $ETC/mcp-token opens nothing"
fi)
  another     sudo bash $OPT/stack/platforms/halo/install_service_accounts.sh --add-desk-user <user>
              adds a desk user without a re-install; that account logs in again
  upgrade     from a newer checkout: ./install.sh --toolchain, then
              sudo NODE="\$(command -v node)" bash stack/platforms/halo/install_service_accounts.sh --upgrade [--dry-run]
  snapshots   $AUDIT/audit.db (group gas-audit), e.g.
              AUDIT_DB=$AUDIT/audit.db LEDGER_WITNESS_URL=$WITNESS_URL node $OPT/stack/scripts/ledger_checkpoint.mjs verify
  check it    as a desk user: GAS_PORT=$GW_PORT bash $OPT/stack/platforms/halo/probe_service_accounts.sh
EOF
