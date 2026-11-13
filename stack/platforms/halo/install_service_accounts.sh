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
#     --desk-user <user> --ledger-key <dir> --witness-url <url> --witness-pubkey <file> \
#     --authority-manifest <manifest.json> --authority-anchors <anchors.json> \
#     [--tpm-handle 0x81010021] [--microvm <dir>] [--helper <sandbox-helper>] \
#     [--defenseclaw <halo-toolchain dir> | --no-defenseclaw] [--approver <user>]... \
#     [--port 13400] [--defenseclaw-port 18970] [--promote <old AUDIT_DB>] [--env KEY=VALUE]... \
#     [--github-app-id <id> --github-app-installation <id> --github-app-key <pem>] \
#     [--catalog <catalog.json>] [--cred-port 13410] [--mcp-servers <servers.json>] \
#     [--profile production|dev] [--harness host|vm]
#   sudo bash stack/platforms/halo/install_service_accounts.sh --uninstall
#
# Run it from a checkout you trust, after `npm ci` and the microVM build: it
# copies this stack. Re-run it to update; it keeps the ledger, the tokens, the
# GitHub App and the catalog. --port is the gateway's loopback port,
# --defenseclaw-port DefenseClaw's API (its guardrail proxy takes the next
# port), --cred-port the credential proxy's git hop; all must be free. A
# service that does not get ready fails the install, DefenseClaw included:
# gas-policy must answer /health (as start_defenseclaw.sh waits) before the
# gateway starts.
#
# The gateway runs GAS_PROFILE=production, as the broker does: before anything
# changes the installer asks the gateway's production check about the settings
# it would write, and refuses with what it names. Production needs DefenseClaw
# (so not --no-defenseclaw) and --env AXIS_SELECTOR_MODEL=<the selector model>;
# a --catalog is pinned when it is installed. --profile dev runs the
# gateway with the development defaults instead, for a test install; the
# broker stays production. --env goes to gateway.env, and a setting the broker
# enforces (GAS_DELEGATE_*, AXIS_LEASE_TTL_SEC, AXIS_POLICY*, BROKER_RECEIPT_TTL_S,
# LEDGER_*) to broker.env as well (service_env.sh). --env cannot set
# GAS_PROFILE: only --profile does, or a later line would turn the production
# check off.
#
# --harness says where the harness runs. vm, the default, has the session
# microVM start it; the installed services cannot run that yet (the helper,
# as gas-sandbox, cannot reach the gateway's channel socket, and the gateway
# binds no TCP port for the readiness check), so it is refused. host runs
# Claude Code on this machine as --desk-user, its tool calls in the session
# microVM (HARNESS_IN_VM=0). A re-run without --harness keeps host if the last
# install wrote it. --env cannot set HARNESS_IN_VM or HARNESS_ARGV, and the
# gateway's own start-up check runs before anything changes, whatever --profile.
#
# Publishing to GitHub needs a GitHub App: its id, its installation id and its
# private key, and a --catalog whose github egress row names the repository and
# its repository_id. The credential proxy then runs as gas-cred: neither the
# desk user nor the gateway's account can read the key or the proxy's memory,
# and only gas can ask it for tickets. Without an App there is no publish.
#
# The broker and the gateway trust the catalog and the policies only as a
# signed authority manifest names them (shared/authority_manifest.js), and the
# broker, always production, mints nothing without one. --authority-manifest is
# the manifest, with its .sig beside it, and --authority-anchors the keys that
# may sign it; scripts/sign_authority_manifest.mjs makes both, over the catalog
# and the policies as this install will have them. The installer checks the
# signature before anything changes, and a re-run without the two keeps the
# installed pair; --env cannot set GAS_AUTHORITY_MANIFEST or GAS_AUTHORITY_ANCHORS.
#
# --mcp-servers is the GAS_MCP_SERVERS list (gateway/outside_mcp.js), kept as
# /etc/gas/mcp-servers.json for the gateway and the credential proxy alike; a
# re-run keeps it, and --mcp-servers none removes it. An
# HTTP server in it with "auth": "person" is reached with the token of whoever
# started the session: the desk user signs in to it once, on the host
# (scripts/gas_signin.mjs), and gas-cred keeps the tokens in /var/lib/gas-cred,
# with or without an App.
#
# Creates:
#   /opt/gas            root, read-only: this stack (no Rust build, no ledgers), its
#                       node_modules, Node, sandbox-helper, the microVM artifacts,
#                       DefenseClaw and its rule packs
#   /etc/gas            root: gateway.env and broker.env (0600, systemd reads them),
#                       sandbox-helper.json, ledger-key.auth (gas-broker, 0600; the copy
#                       in --ledger-key is removed), mcp-token (root:gas-users, 0640),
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
#   /var/lib/gas-cred   gas-cred, 0700: people's tokens for "auth": "person" servers
#   accounts            gas (gateway), gas-broker (the broker: the ledger's only writer;
#                       joins the TPM group), gas-sandbox (sandbox helper and its
#                       Firecracker VMMs; joins the kvm group), gas-policy (DefenseClaw),
#                       gas-cred (the credential proxy); groups gas-users (may read the
#                       /mcp token) and gas-audit (may read snapshots), both given to
#                       --desk-user
#   socket groups       one per socket, holding its server and its one client:
#                       gas-helper-socket (helper; gas), gas-broker-gateway (broker; gas),
#                       gas-broker-helper (broker; gas-sandbox), gas-broker-proxy (broker;
#                       gas-cred), gas-ticket-socket (credential proxy; gas). Node cannot
#                       see a unix-socket caller's uid, so the group is the whole check.
#   session door        /run/gas-session/door.sock (gas:gas-session, 0660), where
#                       --desk-user starts the gateway's session: gas-session holds gas
#                       and --desk-user, and the gateway reads which uid asked with
#                       SO_PEERCRED through /opt/gas/bin/gas-peercred (built here from
#                       stack/shared/peercred.c). The session is that account's.
#   sign-in             /run/gas-cred/signin.sock (gas-cred:gas-signin, 0660), with a person
#                       server: gas-signin holds gas-cred and --desk-user, and the proxy
#                       reads who signs in the same way
#   units               gas-broker, gas-sandbox, gas-policy, gas-gateway, gas-cred with an
#                       App or a person server, and gas-approver (install_approver.sh)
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
# witness enrollment stay. --promote moves an existing single-user ledger in
# (promote_ledger.sh, freeze §8.6); stop its gateway with Ctrl-C first. A
# ledger an earlier install gave the gateway moves to the broker the same way.
set -euo pipefail

[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 2; }
HALO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STACK="$(cd "$HALO_DIR/../.." && pwd)"
OPT=/opt/gas ETC=/etc/gas VAR=/var/lib/gas AUDIT=/var/lib/gas-audit POLICY=/var/lib/gas-policy SANDBOX=/var/lib/gas-sandbox
BROKER=/var/lib/gas-broker
UNITS=/etc/systemd/system
say(){ printf '\n\033[1;36m[gas-install]\033[0m %s\n' "$*"; }
die(){ echo "install_service_accounts: $*" >&2; exit 2; }

uninstall(){
  for u in gas-gateway gas-cred gas-policy gas-sandbox gas-broker; do
    systemctl disable --now "$u.service" 2>/dev/null || true
    rm -f "$UNITS/$u.service"
  done
  systemctl daemon-reload
  rm -rf "$OPT"
  echo "removed the gas-gateway, gas-cred, gas-policy, gas-sandbox and gas-broker units and $OPT"
  echo "kept: $ETC (with the App key and the authority manifest), $BROKER (the ledger), $VAR, $AUDIT, $POLICY, $SANDBOX, the accounts, and gas-approver if installed"
}

DESK_USER="" LEDGER_KEY="" WITNESS_URL="" WITNESS_PUB="" MICROVM="" HELPER="" DC_TOOLS="" NO_DC=0 PROMOTE=""
TPM_HANDLE=0x81010021 GW_PORT=13400 DC_API_PORT=18970 PROFILE=production
APP_ID="" APP_INSTALL="" APP_KEY="" CATALOG="" CRED_PORT="" SERVERS_FILE=""
HARNESS="" MANIFEST_SRC="" ANCHORS_SRC=""
APPROVERS=() EXTRA_ENV=()
while [ $# -gt 0 ]; do
  case "$1" in
    --uninstall) uninstall; exit 0 ;;
    --desk-user) DESK_USER="$2"; shift 2 ;;
    --ledger-key) LEDGER_KEY="$2"; shift 2 ;;
    --tpm-handle) TPM_HANDLE="$2"; shift 2 ;;
    --witness-url) WITNESS_URL="$2"; shift 2 ;;
    --witness-pubkey) WITNESS_PUB="$2"; shift 2 ;;
    --microvm) MICROVM="$2"; shift 2 ;;
    --helper) HELPER="$2"; shift 2 ;;
    --defenseclaw) DC_TOOLS="$2"; shift 2 ;;
    --no-defenseclaw) NO_DC=1; shift ;;
    --approver) APPROVERS+=("$2"); shift 2 ;;
    --port) GW_PORT="$2"; shift 2 ;;
    --defenseclaw-port) DC_API_PORT="$2"; shift 2 ;;
    --promote) PROMOTE="$2"; shift 2 ;;
    --env) EXTRA_ENV+=("$2"); shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --harness) HARNESS="$2"; shift 2 ;;
    --github-app-id) APP_ID="$2"; shift 2 ;;
    --github-app-installation) APP_INSTALL="$2"; shift 2 ;;
    --github-app-key) APP_KEY="$2"; shift 2 ;;
    --catalog) CATALOG="$2"; shift 2 ;;
    --cred-port) CRED_PORT="$2"; shift 2 ;;
    --mcp-servers) SERVERS_FILE="$2"; shift 2 ;;
    --authority-manifest) MANIFEST_SRC="$2"; shift 2 ;;
    --authority-anchors) ANCHORS_SRC="$2"; shift 2 ;;
    *) die "unknown option $1 (see the header of $0)" ;;
  esac
done

# --- what has to be there before anything changes ---
command -v systemctl >/dev/null || die "systemd is required"
[ -n "$DESK_USER" ] || die "--desk-user is required"
id "$DESK_USER" >/dev/null 2>&1 || die "no user $DESK_USER"
case "$DESK_USER" in root|gas|gas-*) die "--desk-user is the human's login account" ;; esac
DESK_HOME="$(getent passwd "$DESK_USER" | cut -d: -f6)"
TOOLS="$DESK_HOME/halo-toolchain"
NODE="${NODE:-}"
[ -n "$NODE" ] && [ -x "$NODE" ] || die 'set NODE to Node 22: sudo NODE="$(command -v node)" bash ...'
[ "$("$NODE" -p 'Number(process.versions.node.split(".")[0])')" -ge 22 ] || die "NODE must be Node 22 or newer"
[ -d "$STACK/node_modules/better-sqlite3" ] || die "run npm ci in $STACK first"
MICROVM="${MICROVM:-$TOOLS/microvm}"
for f in firecracker vmlinux rootfs.ext4; do
  [ -s "$MICROVM/$f" ] || die "no $MICROVM/$f (bash stack/platforms/halo/install_microvm.sh, or --microvm)"
done
HELPER="${HELPER:-$STACK/isolation_sandbox/target/release/sandbox-helper}"
[ -x "$HELPER" ] || die "no sandbox-helper at $HELPER (cargo build --release in stack/isolation_sandbox, or --helper)"
[ -x /usr/bin/bwrap ] || die "bubblewrap is missing (apt install bubblewrap)"
[ -e /dev/kvm ] || die "/dev/kvm is missing"
command -v cc >/dev/null || die "no C compiler (cc): it builds gas-peercred, which reads the session door's caller"
[ -n "$LEDGER_KEY" ] || die "--ledger-key <dir with ledger-key.auth and ledger-key.pub.pem> is required"
for f in ledger-key.auth ledger-key.pub.pem; do
  [ -s "$LEDGER_KEY/$f" ] || die "no $LEDGER_KEY/$f (install_ledger_key.sh)"
done
[ -n "$WITNESS_URL" ] || die "--witness-url is required"
[ -s "$WITNESS_PUB" ] || die "--witness-pubkey <the witness's public key file> is required"
case "$PROFILE" in production|dev) ;; *) die "--profile is production or dev" ;; esac
# A re-run without --harness keeps host if the last install wrote it.
if [ -z "$HARNESS" ] && [ -r "$ETC/gateway.env" ] \
  && [ "$(sed -n 's/^HARNESS_IN_VM=//p' "$ETC/gateway.env" | tail -1)" = 0 ]; then
  HARNESS=host
fi
HARNESS="${HARNESS:-vm}"
case "$HARNESS" in
  host) ;;
  vm) die "--harness vm (the default): the installed services cannot run the harness in the session microVM yet, so the gateway would not start. Install with --harness host: Claude Code runs on this machine as $DESK_USER, and its tool calls still run in the session microVM (HARNESS_IN_VM=0)" ;;
  *) die "--harness is host or vm" ;;
esac
[ "$PROFILE" = dev ] || [ "$NO_DC" = 0 ] \
  || die "--no-defenseclaw: production judges every call with DefenseClaw and the AMD rules; install DefenseClaw, or --profile dev"
if [ "$NO_DC" = 0 ]; then
  DC_TOOLS="${DC_TOOLS:-$TOOLS}"
  [ -x "$DC_TOOLS/bin/defenseclaw-gateway" ] || die "no DefenseClaw in $DC_TOOLS (install_defenseclaw.sh), or --no-defenseclaw"
  [ -d "$DC_TOOLS/repos/defenseclaw/policies" ] || die "no DefenseClaw rule packs in $DC_TOOLS/repos/defenseclaw"
fi
for u in ${APPROVERS[@]+"${APPROVERS[@]}"}; do
  [ "$u" != "$DESK_USER" ] || die "--approver $u: the desk user's processes would approve their own turns"
done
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
if [ "$CRED" = 1 ]; then
  dest_catalog="${CATALOG:-$ETC/catalog.json}"
  [ -s "$dest_catalog" ] || die "the App needs --catalog <a catalog whose github egress row has a repository_id>"
  dest="$("$NODE" --input-type=module -e "
    import { githubCatalogDest, loadCatalogFile } from '$STACK/shared/catalog.js';
    const d = githubCatalogDest(loadCatalogFile(process.argv[1]));
    if (!d.ok) { console.error(d.reason); process.exit(1); }
    console.log(d.repo + ' (repository_id ' + d.repository_id + ')');" "$dest_catalog")" \
    || die "$dest_catalog has no single github dest with a repository_id"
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
      [ -z "$servers_src" ] || die "--env GAS_MCP_SERVERS beside --mcp-servers: give the list once, with --mcp-servers"
      ! has_person "${kv#GAS_MCP_SERVERS=}" 2>/dev/null \
        || die "--env GAS_MCP_SERVERS lists an \"auth\": \"person\" server: give the list with --mcp-servers, so the credential proxy reads it too"
      ;;
  esac
done
PERSON=0
if [ -n "$servers_src" ] && has_person "$servers_src"; then PERSON=1; fi
# gas-cred runs for the App, for people's sign-in, or both.
PROXY=0
if [ "$CRED" = 1 ] || [ "$PERSON" = 1 ]; then PROXY=1; fi
SOCKET_GROUPS="gas-helper-socket gas-broker-gateway gas-broker-helper gas-broker-proxy gas-ticket-socket"
for g in gas gas-broker gas-sandbox gas-cred $SOCKET_GROUPS; do
  if id -nG "$DESK_USER" | tr ' ' '\n' | grep -qx "$g"; then
    die "$DESK_USER is in group $g, so it could reach a GAS service's socket or files (gpasswd -d $DESK_USER $g)"
  fi
done
for p in "$GW_PORT" "$DC_API_PORT" "$CRED_PORT"; do
  [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -gt 1024 ] && [ "$p" -lt 65535 ] || die "port $p: want 1025-65534"
done
ports=("$GW_PORT")
[ "$NO_DC" = 1 ] || ports+=("$DC_API_PORT" "$((DC_API_PORT + 1))")
[ "$CRED" = 0 ] || ports+=("$CRED_PORT")
# Refused here, before anything changes, unless these services hold the port
# (they are stopped below).
for p in "${ports[@]}"; do
  held="$(ss -ltnpH "sport = :$p" 2>/dev/null)" || true
  for pid in $(printf '%s\n' "$held" | grep -o 'pid=[0-9]*' | cut -d= -f2 | sort -u); do
    owner="$(stat -c %U "/proc/$pid" 2>/dev/null)"
    case "$owner" in
      gas|gas-*) ;;
      *) die "port $p is in use by ${owner:-another account} (pid $pid): pick another with --port / --defenseclaw-port / --cred-port, or --no-defenseclaw" ;;
    esac
  done
done
# shellcheck source=service_env.sh
. "$HALO_DIR/service_env.sh"
# shellcheck source=wait_http.sh
. "$HALO_DIR/wait_http.sh"
uid_of(){ id -u "$1"; }
gid_of(){ getent group "$1" | cut -d: -f3; }
for kv in ${EXTRA_ENV[@]+"${EXTRA_ENV[@]}"}; do
  case "${kv%%=*}" in
    GAS_PROFILE) chooser="--profile production|dev" ;;
    GAS_AUTHORITY_*) chooser="--authority-manifest and --authority-anchors" ;;
    *) chooser="--harness host|vm" ;;
  esac
  reserved_env "$kv" && die "--env cannot set ${kv%%=*}; use $chooser"
done
# The gateway refuses to start without what its harness mode needs: ask it
# now, whatever --profile, so a refusal changes nothing.
harness_check="$(mktemp)"
gateway_env "" "" "" > "$harness_check"
if ! reasons="$("$NODE" "$STACK/scripts/harness_env_check.mjs" "$harness_check")"; then
  rm -f "$harness_check"
  die "the gateway would refuse to start: ${reasons//$'\n'/; }"
fi
rm -f "$harness_check"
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
    die "the gateway would refuse GAS_PROFILE=production: ${reasons//$'\n'/; }. Give it what it names (--env AXIS_SELECTOR_MODEL=<the selector model>, ...), or install with --profile dev"
  fi
  rm -rf "$check"
fi

say "accounts"
getent group gas-users >/dev/null || groupadd --system gas-users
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
# The session door's group says who may reach it; the kernel says who asked.
socket_group gas-session gas "$DESK_USER"
# The same for the credential proxy's sign-in socket.
[ "$PERSON" = 0 ] || socket_group gas-signin gas-cred "$DESK_USER"
for pair in /dev/kvm:gas-sandbox /dev/tpmrm0:gas-broker; do
  dev="${pair%%:*}" who="${pair#*:}"
  [ -e "$dev" ] || continue
  g="$(stat -c %G "$dev")"
  if [ "$g" = root ]; then echo "warning: $dev belongs to group root; $who cannot open it" >&2; continue; fi
  usermod -aG "$g" "$who"
  # Earlier installs gave the gateway's account the VMMs' group and the TPM's.
  if id -nG gas | tr ' ' '\n' | grep -qx "$g"; then gpasswd -d gas "$g" >/dev/null; fi
done
usermod -aG gas-users,gas-audit "$DESK_USER"

say "stopping the services while their files change"
systemctl stop gas-gateway.service gas-cred.service gas-sandbox.service gas-policy.service 2>/dev/null || true
systemctl stop gas-broker.service 2>/dev/null || true
for p in "${ports[@]}"; do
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
install -m 0755 "$HELPER" "$OPT.new/bin/sandbox-helper"
install -m 0755 "$MICROVM/firecracker" "$OPT.new/microvm/firecracker"
install -m 0644 "$MICROVM/vmlinux" "$OPT.new/microvm/vmlinux"
install -m 0644 "$MICROVM/rootfs.ext4" "$OPT.new/microvm/rootfs.ext4"
# The file applier's hardening (shared/peercred.js compilePeercred).
cc -O2 -std=c11 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE -pie \
  -Wl,-z,relro,-z,now -o "$OPT.new/bin/gas-peercred" "$STACK/shared/peercred.c"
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

say "config in $ETC"
install -d -m 0755 "$ETC"
if [ "$(realpath "$LEDGER_KEY")" = "$ETC" ]; then
  chown gas-broker:gas-broker "$ETC/ledger-key.auth"; chmod 0600 "$ETC/ledger-key.auth"; chmod 0644 "$ETC/ledger-key.pub.pem"
else
  install -o gas-broker -g gas-broker -m 0600 "$LEDGER_KEY/ledger-key.auth" "$ETC/ledger-key.auth"
  install -m 0644 "$LEDGER_KEY/ledger-key.pub.pem" "$ETC/ledger-key.pub.pem"
  if cmp -s "$LEDGER_KEY/ledger-key.auth" "$ETC/ledger-key.auth"; then
    rm -f "$LEDGER_KEY/ledger-key.auth"
    echo "moved ledger-key.auth into $ETC: with it, $DESK_USER could sign checkpoints with the ledger key"
  fi
fi
[ "$(realpath "$WITNESS_PUB")" = "$ETC/witness-key.pub.pem" ] || install -m 0644 "$WITNESS_PUB" "$ETC/witness-key.pub.pem"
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
token "$ETC/mcp-token"; chown root:gas-users "$ETC/mcp-token"; chmod 0640 "$ETC/mcp-token"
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
      echo "moved the App key into $ETC: with it, $DESK_USER could mint push tokens for the App's repositories"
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
# The file is written whole each time, so a line added by hand is not carried
# over: keep the old file, and name the settings the new one lacks.
if [ -f "$ETC/gateway.env" ]; then
  keys(){ sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$1" | sort -u; }
  dropped="$(comm -23 <(keys "$ETC/gateway.env") <(keys "$ETC/gateway.env.new") | tr '\n' ' ')"
  install -m 0600 "$ETC/gateway.env" "$ETC/gateway.env.previous"
  [ -z "$dropped" ] || echo "not in the new gateway.env (pass each with --env KEY=VALUE to keep it): ${dropped% }; the old file is $ETC/gateway.env.previous"
fi
mv "$ETC/gateway.env.new" "$ETC/gateway.env"

# "broker": every exec carries the broker's run receipt, the start gate's
# probe calls too (scripts/probe_envelope_policies.mjs).
cat > "$ETC/sandbox-helper.json" <<EOF
{
  "control_socket": "/run/gas-sandbox/helper.sock",
  "control_socket_group": $(gid_of gas-helper-socket),
  "allowed_uids": [$(id -u gas)],
  "broker": { "socket": "/run/gas-broker/helper.sock", "uid": $(id -u gas-broker) },
  "state_dir": "$SANDBOX/vms",
  "export_root": "$SANDBOX/exports",
  "require_enforcement": true,
  "profile": "high_assurance",
  "backend": {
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
  HALO_TOOLS="$OPT" DEFENSECLAW_HOME="$POLICY" DC_PORT="$DC_API_PORT" DC_GUARDRAIL_PORT="$((DC_API_PORT + 1))" \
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
Description=GAS credential proxy (the GitHub App key, and people's sign-ins to outside MCP servers)
Wants=network-online.target gas-broker.service
After=network-online.target gas-broker.service

[Service]
User=gas-cred
Group=gas-cred
RuntimeDirectory=gas-cred
RuntimeDirectoryMode=0711
$([ "$PERSON" = 0 ] || printf 'StateDirectory=gas-cred\nStateDirectoryMode=0700')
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
RuntimeDirectory=gas-session
RuntimeDirectoryMode=0711
WorkingDirectory=$VAR
EnvironmentFile=$ETC/gateway.env
Environment=PATH=$OPT/bin:/usr/bin:/bin
LoadCredential=mcp-token:$ETC/mcp-token
ExecStart=/bin/bash $OPT/stack/gateway/run_unified.sh
KillSignal=SIGTERM
TimeoutStopSec=60
Restart=on-failure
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
  GAS_PEERCRED_BIN="$OPT/bin/gas-peercred" NODE="$OPT/bin/node" STACK="$OPT/stack" \
    bash "$OPT/stack/platforms/halo/install_approver.sh" gas "${APPROVERS[@]}"
  systemctl restart gas-approver.service
fi

say "starting"
# A service that never gets ready fails the install, after what it logged.
not_ready(){
  systemctl --no-pager --lines=20 status "$1.service" || true
  die "$1 did not get ready: $2 (journalctl -u $1)"
}
systemctl enable --now gas-broker.service
# The broker serves once the ledger is checked against its log and the witness.
for _ in $(seq 1 150); do
  [ -S /run/gas-broker/gateway.sock ] && break
  systemctl is-active --quiet gas-broker.service || break
  sleep 0.2
done
[ -S /run/gas-broker/gateway.sock ] || not_ready gas-broker "no /run/gas-broker/gateway.sock"
systemctl enable --now gas-sandbox.service
# The helper binds its socket after it has built the snapshot template, which
# takes 20 to 30 s on a nested-KVM host: up to two minutes while it runs.
for _ in $(seq 1 600); do
  [ -S /run/gas-sandbox/helper.sock ] && break
  systemctl is-active --quiet gas-sandbox.service || break
  sleep 0.2
done
[ -S /run/gas-sandbox/helper.sock ] || not_ready gas-sandbox "no /run/gas-sandbox/helper.sock"
if [ "$NO_DC" = 0 ]; then
  systemctl enable --now gas-policy.service
  wait_http "http://127.0.0.1:$DC_API_PORT/health" 100 "systemctl is-active --quiet gas-policy.service" \
    || not_ready gas-policy "nothing answers on http://127.0.0.1:$DC_API_PORT/health"
fi
if [ "$PROXY" = 1 ]; then
  systemctl enable --now gas-cred.service
  cred_ready(){ [ -S /run/gas-cred/ticket.sock ] && { [ "$PERSON" = 0 ] || [ -S /run/gas-cred/signin.sock ]; }; }
  for _ in $(seq 1 75); do
    cred_ready && break
    systemctl is-active --quiet gas-cred.service || break
    sleep 0.2
  done
  [ -S /run/gas-cred/ticket.sock ] || not_ready gas-cred "no /run/gas-cred/ticket.sock"
  cred_ready || not_ready gas-cred "no /run/gas-cred/signin.sock"
fi
systemctl enable --now gas-gateway.service
answered=0
for _ in $(seq 1 150); do
  curl -s -m 1 -o /dev/null "http://127.0.0.1:$GW_PORT/mcp" && { answered=1; break; }
  systemctl is-active --quiet gas-gateway.service || break
  sleep 0.2
done
[ "$answered" = 1 ] || not_ready gas-gateway "nothing answers on http://127.0.0.1:$GW_PORT/mcp"
systemctl --no-pager --lines=8 status gas-gateway.service || true

cat <<EOF

GAS runs as protected services (GAS_LAYOUT=system).
  gateway     http://127.0.0.1:$GW_PORT    logs: journalctl -u gas-gateway -f
  ledger      $BROKER/audit.db, written by gas-broker alone    logs: journalctl -u gas-broker -f
  harness     host: Claude Code runs as $DESK_USER on this machine, its tool calls in the session microVM (HARNESS_IN_VM=0)
$(if [ "$CRED" = 1 ]; then
  echo "  publish     gas-cred holds the App key for $dest; git hop 127.0.0.1:$CRED_PORT, logs: journalctl -u gas-cred -f"
else
  echo "  publish     none: no GitHub App (--github-app-id, --github-app-installation, --github-app-key)"
fi)
$(if [ "$PERSON" = 1 ]; then
  echo "  sign-in     as $DESK_USER, once per \"auth\": \"person\" server, before the session that uses it:"
  echo "              $OPT/bin/node $OPT/stack/scripts/gas_signin.mjs <server>   (and --status, --signout <server>)"
  echo "              (group gas-signin: log in again first; gas-cred keeps the tokens in /var/lib/gas-cred)"
fi)
  session     as $DESK_USER: $OPT/bin/node $OPT/stack/scripts/session_door.mjs start --door /run/gas-session/door.sock
              (group gas-session: log in again first; the gateway runs nothing until then,
              and the session is the account the kernel names; --new-work for new work
              or --resume <root> for one of $DESK_USER's while the ledger holds live work)
  /mcp token  $ETC/mcp-token (group gas-users: $DESK_USER logs in again to read it)
  snapshots   $AUDIT/audit.db (group gas-audit), e.g.
              AUDIT_DB=$AUDIT/audit.db LEDGER_WITNESS_URL=$WITNESS_URL node $OPT/stack/scripts/ledger_checkpoint.mjs verify
  check it    as $DESK_USER: GAS_PORT=$GW_PORT bash $OPT/stack/platforms/halo/probe_service_accounts.sh
EOF
