#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Launch the UNIFIED deskside gateway — the default architecture for the
# integrated product. ONE daemon serves both planes:
#   - inference over HTTP (POST /v1/messages, forwarded to the upstream LLM),
#   - the `run` tool over MCP-over-HTTP (POST /mcp),
# sharing one audit ledger, one work-root lease, and an in-memory per-turn
# envelope seam (no separate proxy, no cross-process correlation).
#
# Point Claude Code at it:
#   export ANTHROPIC_BASE_URL=http://127.0.0.1:${GATEWAY_PORT:-13400}
#   export ANTHROPIC_AUTH_TOKEN="$GATEWAY_MCP_TOKEN"   # with GATEWAY_MODEL_AUTH=token
#   claude -p "..." --mcp-config gateway/mcp.json \
#     --allowedTools mcp__axis__run,mcp__axis__read,mcp__axis__write,mcp__axis__edit,mcp__axis__glob,mcp__axis__grep ...
#
# Config (env; sensible defaults shown):
#   GATEWAY_PORT          13400            listen port (inference + /mcp)
#   AXIS_BIN              axis             AXIS sandbox binary (ROCm/axis at the commit
#                                          platforms/halo/versions.env pins); the start
#                                          gate refuses one that cannot load or contain
#                                          every envelope policy
#   AXIS_POLICY_DIR       platforms/halo   dir holding the 3 envelope policies + pins
#   AXIS_POLICY           <policy_dir>/axis-policy-readonly.yaml   pinned at start; tool
#                                          calls run under their lease's envelope policy
#   AUDIT_DB              ./audit.db       shared SQLite ledger; with GAS_BROKER_SOCKET the
#                                          broker writes the ledger and this only places the
#                                          wallet, state tree and logs beside it
#   GAS_BROKER_SOCKET     (unset)          the broker's gateway socket (broker/brokerd.mjs)
#   GATEWAY_LOG           <AUDIT_DB>.log   the gateway's own log lines, for debugging it;
#                                          also on stderr (redacted, capped at 10 MB + .1;
#                                          no lease reads it); off: stderr only
#   AXIS_STATE_ROOT       <beside AUDIT_DB>  per-lease workspaces
#   AXIS_CATALOG          catalog/deskside.catalog.json
#   LEMON_UPSTREAM        http://127.0.0.1:13305   inference upstream (local Lemonade
#                                          or an Anthropic-compatible gateway)
#   GAS_SELECTOR   (JEV)            each turn's classifier: keyword (dev), llm (production default), laya
#   AXIS_SELECTOR_MODEL   -                Lemonade model id for llm; production requires it
#                                          (measured: Qwen3-Coder-30B-A3B-Instruct-Q4_K_M)
#   AXIS_SELECTOR_UID     -                uid serving the selector's port; a call there is
#                                          sent only on a connection it answers; production requires it
#   GAS_PROFILE           (unset)          production → refuse replay/keyword/self-approval,
#                                          fewer than both GAS_POLICY_ENGINES, GAS_INGRESS=off,
#                                          GAS_LEASE_LIMITS=off and GATEWAY_MODEL_AUTH=off;
#                                          require catalog pin +
#                                          SANDBOX_SOCKET + DEFENSECLAW_CONSULT=enforce
#   GAS_LEASE_LIMITS      on               each lease runs in its own cgroup with its
#                                          envelope's limits (platforms/halo/lease-limits.yaml);
#                                          the gateway refuses to start where it cannot make
#                                          them. off: no limits (dev only)
#   GAS_POLICY_ENGINES    defenseclaw,amd  which engines judge each command, the strictest
#                                          verdict deciding: defenseclaw, amd, both, or none
#   DEFENSECLAW_CONSULT   off              enforce: DefenseClaw inspects each turn's prompt
#                                          before admit (block → ReadOnly, confirm → held)
#   DEFENSECLAW_SESSION   on with consult  on: also report the session to DefenseClaw (start,
#                                          turns, each run's outcome, end), so its chains and
#                                          correlation can fire and its judge has the user's
#                                          request; needs DEFENSECLAW_CONSULT=enforce, and is on
#                                          by default with it; off: per-command checks only
#   GAS_INGRESS           off (production on)  on: screen each tool result before the
#                                          model sees it; a vetoed result is withheld, and
#                                          outside or flagged content taints the session
#                                          (turns capped at ExecuteLocal, no egress);
#                                          needs DEFENSECLAW_CONSULT=enforce or
#                                          GAS_ROUTER_CHECKS=on, else the gateway does not start
#   GAS_WORKSPACE_TOOLS   the gateway's own tools (run, delegate, session_info,
#                                          submit_plan, ask_user, permission, the file
#                                          tools) and the harness's todo list (TaskCreate,
#                                          TaskGet, TaskList, TaskUpdate, or TodoWrite),
#                                          AskUserQuestion, EnterPlanMode, ExitPlanMode:
#                                          results trusted as the user's side
#   GAS_PLANNING          off              on: serve submit_plan, ask_user and permission;
#                                          a plan approved through the approver mints the
#                                          turn's execution lease, bound to its digest
#   GAS_PLAN_FIRST        off              on: also start every turn ReadOnly, whatever
#                                          it was classified as (implies GAS_PLANNING)
#   GAS_PLANS_DIR         <AUDIT_DB>.plans  where plans are kept under their digests
#   GAS_FILE_TOOLS        on               read, write, edit, glob and grep on /mcp,
#                                          each down run's path (lease, verdict, receipt,
#                                          AXIS under the turn's envelope); text only.
#                                          off: not served
#   GAS_REGISTRY_HOP      auto             on: serve install_packages (gateway/registry_tool.js);
#                                          auto: on when AXIS_CATALOG has a registry row
#                                          (scripts/registry_hop_setting.mjs, resolved here)
#   GAS_DELEGATE          off              on: serve delegate, a governed subagent per call on a
#                                          lease minted under the turn (gateway/subagent.js)
#   GAS_DELEGATE_HARNESS  scripts/subagent_claude.sh   what a subagent runs in; prints its answer
#   GAS_DELEGATE_TIMEOUT_MS  600000        a subagent is stopped and revoked after this
#   GAS_ROUTER_CHECKS     off              experimental. on: the semantic router's jailbreak
#                                          check on tool results (background; a flag taints)
#   GAS_MCP_SERVERS       (unset)          outside MCP servers the gateway reaches for the
#                                          agent: definitions screened, calls checked; a
#                                          tainted session calls only trusted ones; a stdio
#                                          one runs contained, through the launcher
#   GAS_MCP_LAUNCHER_SOCKET / GAS_MCP_LAUNCHER_TOKEN_FILE   the outside MCP launcher
#                                          (root; platforms/halo/install_mcp_launcher.sh)
#   GAS_UNGOVERNED_TOOLS  strip-all (dev mode too)     strip: the model is offered no MCP
#                                          tool the gateway does not serve.
#                                          strip-all: only the gateway's tools and the
#                                          harness's bookkeeping; no provider-side tool
#                                          or field, and only safe headers to the
#                                          frontier. refuse: also stop the session's
#                                          model calls at the first call to a tool not
#                                          offered (D0)
#   GAS_FRONTIER_BETAS    (unset)          under strip-all or refuse: only these
#                                          anthropic-beta values to the frontier
#   DEFENSECLAW_URL / DEFENSECLAW_TOKEN_FILE   loopback gateway + its token (all uses)
#   APPROVER_GATEWAY_SOCKET -              approver service socket (separate uid; see
#                                          platforms/halo/install_approver.sh). Unset: held
#                                          turns stay ReadOnly
#   FRONTIER_AUTH_HEADER  -                upstream auth header name (e.g. x-api-key,
#                                          Ocp-Apim-Subscription-Key)
#   FRONTIER_AUTH_KEY     -                upstream auth key
#   FRONTIER_EXTRA_HEADERS {}              JSON of extra upstream headers
#   UPSTREAM_TIMEOUT_MS   (Node: 300000)   upstream idle timeout; raise it (0 = none)
#                                          for a CPU-only local model whose prefill
#                                          outlasts 5 min (needs optional `undici`)
#   LEDGER_SIGNER         (unset)          tpm | software: sign ledger checkpoints (production: tpm)
#   LEDGER_TPM_HANDLE / LEDGER_TPM_AUTH_FILE / LEDGER_TPM_PUBKEY_FILE
#                                          the key platforms/halo/install_ledger_key.sh made
#   LEDGER_SIGNING_KEY_FILE                P-256 PEM for LEDGER_SIGNER=software (dev)
#   LEDGER_WITNESS_URL    (unset)          the witness IT runs (witness/README.md)
#   LEDGER_WITNESS_PUBKEY_FILE             witness public key; its cosignatures are checked
#   LEDGER_CHECKPOINT_INTERVAL_MS 60000 / LEDGER_HEARTBEAT_MS 300000
#   LEDGER_RECOVERY_FILE  (unset)          IT's recovery (witness-admin recover): start despite a
#                                          rollback/fork, or a witness that cannot vouch for the ledger
#   LEDGER_ROLLBACK_OVERRIDE  -            the same outside production, with a reason it records;
#                                          production refuses it
#   LEDGER_SNAPSHOT_DIR   (unset)          read-only ledger copies for auditors, refreshed
#                                          after checkpoints (LEDGER_SNAPSHOT_INTERVAL_MS 900000)
#                                          LEDGER_* apply to whoever writes the ledger: this
#                                          gateway on its own AUDIT_DB, or with GAS_BROKER_SOCKET
#                                          the broker (broker/brokerd.mjs), and then not here
#   GATEWAY_BIND          127.0.0.1        bind host (loopback-only by default)
#   GATEWAY_CHANNEL       1 (with HARNESS_IN_VM)  unix HTTP + SCM_RIGHTS mint, no TCP
#                                          :13400. Set 0 to keep TCP (older Halo e2e).
#   AXIS_CHANNEL_HTTP_SOCK $AXIS_CHANNEL_DIR/http.sock  where the channel's HTTP listens
#   GATEWAY_CHANNEL_GID   (unset)          the group that may connect to it (its dir 0710,
#                                          the socket 0660): the installed sandbox helper's.
#                                          Needs AXIS_CHANNEL_HTTP_SOCK outside AXIS_CHANNEL_DIR,
#                                          which axis-channel keeps 0700. Unset, it is this
#                                          account's alone
#   HARNESS_IN_VM         1                startHarness in the session VM
#                                          (needs GATEWAY_CHANNEL=1 and SANDBOX_SOCKET).
#                                          wrap_agent_axis.sh is not this launch.
#                                          Set 0 for the host-harness path.
#   GATEWAY_MCP_TOKEN     (minted)         bearer token required on /mcp; printed at
#                                          startup if not set — put it in the client's
#                                          mcp.json Authorization header
#   GATEWAY_MODEL_AUTH    off (production token)  token: model calls need GATEWAY_MCP_TOKEN
#                                          too (ANTHROPIC_AUTH_TOKEN); without it 401 and
#                                          axis.model_auth_denied, and no turn moves
#   GATEWAY_MCP_TOKEN_FILE -               the same token from a file (the service reads
#                                          its systemd credential mcp-token instead)
#   GATEWAY_SESSION_DOOR  (unset)          unix socket where the session's user starts it
#                                          (scripts/session_door.mjs start): the kernel's
#                                          uid for that caller is the session's user, and
#                                          nothing runs before. GATEWAY_SESSION_DOOR_GID
#                                          opens it to a group (0660); GAS_PEERCRED_BIN is
#                                          the helper that reads the uid (else built with cc)
#   GAS_LAYOUT            system           system: refuse to start unless this is the
#                                          installed services (install_service_accounts.sh),
#                                          so the desk user cannot change code, policies or
#                                          the ledger. user: run from this checkout, warned
#                                          and recorded. Production refuses user.
#
# The /mcp tool endpoint is HARDENED (it is a network listener, unlike a stdio
# pipe): loopback bind + bearer token + Origin validation (DNS-rebinding guard).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
stack="$(cd "$here/.." && pwd)"
profile="$(node "$stack/scripts/profile_setting.mjs")" || exit 1

export GATEWAY_PORT="${GATEWAY_PORT:-13400}"
# Product default is Stage 3. Explicit 0 keeps the host-harness path.
case "${HARNESS_IN_VM:-}" in
  0 | false | off | no) ;;
  *)
    export HARNESS_IN_VM="${HARNESS_IN_VM:-1}"
    case "${GATEWAY_CHANNEL:-}" in
      0 | false | off | no) ;;
      *) export GATEWAY_CHANNEL="${GATEWAY_CHANNEL:-1}" ;;
    esac
    export SANDBOX_PROFILE="${SANDBOX_PROFILE:-high_assurance}"
    export SANDBOX_PREWARM="${SANDBOX_PREWARM:-1}"
    ;;
esac
export AXIS_POLICY_DIR="${AXIS_POLICY_DIR:-$stack/platforms/halo}"
export AXIS_POLICY="${AXIS_POLICY:-$AXIS_POLICY_DIR/axis-policy-readonly.yaml}"
export AXIS_CATALOG="${AXIS_CATALOG:-$stack/catalog/deskside.catalog.json}"

# The gateway applies its production selector default after validating names.
if [ "$profile" = "production" ]; then
  unset AXIS_JEV_REPLAY AXIS_CONSULT_REPLAY GATEWAY_APPROVER || true
fi

# H0: verify every envelope policy matches its committed pin before serving.
# H10: pin the catalog the same way.
# shellcheck source=/dev/null
source "$stack/scripts/require_policy_digest.sh"
if ! bash "$stack/scripts/require_policy_digest.sh" >/dev/null 2>&1; then
  require_envelope_policy_digests || { echo "[gateway] envelope policy digests do not match pins — refusing to start" >&2; exit 1; }
  require_catalog_digest || { echo "[gateway] catalog digest does not match pin — refusing to start" >&2; exit 1; }
fi
# The validated dev-only `none` arm keeps the pins above but runs no AXIS probe.
if [ "${GAS_EXPERIMENTAL_AXIS_MODE-}" != none ]; then
  require_envelope_policies_load || { echo "[gateway] the installed AXIS does not load or contain every envelope policy — refusing to start" >&2; exit 1; }
fi
# auto, the default, becomes on or off here, from the catalog just pinned, so
# the gateway and the harness launches it starts read the same value.
GAS_REGISTRY_HOP="$(node "$stack/scripts/registry_hop_setting.mjs")" \
  || { echo "[gateway] GAS_REGISTRY_HOP is on, off or auto — refusing to start" >&2; exit 1; }
export GAS_REGISTRY_HOP

echo "[gateway] unified daemon on :$GATEWAY_PORT (inference + /mcp), policies=$AXIS_POLICY_DIR"
exec node "$here/unified_server.js"
