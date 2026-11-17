#!/usr/bin/env bash
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# Spawn a governed SUBAGENT sub-session.
#
# A subagent is a delegated unit of work, so it gets its OWN lease — a child
# under the parent turn/root lease — and runs under its OWN envelope policy,
# never wider than the lease it is minted under. Its turns and catalog children
# are minted under its lease and within it, so they are never wider either, and
# revoking the parent ends them too.
# Because the governed agent's Task/Agent tool is disabled, subagents are spawned
# by the harness, not by the model: this helper mints the child lease (broker-
# mediated) and exports the child lease triple so a fresh connector process acts
# as that subagent. Every tool call still flows through mcp__axis__run.
#
# The envelope should come from classifying the subagent's task (a subagent DOES
# have a task description, unlike a bare tool call), e.g. a "run the tests"
# subagent → Testing → ExecuteLocal.
#
# Required env:
#   AUDIT_DB                 shared ledger
#   AXIS_PARENT_LEASE_ID     the parent turn (or root) lease this subagent is under
#   AXIS_ENVELOPE            ReadOnly | ExecuteLocal | WriteCapable, as asked; under a
#                            turn the child gets at most the turn's, and the
#                            sub-session's AXIS_ENVELOPE is the one it got
# Optional:
#   AXIS_CATEGORY            the catalog label of the subagent's task: the child gets
#                            at most that row's envelope in the broker's catalog, and
#                            the row's AXIS capabilities and egress, as far as the
#                            parent holds them; without it, none of those
#   AXIS_CAMPAIGN_ID         a claim of the durable root; the broker derives the
#                            campaign from the lease and records a claim that differs
#   AXIS_SUBAGENT_TASK       subagent task text (becomes AXIS_TASK for the sub-session)
#   GAS_BROKER_SOCKET        the broker process: it mints the child in its own
#                            ledger, the sub-session reaches the ledger through it,
#                            and AUDIT_DB only places the sub-session's state root,
#                            wallet and fallback log
#
# Usage:
#   AUDIT_DB=... AXIS_PARENT_LEASE_ID=<turn> AXIS_ENVELOPE=ExecuteLocal \
#     bash spawn_subagent_session.sh -- node gateway/tool_plane/server.js
#   (or `source` it to export the env into the current shell)

set -euo pipefail
export GAS_LAYOUT="${GAS_LAYOUT:-user}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

: "${AUDIT_DB:?set AUDIT_DB (shared ledger)}"
: "${AXIS_PARENT_LEASE_ID:?set AXIS_PARENT_LEASE_ID (parent turn/root lease)}"
: "${AXIS_ENVELOPE:?set AXIS_ENVELOPE (ReadOnly|ExecuteLocal|WriteCapable)}"

minted="$(node "$here/mint_child_lease.mjs" --with-envelope)"
child="${minted%% *}"
export AXIS_ENVELOPE="${minted#* }"

# Fresh sub-session identity: do not inherit the parent's session id, but name it
# as AXIS_PARENT_SESSION (the session whose turn AXIS_PARENT_LEASE_ID is, unless
# the caller names another), which the sub-session tells DefenseClaw as
# parent_session_id; and present the minted child as a lookup (never a mint).
parent_session="${AXIS_PARENT_SESSION:-${AXIS_SESSION:-}}"
unset AXIS_SESSION AXIS_PARENT_SESSION
if [ -n "$parent_session" ]; then
  export AXIS_PARENT_SESSION="$parent_session"
fi
export AXIS_LEASE_ID="$child"
if [ -n "${AXIS_SUBAGENT_TASK:-}" ]; then
  export AXIS_TASK="$AXIS_SUBAGENT_TASK"
fi

# A sub-session of its own has a token of its own: with its parent's, the
# subagent's harness could drive the parent's model calls, and with them its
# turns (gateway/model_auth.js). Every variable that holds the parent's token
# (GATEWAY_MCP_TOKEN, a harness's ANTHROPIC_AUTH_TOKEN or ANTHROPIC_API_KEY,
# GAS_SUBAGENT_MCP_TOKEN) holds the new one instead. The sub-session's gateway
# requires it, and a harness started here sends it as ANTHROPIC_AUTH_TOKEN.
token="$(node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex"))')"
for parent_token in "${GATEWAY_MCP_TOKEN:-}" "${ANTHROPIC_AUTH_TOKEN:-}" "${GAS_SUBAGENT_MCP_TOKEN:-}"; do
  [ -n "$parent_token" ] || continue
  for name in $(compgen -e); do
    if [ "${!name-}" = "$parent_token" ]; then export "$name=$token"; fi
  done
done
unset GATEWAY_MCP_TOKEN_FILE
export GATEWAY_MCP_TOKEN="$token" ANTHROPIC_AUTH_TOKEN="$token"

echo "[subagent] lease=$child parent=$AXIS_PARENT_LEASE_ID envelope=$AXIS_ENVELOPE" >&2

# If a command was passed after `--`, exec it under this sub-session env.
if [ "$#" -gt 0 ]; then
  [ "$1" = "--" ] && shift
  exec "$@"
fi
