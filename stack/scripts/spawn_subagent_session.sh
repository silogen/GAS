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
#   GAS_BROKER_SOCKET        the broker process: it mints the child in its own
#                            ledger, the sub-session reaches the ledger through it,
#                            and AUDIT_DB only places the sub-session's state root,
#                            wallet and fallback log
#
# Usage:
#   AUDIT_DB=... AXIS_PARENT_LEASE_ID=<turn> AXIS_ENVELOPE=ExecuteLocal \
#     bash spawn_subagent_session.sh -- node gateway/tool_plane/server.js
#   (or `source` it to export the env into the current shell)

_gas_set_subagent_identity(){
  local parent_token parent_session name
  export GAS_LAYOUT="${GAS_LAYOUT:-user}" AXIS_LEASE_ID="$1" AXIS_ENVELOPE="$2" || return
  # Name the parent session for DefenseClaw, and present the minted child as
  # a lookup (never a mint).
  parent_session="${AXIS_PARENT_SESSION:-${AXIS_SESSION:-}}"
  unset AXIS_SESSION AXIS_PARENT_SESSION || return
  if [ -n "$parent_session" ]; then
    export AXIS_PARENT_SESSION="$parent_session" || return
  fi

  # Give this sub-session its own token. Every exported alias of a parent
  # token is replaced too, so no harness can use it for the parent's calls.
  for parent_token in "${GATEWAY_MCP_TOKEN:-}" "${ANTHROPIC_AUTH_TOKEN:-}" "${GAS_SUBAGENT_MCP_TOKEN:-}"; do
    [ -n "$parent_token" ] || continue
    for name in $(compgen -e); do
      if [ "${!name-}" = "$parent_token" ]; then export "$name=$3" || return; fi
    done
  done
  unset GATEWAY_MCP_TOKEN_FILE || return
  export GATEWAY_MCP_TOKEN="$3" ANTHROPIC_AUTH_TOKEN="$3"
}

_gas_spawn_subagent_session(){
  local here minted child token name
  here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)" || return
  for name in AUDIT_DB AXIS_PARENT_LEASE_ID AXIS_ENVELOPE; do
    if [ -z "${!name-}" ]; then
      echo "[subagent] set $name before starting a sub-session" >&2
      return 2
    fi
  done

  # A sourced caller may test the exit code in an if, where errexit does not
  # stop the script. Check that the environment can change without altering
  # the caller's shell or minting a lease for a launch that cannot start.
  token="$(node -e 'process.stdout.write(require("node:crypto").randomBytes(32).toString("hex"))')" || return
  (_gas_set_subagent_identity preview "$AXIS_ENVELOPE" "$token") || return
  # When sourced, the old task may be a shell variable, not yet exported.
  minted="$(GAS_LAYOUT="${GAS_LAYOUT:-user}" AXIS_SUBAGENT_TASK="${AXIS_SUBAGENT_TASK-}" \
    node "$here/mint_child_lease.mjs" --with-envelope)" || return
  child="${minted%% *}"
  _gas_set_subagent_identity "$child" "${minted#* }" "$token" || return
  echo "[subagent] lease=$child parent=$AXIS_PARENT_LEASE_ID envelope=$AXIS_ENVELOPE" >&2
  if [ "$#" -gt 0 ]; then
    [ "$1" = "--" ] && shift
    exec "$@"
  fi
}

_gas_spawn_subagent_session "$@"
