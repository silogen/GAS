// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The hook's one event type, claude_code.pretooluse: what Claude Code was about
// to send to the connector, and DefenseClaw's opinion of it.
//
// It carries the same envelope and identity block as the canonical events, so
// the two streams can be queried side by side, but `canonical: false` and its
// own ingest_source say it is not the record: the hook runs in the agent's own
// process tree and reports what the harness told it. The join key is
// harness.tool_use_id, which Claude Code also stamps on the MCP call and the
// connector records on axis.toolcall. The command is redacted the way the
// connector redacts it; the raw command is never stored.

import { hostnameSafe } from "../shared/identity_utils.js";
import { HOOK_INGEST_SOURCE } from "../shared/sink_contract.js";
import { engineBlock } from "../shared/admission/contract.js";
import { makeSessionId, resolveUser } from "../gateway/tool_plane/identity.js";
import { newEventId, SCHEMA_VERSION } from "../gateway/tool_plane/otel.js";
import { newSpanId } from "../gateway/tool_plane/trace.js";
import { redactCommand } from "../gateway/tool_plane/axis.js";

export const HOOK_EVENT = "claude_code.pretooluse";
export const SERVICE_NAME = "claude-code-pretooluse-hook";

/** The reason on the DefenseClaw block of a record spooled before DefenseClaw
 *  answered. It survives only if the hook was stopped before the answer. */
export const CUT_SHORT = "the hook stopped before DefenseClaw answered";

const clip = (v) => (typeof v === "string" && v !== "" ? v.slice(0, 256) : null);

/** The connector's identity block, from the same variables: Claude Code passes
 *  its environment to hooks. The connector's lease and wallet state is left
 *  out; the hook has no use for it. */
export function hookIdentity(env = process.env) {
  const { user, source } = resolveUser(env);
  return {
    session: makeSessionId(env.AXIS_SESSION),
    user,
    user_source: source,
    tenant: (env.AXIS_TENANT || "").trim() || "client-deskside",
    device_id: (env.AXIS_DEVICE_ID || "").trim() || hostnameSafe(),
  };
}

/** The command in a PreToolUse payload for the run tool, or null. */
export function payloadCommand(payload) {
  const c = payload?.tool_input?.command;
  return typeof c === "string" ? c : null;
}

/**
 * @param {{ payload: object|null, identity: object,
 *           trace: {trace_id: string, root_span_id: string}|null, verdict?: object|null,
 *           clientVersion?: string|null, now?: number }} args
 *   payload is the parsed PreToolUse payload, or null if it could not be read;
 *   identity is hookIdentity()'s block; verdict is DefenseClaw's, or null when
 *   no DefenseClaw is configured.
 */
export function buildHookEvent({ payload, identity, trace, verdict = null, clientVersion = null, now = Date.now() }) {
  const command = payloadCommand(payload);
  return {
    event: HOOK_EVENT,
    time: now / 1000,
    event_id: newEventId(),
    schema_version: SCHEMA_VERSION,
    ingest_source: HOOK_INGEST_SOURCE,
    trace_id: trace?.trace_id ?? null,
    span_id: newSpanId(),
    parent_span_id: trace?.root_span_id ?? null,
    resource: {
      "service.name": SERVICE_NAME,
      "service.namespace": identity.tenant,
      "service.instance.id": identity.device_id,
      "telemetry.sdk.name": "axis-telemetry",
      "telemetry.sdk.language": "nodejs",
    },
    canonical: false,
    identity,
    harness: {
      client: "claude-code",
      client_version: clip(clientVersion),
      session_id: clip(payload?.session_id),
      tool_use_id: clip(payload?.tool_use_id),
      tool_name: clip(payload?.tool_name),
      hook_event: clip(payload?.hook_event_name),
    },
    command: { argv_redacted: command === null ? null : ["bash", "-c", redactCommand(command)] },
    engine: verdict ? engineBlock(verdict, { mode: "observe" }) : null,
  };
}
