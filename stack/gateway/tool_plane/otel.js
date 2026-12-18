// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// OpenTelemetry-shaped envelope helpers.
//
// Makes the audit events consumable as OTLP (trace/span ids, GenAI semantic
// attributes, service identity, schema versioning) — not just as plain audit
// records. Rather than stand up a separate OTLP exporter, we keep SQLite as the
// audit source of truth and ADD OTEL-shaped fields INSIDE the event JSON. Every
// field here is additive; the base audit fields are untouched so existing SQL
// queries keep working.
//
// What we add to each event:
//   event_id        unique id per event (OTEL log record / dedup key)
//   schema_version  so both sides can evolve the contract safely
//   ingest_source   which producer emitted it (axis-mcp | lemonade-proxy)
//   trace_id/span_id/parent_span_id   the per-turn trace (see trace.js)
//   resource{...}   OTEL Resource: service.* + telemetry.sdk.*
//   attributes{...} span attributes (GenAI semconv on the inference plane)

import { randomUUID } from "node:crypto";

import { newSpanId } from "./trace.js";

export const SCHEMA_VERSION = "1.2";
export const INGEST_SOURCE = "axis-mcp";
export const SERVICE_NAME = "axis-mcp-connector";

/** A fresh per-event id. */
export function newEventId() {
  return randomUUID();
}

/** OTEL Resource block: the identity of the service producing the telemetry.
 *  Derived from the session identity so it lines up with the audit identity. */
export function resourceBlock(identity) {
  return {
    "service.name": SERVICE_NAME,
    "service.namespace": identity.tenant,
    "service.instance.id": identity.deviceId,
    "telemetry.sdk.name": "axis-telemetry",
    "telemetry.sdk.language": "nodejs",
  };
}

/** The common OTEL envelope fields added to every event. A row without a turn
 *  `trace` (the session's bookends, and rows not about one call) is a root span
 *  of the session's trace (identity.sessionTrace), shared on the unified
 *  gateway with the inference plane's session rows. `links`: OpenTelemetry
 *  span links ({ trace_id, span_id, attributes }), the causal edges that are
 *  not the parent; absent when there are none. */
export function otelEnvelope({ identity, trace, spanId, parentSpanId, links = null }) {
  const session = trace ? null : identity?.sessionTrace ?? null;
  return {
    event_id: newEventId(),
    schema_version: SCHEMA_VERSION,
    ingest_source: INGEST_SOURCE,
    trace_id: trace?.trace_id ?? session?.trace_id ?? null,
    span_id: spanId ?? (session ? newSpanId() : null),
    parent_span_id: trace ? (parentSpanId ?? null) : null,
    ...(links?.length ? { links } : {}),
    resource: resourceBlock(identity),
  };
}
