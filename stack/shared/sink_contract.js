// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The sink interface: what every audit sink promises, and the event envelope
// every audit event carries.
//
// Every audit sink implements it: the SQLite ledger (sqlite_sink.js, written
// by both planes), the JSONL fallback (gateway/tool_plane/fallback_sink.js) and
// the Splunk sink (splunk_hec_sink.js), for a witness copy of the ledger; the
// ledger stays the record. sink_conformance.js checks each one against the
// behaviour below rather than assuming it, because having the same method
// names is not the same as keeping these promises. audit_reader.js is the read
// side: one query for either store.
//
// REQUIRED BEHAVIOUR
//
//   emit(event) -> event      Synchronous. NEVER throws, for any input, ever.
//                             The planes call this on a live request path; an
//                             audit failure must not become a request failure.
//                             An event that does not reach the destination is
//                             counted as dropped and turns ok() false.
//
//   ok() -> boolean           "Is the record complete?" False if the sink failed
//                             to open OR has dropped an event since. STICKY:
//                             once false it stays false for the life of the
//                             instance, because a later success does not fill
//                             an earlier hole.
//
//   health() -> {ok, target,  Diagnostics for reporting *why* the record is
//     dropped, lastError}     incomplete. `target` is a human-readable
//                             destination (a file path, a URL) — deliberately
//                             not typed to a transport.
//
//   flush() -> Promise        Resolves when everything accepted so far is
//                             durable. Sinks that write synchronously resolve
//                             immediately; a batching sink does its send here.
//                             Rejecting is not allowed — a flush failure
//                             is a dropped event and shows up through ok().
//
//   close() -> Promise        flush(), then release resources. Idempotent.
//
// emit() has enqueue semantics: it takes ownership of the event and can never
// fail, and durability is a separate question answered by flush().
//
// A sink may add fields it owns to the event it records: the ledger stamps
// prev_hash, its hash chain. Everything the caller gave is recorded unchanged.
//
// WHAT IS NOT IN THE INTERFACE
//
// Construction. Each sink needs its own options (a file path, an endpoint, a
// batch size), so the interface covers instances, not constructors. Callers
// pick an implementation explicitly; nothing here does discovery.
//
// Anything but emit(). The ledger is also the broker's authority store: its
// leases, handles and envelopes, and the events the broker commits inside its
// own transactions, are outside the interface. A failed broker write refuses
// the call it belongs to instead.

/** The envelope fields every audit event must carry, whatever the plane. */
const REQUIRED_ENVELOPE_FIELDS = [
  "event_id",
  "schema_version",
  "ingest_source",
  "trace_id",
  "span_id",
  "parent_span_id",
  "resource",
];

const REQUIRED_RESOURCE_KEYS = [
  "service.name",
  "service.namespace",
  "service.instance.id",
  "telemetry.sdk.name",
  "telemetry.sdk.language",
];

/** The producers whose events make up the canonical audit record: the two
 *  gateway planes. Nothing else may write the canonical stream. */
export const CANONICAL_INGEST_SOURCES = Object.freeze(["axis-mcp", "lemonade-proxy"]);

/** The optional Claude Code PreToolUse hook. It runs inside the harness's own
 *  process tree, so its events are a separate, non-canonical stream. */
export const HOOK_INGEST_SOURCE = "claude-code-hook";

const KNOWN_INGEST_SOURCES = [...CANONICAL_INGEST_SOURCES, HOOK_INGEST_SOURCE];

/** Validate one event against the shared envelope. Returns an array of problems;
 *  empty means valid.
 *
 *  This is what makes a second sink implementation meaningful: both must accept
 *  the same events, and "the same" has to be checkable rather than assumed. It
 *  validates the envelope and the identity block — the parts both planes share —
 *  and deliberately says nothing about plane-specific blocks (command, result,
 *  attributes, routing, gpu), which are the whole reason the two event streams
 *  differ.
 */
export function validateEvent(event) {
  const problems = [];
  if (event === null || typeof event !== "object" || Array.isArray(event)) {
    return ["event is not an object"];
  }

  if (typeof event.event !== "string" || event.event === "") {
    problems.push("event.event must be a non-empty string naming the event type");
  }
  if (typeof event.time !== "number" || !Number.isFinite(event.time)) {
    problems.push("event.time must be a finite epoch-seconds number");
  }

  for (const f of REQUIRED_ENVELOPE_FIELDS) {
    if (!(f in event)) problems.push(`missing envelope field: ${f}`);
  }

  // Present-but-null is legitimate for the trace fields (session-scoped events
  // have no per-turn trace) and never legitimate for the identifying ones.
  for (const f of ["event_id", "schema_version", "ingest_source"]) {
    if (f in event && (event[f] === null || event[f] === "")) {
      problems.push(`${f} must not be empty`);
    }
  }
  if ("ingest_source" in event && !KNOWN_INGEST_SOURCES.includes(event.ingest_source)) {
    problems.push(
      `ingest_source=${event.ingest_source} is not a known producer (${KNOWN_INGEST_SOURCES.join(", ")})`,
    );
  }

  const r = event.resource;
  if (r === undefined) {
    /* already reported as missing */
  } else if (r === null || typeof r !== "object") {
    problems.push("resource must be an object");
  } else {
    for (const k of REQUIRED_RESOURCE_KEYS) {
      if (!(k in r)) problems.push(`missing resource key: ${k}`);
    }
  }

  // OpenTelemetry span links: optional, and when present each names a span.
  if ("links" in event) {
    const ok = (l) => l && /^[0-9a-f]{32}$/.test(l.trace_id ?? "") && /^[0-9a-f]{16}$/.test(l.span_id ?? "")
      && l.attributes && typeof l.attributes === "object" && typeof l.attributes["gas.link.type"] === "string";
    if (!Array.isArray(event.links) || !event.links.length || !event.links.every(ok)) {
      problems.push("links must be a non-empty array of { trace_id, span_id, attributes: { \"gas.link.type\" } }");
    }
  }

  const id = event.identity;
  if (id === undefined || id === null || typeof id !== "object") {
    problems.push("identity block is required (session, user, tenant, device)");
  } else {
    for (const k of ["session", "user", "user_source", "tenant", "device_id"]) {
      if (!(k in id)) problems.push(`missing identity key: ${k}`);
    }
    if (typeof id.session !== "string" || id.session === "") {
      problems.push("identity.session must be a non-empty string; it is what correlates the planes");
    }
  }

  return problems;
}

/** Throwing form of validateEvent, for callers that want an assertion. */
export function assertValidEvent(event) {
  const problems = validateEvent(event);
  if (problems.length) {
    throw new Error(`invalid audit event:\n  - ${problems.join("\n  - ")}`);
  }
  return event;
}
