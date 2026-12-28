// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Sends the ledger's committed events to an OTLP/HTTP trace receiver, such as
// Splunk Agent Observability, as spans (otlp_spans.js) in protobuf's binary
// encoding (otlp_proto.js). Like the HEC copy (ledger_shipper.js) it only
// reads the ledger, which stays the record; the receiver holds a view of it.
//
// Rows go in id order after a watermark of its own, `<row id> <event_id>
// <layers>/<spans>` in `$AUDIT_DB.splunk-ao-shipped`, which moves only after the
// receiver accepted a page, so a failed run resends from there: delivery is
// at-least-once, and a resent span has the same trace and span id. A ledger
// that no longer holds that event at that row was replaced, and is refused.
// `layers` leaves whole rows of other layers out, and a run with other layers
// than the watermark names is refused, as for the HEC copy. `spans` is the
// span set (otlp_spans.js parseSpanSet): `genai` sends only Splunk Agent
// Observability's span types and counts the rest as `others`; the watermark
// names it beside the layers, `<layers>/<spans>`, and a run with the other
// set is refused too.
//
// Network errors, timeouts, 5xx and 429 are retried; any other status is
// final, and the page stays unshipped. A redirect is not followed (it would
// carry the key's header to another host, and a collector's on this host
// would not stay there): it is final too. A receiver can accept a page and
// still reject spans of it (OTLP's partial_success, in the binary or JSON
// answer): those are counted and reported, not resent, since the same spans
// would be rejected again. A 2xx answer that is neither encoding is final,
// as which spans were taken is not known.
//
// With `live` (splunk_ao_live.js), a turn is in Agent Observability while it
// runs: the row its agent is named by, its `llm.turn_classified` or else its
// first model call, opens its trace over REST and sends its root with the
// prompt, before the page's spans; the row that closes it gives the root and
// the trace their answer and closes the trace, then sends the root again with
// the page for its end. A turn that closes in the page it opens in is sent as
// without `live`. A subagent's turn is in its delegating turn's trace, which
// it neither opens nor closes.

import Database from "better-sqlite3";

import { layersKey, readWatermark, writeWatermark } from "./ledger_shipper.js";
import { decodeExportTraceResponse, encodeExportTraceRequest } from "./otlp_proto.js";
import { answerOf, asAgent, closesTurnKind, decisionSpansOfRow, groupByResource, parseSpanSet, spanOfRow, TOOL_EVENTS, toolCallOf, turnOpenOfRow, turnRootOfRow } from "./otlp_spans.js";
import { layerOf } from "./trace_layers.js";

export function otlpWatermarkPath(dbPath) {
  return `${dbPath}.splunk-ao-shipped`;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// The partial_success of a 2xx answer, from its JSON or binary encoding (by
// content type; a body of neither is tried as both). Throws when the body is
// neither, as then whether spans were rejected is not known.
function partialSuccess(contentType, bytes) {
  if (!bytes.length) return null;
  const json = () => JSON.parse(bytes.toString("utf8"))?.partialSuccess ?? null;
  if (/json/i.test(contentType ?? "")) return json();
  try {
    return decodeExportTraceResponse(bytes);
  } catch (binary) {
    if (/protobuf/i.test(contentType ?? "")) throw binary;
    try {
      return json();
    } catch {
      throw binary;
    }
  }
}

async function post({ url, headers, body, fetchImpl, maxRetries, retryBaseMs, requestTimeoutMs }) {
  for (let attempt = 0; ; attempt += 1) {
    let res;
    let bytes = Buffer.alloc(0);
    let failure;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), requestTimeoutMs);
    try {
      res = await fetchImpl(url, {
        method: "POST",
        headers: { ...headers, "content-type": "application/x-protobuf" },
        body,
        signal: ctrl.signal,
        redirect: "manual",
      });
      bytes = Buffer.from(await res.arrayBuffer());
    } catch (e) {
      failure = { retryable: true, error: `OTLP receiver unreachable: ${e.message || e}` };
    } finally {
      clearTimeout(timer);
    }
    const text = bytes.toString("utf8");
    if (!failure && (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400))) {
      const to = res.headers?.get?.("location");
      return { ok: false, error: `OTLP receiver redirected (${res.status || "3xx"}${to ? ` to ${to}` : ""}); redirects are not followed, so nothing was sent` };
    }
    if (!failure && res.status >= 200 && res.status < 300) {
      let partial;
      try {
        partial = partialSuccess(res.headers?.get?.("content-type"), bytes);
      } catch (e) {
        return { ok: false, error: `OTLP receiver ${res.status}, but its answer is not an OTLP response (${e.message}), so which spans it took is not known` };
      }
      return { ok: true, rejected: Math.max(0, Number(partial?.rejectedSpans) || 0), message: partial?.errorMessage || null };
    }
    failure ??= {
      retryable: res.status >= 500 || res.status === 429,
      error: `OTLP receiver ${res.status}: ${text.slice(0, 200)}`,
    };
    if (!failure.retryable || attempt >= maxRetries) return { ok: false, error: failure.error };
    await sleep(retryBaseMs * 2 ** attempt);
  }
}

/**
 * Send every committed row after the watermark as spans. Throws when the
 * ledger or the watermark cannot be used; a delivery failure is returned as
 * `error`, with the watermark left at the last page the receiver accepted.
 *
 * @param {{ dbPath: string, otlp: { url: string, headers: object }, statePath?: string,
 *           pageSize?: number, layers?: Set<string>|null, spans?: string, fetchImpl?: Function,
 *           maxRetries?: number, retryBaseMs?: number, requestTimeoutMs?: number,
 *           live?: { open: Function, close: Function }|null }} args
 * @returns {Promise<{ spans: number, untraced: number, withheld?: number, others?: number,
 *           opened?: number, closed?: number, rejected: number, watermark: number, error: string|null }>}
 *   `untraced`: rows with no trace and span, so no span; `rejected`: spans the
 *   receiver accepted the page of but refused; `withheld`: rows of the layers
 *   left out; `others`: with the span set `genai`, the workflow spans left out;
 *   `opened` and `closed`: with `live`, the turns opened and closed over REST
 */
export async function shipOtlp({
  dbPath, otlp, statePath = otlpWatermarkPath(dbPath), pageSize = 200, layers = null, spans = "genai",
  fetchImpl = globalThis.fetch, maxRetries = 5, retryBaseMs = 250, requestTimeoutMs = 10_000, live = null,
}) {
  const layerKey = layersKey(layers);
  const spanSet = parseSpanSet(spans);
  const key = `${layerKey}/${spanSet}`;
  const keep = layerKey === "all" ? () => true : (event) => layers.has(layerOf(event?.event));
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    let { id: watermark, eventId, layers: shippedWith } = readWatermark(statePath);
    if (watermark > 0 && shippedWith !== key) {
      throw new Error(
        `${statePath} was shipped with layers/spans ${shippedWith}, not ${key}; ` +
          `ship with ${shippedWith}, or delete it to send this ledger again with ${key}`,
      );
    }
    if (watermark > 0) {
      const at = db.prepare("SELECT json_extract(data, '$.event_id') AS event_id FROM events WHERE id = ?").get(watermark);
      if (String(at?.event_id ?? "-") !== eventId) {
        throw new Error(
          `${dbPath} does not hold event ${eventId} at row ${watermark}, so it is not the ledger that was shipped; ` +
            `delete ${statePath} to ship this one from the start`,
        );
      }
    }
    const page = db.prepare("SELECT id, data FROM events WHERE id > ? ORDER BY id LIMIT ?");
    const openerOfTrace = db.prepare(
      `SELECT id, data FROM events
        WHERE json_extract(data, '$.trace_id') = ? AND json_extract(data, '$.event') = 'llm.turn_classified'
        ORDER BY id LIMIT 1`,
    );
    const turnOpener = (traceId) => {
      const row = openerOfTrace.get(traceId);
      return row ? { id: row.id, data: JSON.parse(row.data) } : null;
    };
    const closersOfTrace = db.prepare(
      `SELECT id, data FROM events
        WHERE json_extract(data, '$.trace_id') = ? AND json_extract(data, '$.event') IN ('llm.request', 'axis.turn_end')
          AND id <= ? ORDER BY id`,
    );
    const firstCloser = (traceId, id) => closersOfTrace.all(traceId, id).find((r) => closesTurnKind(JSON.parse(r.data)))?.id ?? null;
    const turnBetween = db.prepare(
      `SELECT id FROM events
        WHERE id > ? AND id < ? AND json_extract(data, '$.event') = 'llm.turn_classified' AND json_extract(data, '$.identity.session') = ?
        LIMIT 1`,
    );
    // A turn the session's next turn already ended (turnRootOfRow) is not
    // ended again by a closer that comes after it.
    const closesTurn = (traceId, id) => {
      if (firstCloser(traceId, id) !== id) return false;
      const open = turnOpener(traceId);
      return !open || !turnBetween.get(open.id, id, open.data.identity?.session ?? null);
    };
    const lastTurn = db.prepare(
      `SELECT id, data FROM events
        WHERE id < ? AND json_extract(data, '$.event') = 'llm.turn_classified' AND json_extract(data, '$.identity.session') = ?
        ORDER BY id DESC LIMIT 1`,
    );
    const openTurnBefore = (id, session) => {
      const row = lastTurn.get(id, session);
      if (!row) return null;
      const t = { id: row.id, data: JSON.parse(row.data) };
      return firstCloser(t.data.trace_id, id) === null ? t : null;
    };
    const rootOfTrace = db.prepare(
      `SELECT json_extract(data, '$.parent_span_id') AS root FROM events
        WHERE json_extract(data, '$.trace_id') = ? AND json_extract(data, '$.event') IN ('llm.turn_classified', 'llm.request')
        ORDER BY json_extract(data, '$.event') = 'llm.turn_classified' DESC, id LIMIT 1`,
    );
    const callRow = db.prepare(
      `SELECT data FROM events
        WHERE json_extract(data, '$.event') IN (${TOOL_EVENTS.map(() => "?").join(", ")})
          AND ? IN (json_extract(data, '$.harness.tool_use_id'), json_extract(data, '$.call.tool_use_id'),
                    json_extract(data, '$.fetch.tool_use_id'), json_extract(data, '$.search.tool_use_id'),
                    json_extract(data, '$.subagent.tool_use_id'))
        ORDER BY id LIMIT 1`,
    );
    const cached = (fn) => {
      const seen = new Map();
      return (k) => (seen.has(k) ? seen.get(k) : seen.set(k, fn(k)).get(k));
    };
    const answerOfTrace = db.prepare(
      `SELECT data FROM events
        WHERE json_extract(data, '$.trace_id') = ? AND json_extract(data, '$.event') = 'llm.request'
          AND (json_extract(data, '$.content.output.text') IS NOT NULL OR json_extract(data, '$.result.stop_reason') = 'refusal')
        ORDER BY id DESC LIMIT 1`,
    );
    const turnAnswer = (traceId) => {
      const row = answerOfTrace.get(traceId);
      return row ? answerOf(JSON.parse(row.data)) : null;
    };
    const turnBefore = db.prepare(
      `SELECT data FROM events
        WHERE id < ? AND json_extract(data, '$.event') = 'llm.turn_classified' AND json_extract(data, '$.identity.session') = ?
        ORDER BY id DESC LIMIT 1`,
    );
    const turnNumbered = db.prepare(
      `SELECT data FROM events
        WHERE id < ? AND json_extract(data, '$.event') = 'llm.turn_classified' AND json_extract(data, '$.identity.session') = ?
          AND json_extract(data, '$.turn') = ?
        ORDER BY id DESC LIMIT 1`,
    );
    const turnAt = ({ id, data: e }) => {
      const session = e.identity?.session ?? e.approval?.session;
      if (typeof session !== "string" || !session) return null;
      const n = e.approval?.turn;
      const row = (Number.isInteger(n) ? turnNumbered.get(id, session, n) : null) ?? turnBefore.get(id, session);
      if (!row) return null;
      const t = JSON.parse(row.data);
      return { traceId: t.trace_id ?? null, rootSpanId: t.parent_span_id ?? null };
    };
    const turnRoot = cached((traceId) => rootOfTrace.get(traceId)?.root ?? null);
    const toolName = cached((toolUseId) => {
      const row = callRow.get(...TOOL_EVENTS, toolUseId);
      return row ? (toolCallOf(JSON.parse(row.data))?.[0] ?? null) : null;
    });
    const turnBegun = cached((traceId) => {
      const t = Number(turnOpener(traceId)?.data?.time);
      return Number.isFinite(t) ? t : null;
    });
    const spanCtx = { turnRoot, toolName, turnAt, turnBegun };

    // A delegate call is sent once it has ended, as a span is sent once: with
    // its subagent's axis.subagent.end, or, when the ledger has none, with the
    // first turn end, next turn or session end of the session that delegated
    // it. Not with that session's next model call: a harness can call its
    // model while a subagent still runs. These go by the row's session and
    // event columns, from the start forward or from the closing row back.
    const AFTER_DELEGATE = ["axis.turn_end", "llm.turn_classified", "llm.session_end", "axis.session_end"];
    const afterList = AFTER_DELEGATE.map((x) => `'${x}'`).join(", ");
    const endsAfterStart = db.prepare(
      `SELECT id, event, data FROM events
        WHERE id > ? AND session = ? AND event IN ('axis.subagent.end', ${afterList}) ORDER BY id`,
    );
    const delegateEndRow = (start) => {
      for (const r of endsAfterStart.iterate(start.id, start.data.identity?.session ?? null)) {
        if (r.event !== "axis.subagent.end" || JSON.parse(r.data).subagent?.session === start.data.subagent?.session) return r.id;
      }
      return null;
    };
    const startsBefore = db.prepare(
      `SELECT id, data FROM events WHERE id < ? AND session = ? AND event = 'axis.subagent.start' ORDER BY id DESC`,
    );
    const lastEndBefore = db.prepare(
      `SELECT id FROM events WHERE id < ? AND session = ? AND event IN (${afterList}) ORDER BY id DESC LIMIT 1`,
    );
    const startsBetween = db.prepare(
      `SELECT id, data FROM events WHERE id > ? AND id < ? AND session = ? AND event = 'axis.subagent.start' ORDER BY id`,
    );
    const delegatesEndedBy = ({ id, data: e }) => {
      const session = e?.identity?.session;
      if (typeof session !== "string" || !session) return [];
      const starts = [];
      if (e.event === "axis.subagent.end") {
        for (const r of startsBefore.iterate(id, session)) {
          const start = JSON.parse(r.data);
          if (start.subagent?.session !== e.subagent?.session) continue;
          starts.push({ id: r.id, data: start });
          break;
        }
      } else if (AFTER_DELEGATE.includes(e.event)) {
        const from = lastEndBefore.get(id, session)?.id ?? 0;
        for (const r of startsBetween.all(from, id, session)) starts.push({ id: r.id, data: JSON.parse(r.data) });
      }
      return starts.filter((s) => delegateEndRow(s) === id);
    };

    // A session's agent is named for the harness of its first model call, or,
    // when it made none (an MCP host only runs tools), for the harness its
    // rows name. Looked up by its campaign, an indexed column, once a row of
    // it names one. A session named by a model call is remembered; any other
    // only until the next page, so a session that is never named costs a
    // lookup a page, not one a span.
    const harnessName = `coalesce(json_extract(data, '$.harness.release.harness'), json_extract(data, '$.harness.client'))`;
    const harnessIn = (where) => db.prepare(
      `SELECT id, ${harnessName} AS name,
              coalesce(json_extract(data, '$.harness.release.version'), json_extract(data, '$.harness.client_version')) AS version
        FROM events
        WHERE ${where} AND event = 'llm.request' AND ${harnessName} IS NOT NULL
        ORDER BY id LIMIT 1`,
    );
    const harnessInCampaign = harnessIn("campaign_id = ? AND session = ?");
    const harnessInSession = harnessIn("session = ?");
    const startIn = (where) => db.prepare(
      `SELECT id, data FROM events
        WHERE ${where} event = 'axis.subagent.start' AND json_extract(data, '$.subagent.session') = ?
        ORDER BY id LIMIT 1`,
    );
    const startInCampaign = startIn("campaign_id = ? AND");
    const startInLedger = startIn("");
    const campaigns = new Map();
    const rowHarness = new Map();
    const learn = (e) => {
      const session = e?.identity?.session;
      if (typeof session !== "string" || !session) return;
      if (e.campaign_id && !campaigns.has(session)) campaigns.set(session, String(e.campaign_id));
      const name = e.harness?.release?.harness ?? e.harness?.client;
      if (typeof name === "string" && name && !rowHarness.has(session)) {
        rowHarness.set(session, { name, version: e.harness?.release?.version ?? e.harness?.client_version ?? null });
      }
    };
    const sessionOfTrace = db.prepare(
      `SELECT json_extract(data, '$.identity.session') AS session FROM events
        WHERE json_extract(data, '$.trace_id') = ? AND json_extract(data, '$.identity.session') IS NOT NULL
        ORDER BY id LIMIT 1`,
    );
    const agents = new Map();
    let unnamed = new Map();
    const agentOf = (session, seen = new Set()) => {
      if (agents.has(session)) return agents.get(session);
      if (unnamed.has(session)) return unnamed.get(session);
      if (seen.has(session)) return null;
      seen.add(session);
      const campaign = campaigns.get(session);
      const called = campaign ? harnessInCampaign.get(campaign, session) : harnessInSession.get(session);
      const harness = called ?? rowHarness.get(session) ?? null;
      const row = campaign ? startInCampaign.get(campaign, session) : startInLedger.get(session);
      const start = row ? JSON.parse(row.data) : null;
      const parentSession = start?.identity?.session ?? null;
      const parent = parentSession ? agentOf(parentSession, seen) : null;
      const base = harness?.name ?? parent?.base ?? null;
      // The delegate span as sent: written in the session's trace, it goes
      // under the turn it happened in.
      const delegate = start ? spanOfRow({ id: row.id, data: start }, spanCtx)?.span : null;
      const under = delegate && /^[0-9a-f]{32}$/.test(delegate.traceId ?? "") && /^[0-9a-f]{16}$/.test(delegate.spanId ?? "")
        ? { traceId: parent?.under?.traceId ?? delegate.traceId, spanId: delegate.spanId }
        : null;
      const agent = {
        base,
        name: base && under ? `${base} subagent` : base,
        id: session,
        version: harness?.version ?? null,
        depth: Number.isInteger(start?.subagent?.depth) ? start.subagent.depth : under ? (parent?.depth ?? 0) + 1 : 0,
        parentSession: under ? parentSession : null,
        conversation: under ? (parent?.conversation ?? start.subagent?.root_session ?? parentSession) : session,
        under,
      };
      (called?.name ? agents : unnamed).set(session, agent);
      return agent;
    };
    const traceOf = cached((traceId) => {
      const session = sessionOfTrace.get(traceId)?.session;
      return (session ? agentOf(session)?.under?.traceId : null) ?? traceId;
    });
    const firstCallFrom = db.prepare(
      `SELECT id FROM events
        WHERE json_extract(data, '$.trace_id') = ? AND json_extract(data, '$.event') = 'llm.request' AND id >= ?
        ORDER BY id LIMIT 1`,
    );
    // The row a turn opens at: its classification when its agent is named by
    // then, else its first model call from the one that named the session. A
    // name is sent once: the receiver keeps the first it gets.
    const opensAt = (traceId) => {
      const open = turnOpener(traceId);
      const session = open?.data?.identity?.session;
      if (typeof session !== "string" || !session) return null;
      const agent = agentOf(session);
      if (!agent?.name) return null;
      const campaign = campaigns.get(session);
      const named = agent.under ? 0 : (campaign ? harnessInCampaign.get(campaign, session) : harnessInSession.get(session))?.id;
      if (!Number.isInteger(named)) return null;
      return named < open.id ? open.id : (firstCallFrom.get(traceId, named)?.id ?? null);
    };
    const totals = { spans: 0, untraced: 0, withheld: 0, others: 0, opened: 0, closed: 0, rejected: 0 };
    const result = (error) => {
      const { withheld, others, opened, closed, ...rest } = totals;
      return {
        ...rest, ...(layerKey === "all" ? {} : { withheld }), ...(spanSet === "all" ? {} : { others }),
        ...(live ? { opened, closed } : {}), watermark, error,
      };
    };
    let rejectedWhy = null;
    for (;;) {
      const rows = page.all(watermark, pageSize).map((r) => ({ id: r.id, data: JSON.parse(r.data) }));
      if (rows.length === 0) return result(rejectedWhy && `${totals.rejected} span(s) rejected: ${rejectedWhy}`);
      const sending = rows.filter((r) => keep(r.data));
      const last = rows.at(-1).id;
      const converted = [];
      let untraced = 0;
      unnamed = new Map();
      for (const r of rows) learn(r.data);
      for (const r of sending) {
        const e = r.data;
        if (live && (e.event === "llm.turn_classified" || e.event === "llm.request") && opensAt(e.trace_id) === r.id
          && firstCloser(e.trace_id, last) === null) {
          const opening = turnOpenOfRow(turnOpener(e.trace_id));
          if (opening) converted.push({ ...opening, liveOpen: true });
        }
        const span = spanOfRow(r, spanCtx);
        const delegated = e.event === "axis.subagent.start";
        if (span) converted.push(...(delegated ? [] : [span]), ...decisionSpansOfRow(r, spanCtx));
        else untraced += 1;
        const root = turnRootOfRow(r, { turnOpener, closesTurn, turnAnswer, openTurnBefore });
        if (root) converted.push(live ? { ...root, liveClose: true } : root);
      }
      for (const r of rows) {
        for (const start of delegatesEndedBy(r)) {
          if (!keep(start.data)) continue;
          const span = spanOfRow(start, { ...spanCtx, subagentEnd: () => Number(r.data.time) });
          if (span) converted.push(span);
        }
      }
      const outgoing = (spanSet === "all" ? converted : converted.filter((c) => c.genai)).map((c) => asAgent(c, { agentOf, traceOf }));
      // A root at the top of its trace has no parent; a subagent's is under
      // the delegate call that started it.
      const top = (c) => !c.span.parentSpanId;
      for (const c of outgoing.filter((o) => o.liveOpen && top(o))) {
        let opened;
        try {
          opened = await live.open(c.span, c.span.attributes["gen_ai.conversation.id"]);
        } catch (err) {
          return result(err.message || String(err));
        }
        if (opened !== "complete") totals.opened += 1;
      }
      // Before the page: its root resend can complete the trace, and a
      // complete trace takes no answer.
      for (const c of outgoing.filter((o) => o.liveClose)) {
        let closed;
        try {
          closed = await live.close(c.span, { closeTrace: top(c) });
        } catch (err) {
          return result(err.message || String(err));
        }
        if (closed !== "not open") totals.closed += 1;
      }
      if (outgoing.length) {
        const body = encodeExportTraceRequest(groupByResource(outgoing));
        const sent = await post({ url: otlp.url, headers: otlp.headers, body, fetchImpl, maxRetries, retryBaseMs, requestTimeoutMs });
        if (!sent.ok) return result(sent.error);
        totals.rejected += sent.rejected;
        if (sent.rejected) rejectedWhy = sent.message ?? "the receiver gave no reason";
      }
      watermark = rows.at(-1).id;
      writeWatermark(statePath, watermark, String(rows.at(-1).data.event_id ?? "-"), key);
      totals.spans += outgoing.length;
      totals.others += converted.length - outgoing.length;
      totals.untraced += untraced;
      totals.withheld += rows.length - sending.length;
    }
  } finally {
    db.close();
  }
}
