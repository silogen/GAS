// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Live turns in Splunk Agent Observability, through its REST API beside the
// OTLP spans (otlp_shipper.js). Agent Observability takes a trace that comes
// over OTLP as complete, and keeps the first input and output it gets for a
// span: a turn's root sent before its answer would never get one. A trace
// opened over REST with `is_complete` false takes the turn's OTLP spans as they
// come, and is given its answer and closed when the turn ends.
//
// The trace's REST id is its OTLP trace id with the UUID version and variant
// digits set, as Agent Observability makes it; a span's REST id is its own, so
// the agent span is found by its OTLP span id (`external_id`) in the trace.

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The REST id Agent Observability gives an OTLP trace id. */
export function traceUuid(traceId) {
  const h = String(traceId).toLowerCase();
  const variant = ((parseInt(h[16], 16) & 3) | 8).toString(16);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${variant}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/** The text of a `gen_ai.*.messages` attribute's first message, or null. */
export function messageText(json) {
  try {
    const content = JSON.parse(json)?.[0]?.content;
    return typeof content === "string" ? content : content == null ? null : JSON.stringify(content);
  } catch {
    return null;
  }
}

class RestError extends Error {
  constructor(message, { status, code = null, detail = "" }) {
    super(message);
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

/**
 * A client for one project and Agent Stream, by name.
 *
 * @param {{ consoleUrl: string, apiKey: string, project: string, stream: string, fetchImpl?: Function,
 *           requestTimeoutMs?: number, spanWaitMs?: number, spanPollMs?: number, sleepImpl?: Function }} args
 *   `spanWaitMs`: how long a close waits for its agent span to be ingested
 */
export function splunkAoLive({
  consoleUrl, apiKey, project, stream, fetchImpl = globalThis.fetch,
  requestTimeoutMs = 10_000, spanWaitMs = 30_000, spanPollMs = 2_000, sleepImpl = sleep,
}) {
  const base = String(consoleUrl).replace(/\/+$/, "");
  async function call(method, path, body) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), requestTimeoutMs);
    let res;
    let text = "";
    try {
      res = await fetchImpl(`${base}${path}`, {
        method,
        headers: { "splunk-ao-api-key": apiKey, "content-type": "application/json" },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: ctrl.signal,
        redirect: "manual",
      });
      text = await res.text();
    } catch (e) {
      throw new RestError(`Agent Observability API unreachable: ${e.message || e}`, { status: 0 });
    } finally {
      clearTimeout(timer);
    }
    let parsed = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = text;
    }
    if (res.status >= 200 && res.status < 300) return parsed;
    const detail = typeof parsed?.detail === "string" ? parsed.detail : text.slice(0, 200);
    throw new RestError(`Agent Observability API ${method} ${path.replace(/\?.*/, "")}: ${res.status} ${detail}`,
      { status: res.status, code: parsed?.standard_error?.error_code ?? null, detail });
  }

  let ids = null;
  async function where() {
    if (ids) return ids;
    const projects = await call("POST", "/v2/projects/paginated?limit=200", {});
    const p = (projects?.projects ?? projects?.items ?? []).find((x) => x.name === project);
    if (!p) throw new RestError(`Agent Observability has no project ${project} this key can see`, { status: 404 });
    const streams = await call("POST", `/v2/projects/${p.id}/log_streams/search`, { limit: 200 });
    const s = (streams?.log_streams ?? streams?.items ?? []).find((x) => x.name === stream);
    if (!s) throw new RestError(`Agent Observability project ${project} has no Agent Stream ${stream}`, { status: 404 });
    ids = { projectId: p.id, streamId: s.id };
    return ids;
  }

  const gone = (e) => e instanceof RestError && (e.status === 404 || /marked as complete/i.test(e.detail));

  return {
    /** Opens the trace of a turn's root span, with its prompt and no answer,
     *  and returns once it can be read back: spans that reach the receiver
     *  first make the trace themselves, complete. A trace already there (a
     *  resent page) is left as it is. */
    async open(root, conversation) {
      const { projectId, streamId } = await where();
      const id = traceUuid(root.traceId);
      let opened = "opened";
      try {
        await call("POST", `/v2/projects/${projectId}/traces`, {
          log_stream_id: streamId,
          session_external_id: conversation ?? undefined,
          is_complete: false,
          reliable: true,
          traces: [{
            type: "trace",
            id,
            external_id: root.traceId,
            name: root.name,
            input: messageText(root.attributes["gen_ai.input.messages"]) ?? "",
            created_at: new Date(Number(root.startNs / 1_000_000n)).toISOString(),
          }],
        });
      } catch (e) {
        if (!(e instanceof RestError && e.code === 2003)) throw e;
        opened = "already open";
      }
      for (let waited = 0; ; waited += spanPollMs) {
        try {
          const trace = await call("GET", `/v2/projects/${projectId}/traces/${id}`);
          return trace?.is_complete ? "complete" : opened;
        } catch (e) {
          if (!(e instanceof RestError && e.status === 404)) throw e;
        }
        if (waited >= spanWaitMs) {
          throw new RestError(`Agent Observability did not show trace ${id} within ${spanWaitMs} ms of opening it`, { status: 0 });
        }
        await sleepImpl(spanPollMs);
      }
    },

    /** Gives a turn's agent span its answer, then, for a turn at the top of
     *  its trace, the trace too, and closes it. A trace that is not open
     *  (sent over OTLP only, or closed by a resent page) is left alone. */
    async close(root, { closeTrace }) {
      const { projectId, streamId } = await where();
      const id = traceUuid(root.traceId);
      const output = messageText(root.attributes["gen_ai.output.messages"]) ?? "";
      const durationNs = Number(root.endNs - root.startNs);
      let agent = null;
      for (let waited = 0; ; waited += spanPollMs) {
        let trace;
        try {
          trace = await call("GET", `/v2/projects/${projectId}/traces/${id}`);
        } catch (e) {
          if (gone(e)) return "not open";
          throw e;
        }
        if (trace?.is_complete) return "not open";
        const find = (spans) => {
          for (const s of spans ?? []) {
            if (s.external_id === root.spanId) return s;
            const deeper = find(s.spans);
            if (deeper) return deeper;
          }
          return null;
        };
        agent = find(trace?.spans);
        if (agent || waited >= spanWaitMs) break;
        await sleepImpl(spanPollMs);
      }
      if (agent) {
        await call("PATCH", `/v2/projects/${projectId}/spans/${agent.id}`,
          { log_stream_id: streamId, span_id: agent.id, output, duration_ns: durationNs, reliable: true });
      }
      if (closeTrace) {
        await call("PATCH", `/v2/projects/${projectId}/traces/${id}`,
          { log_stream_id: streamId, trace_id: id, output, duration_ns: durationNs, is_complete: true, reliable: true });
      }
      return agent ? "closed" : "closed without its agent span";
    },
  };
}
