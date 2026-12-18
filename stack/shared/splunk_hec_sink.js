// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Splunk HTTP Event Collector (HEC) audit sink: the Splunk implementation of
// the sink interface in sink_contract.js.
//
// It cannot write synchronously, which is the case the interface was written
// to allow: emit() only serialises the event and queues it, and flush() sends
// the queue to /services/collector/event in batches. flush() is where
// "everything accepted so far is durable" is earned; nothing is sent before
// it or close() is called. Nothing about ok() changes: a batch that cannot be
// delivered is a dropped event, and the sink stays unhealthy for the rest of
// its life, exactly like a failed SQLite insert.
//
// Delivery:
//   - Network errors, timeouts, HTTP 5xx, 429 and HEC code 9 (server busy) are
//     retried with exponential backoff, maxRetries times.
//   - Any other 4xx is final: a bad token or an index the token may not write
//     ("Incorrect index", code 7) will not fix itself, so retrying would only
//     delay the moment ok() reports the gap.
//   - With `ack: true` (the token has indexer acknowledgement enabled), an
//     event counts as recorded only once Splunk says it was indexed. Without
//     it, HTTP 200 means "received", which is weaker. A batch that is never
//     acknowledged is resent, so delivery is at-least-once: a resend after a
//     lost acknowledgement can duplicate events, which is the documented HEC
//     trade-off. event_id is the deduplication key.
//
// The event is sent unchanged as the HEC `event` field, byte-identical to the
// SQLite `data` column, so a query written against either store reads the
// same JSON. The envelope around it only adds routing: index, sourcetype,
// source (the producing plane) and host (the device).
//
// `eventAsString: true` sends `event` as a JSON string holding those bytes
// (the row's own when emit() is given them) instead of as an object. A hop
// that decodes and re-encodes the envelope, as the Splunk OpenTelemetry
// Collector does, re-sorts an object's keys but passes a string through.

import { randomUUID } from "node:crypto";

/** The authority log's copy (ledger_shipper.js shipAuthorityLog), beside the events in their index. */
export const AUTHORITY_LOG_SOURCETYPE = "axis:authority_log";

/** Sourcetype per event family. Kept stable so saved Splunk searches survive. */
export function sourcetypeFor(eventName) {
  const name = String(eventName ?? "");
  if (name === "axis.toolcall") return "axis:toolcall";
  if (name.startsWith("axis.session")) return "axis:session";
  if (name.startsWith("llm.")) return "axis:llm";
  if (name.startsWith("claude_code.")) return "axis:cc_hook";
  return "axis:event";
}

/** The HEC envelope for one audit event. Exported for tests and for tools that
 *  replay an existing record into Splunk. A stream that is not of events (the
 *  authority log's records) names its own sourcetype and source. With
 *  `asString`, `event` is `raw` (the event's stored JSON) or else the event
 *  serialised. */
export function hecEnvelope(event, { index, sourcetype = null, source = null, asString = false, raw = null }) {
  const envelope = {
    sourcetype: sourcetype ?? sourcetypeFor(event?.event),
    index,
    event: asString ? (raw ?? JSON.stringify(event)) : event,
  };
  if (typeof event?.time === "number" && Number.isFinite(event.time)) envelope.time = event.time;
  if (event?.ingest_source ?? source) envelope.source = event?.ingest_source ?? source;
  if (event?.identity?.device_id) envelope.host = event.identity.device_id;
  return envelope;
}

/** Normalise a configured HEC URL to its base (scheme://host:port), accepting
 *  the base itself or any path under /services/collector. */
export function hecBaseUrl(url) {
  const trimmed = String(url ?? "").replace(/\/+$/, "");
  const at = trimmed.indexOf("/services/collector");
  return at === -1 ? trimmed : trimmed.slice(0, at);
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

export class SplunkHecSink {
  #base;
  #token;
  #index;
  #ack;
  #channel = randomUUID();
  #batchSize;
  #maxRetries;
  #retryBaseMs;
  #requestTimeoutMs;
  #ackTimeoutMs;
  #ackPollMs;
  #fetch;
  #log;
  #sourcetype;
  #source;
  #eventAsString;

  #queue = [];
  #inflight = 0;
  #sending = Promise.resolve();
  #open = true;
  #closing = null;
  #misconfigured = null;

  #healthy = true;
  #dropped = 0;
  #sent = 0;
  #lastError = null;

  constructor({
    url,
    token,
    index,
    ack = false,
    batchSize = 50,
    maxRetries = 5,
    retryBaseMs = 250,
    requestTimeoutMs = 5000,
    ackTimeoutMs = 30_000,
    ackPollMs = 500,
    fetchImpl = globalThis.fetch,
    log = (...a) => console.error("[splunk-hec-sink]", ...a),
    sourcetype = null,
    source = null,
    eventAsString = false,
  } = {}) {
    this.#sourcetype = sourcetype;
    this.#source = source;
    this.#eventAsString = Boolean(eventAsString);
    this.#base = hecBaseUrl(url);
    this.#token = token ?? "";
    this.#index = index;
    this.#ack = Boolean(ack);
    this.#batchSize = Math.max(1, batchSize);
    this.#maxRetries = Math.max(0, maxRetries);
    this.#retryBaseMs = Math.max(0, retryBaseMs);
    this.#requestTimeoutMs = requestTimeoutMs;
    this.#ackTimeoutMs = ackTimeoutMs;
    this.#ackPollMs = ackPollMs;
    this.#fetch = fetchImpl;
    this.#log = log;
    // A sink that cannot possibly deliver is unhealthy from the start, the way
    // SqliteSink is when its file cannot be opened, and every event it is
    // handed is a drop.
    if (!this.#base || !/^https?:\/\//.test(this.#base)) {
      this.#misconfigured = `HEC URL is not an http(s) URL: ${JSON.stringify(url)}`;
    } else if (!this.#token) {
      this.#misconfigured = "no HEC token configured";
    } else if (!this.#index) {
      this.#misconfigured = "no Splunk index configured";
    }
    if (this.#misconfigured) {
      this.#healthy = false;
      this.#lastError = this.#misconfigured;
    }
  }

  /** True if nothing has been dropped since construction. Sticky: see
   *  sink_contract.js. Events still queued are not drops; flush() first when
   *  the answer has to cover them. */
  ok() {
    return this.#healthy;
  }

  health() {
    return {
      ok: this.ok(),
      target: `${this.#base}/services/collector/event (index=${this.#index})`,
      dropped: this.#dropped,
      lastError: this.#lastError,
      pending: this.#queue.length + this.#inflight,
      sent: this.#sent,
    };
  }

  /** Queue one event for the next flush(). Never throws. The event is
   *  serialised here, so an unserialisable event is a drop now rather than a
   *  surprise later. `raw`, the event as stored, is what goes as the string
   *  with eventAsString. */
  emit(event, raw = null) {
    try {
      if (!this.#open) throw new Error("sink is closed");
      if (this.#misconfigured) throw new Error(this.#misconfigured);
      const line = JSON.stringify(hecEnvelope(event, {
        index: this.#index, sourcetype: this.#sourcetype, source: this.#source, asString: this.#eventAsString, raw,
      }));
      if (typeof line !== "string") throw new Error("event is not serialisable to JSON");
      this.#queue.push(line);
    } catch (e) {
      this.#drop(1, e.message || String(e));
    }
    return event;
  }

  /** Deliver everything accepted so far. Never rejects: an undeliverable batch
   *  is a dropped event and surfaces through ok(). */
  flush() {
    this.#sending = this.#sending
      .then(() => this.#drain())
      .catch((e) => this.#drop(0, e.message || String(e)));
    return this.#sending;
  }

  /** Refuse further events, then flush what was accepted. Idempotent.
   *
   *  Writes stop SYNCHRONOUSLY, before the first await, so a caller that does
   *  not await close() still sees a later emit() recorded as a drop. */
  close() {
    if (!this.#closing) {
      this.#open = false;
      this.#closing = this.flush();
    }
    return this.#closing;
  }

  async #drain() {
    while (this.#queue.length) {
      const batch = this.#queue.splice(0, this.#batchSize);
      this.#inflight = batch.length;
      let error;
      try {
        error = await this.#deliver(batch.join("\n"));
      } catch (e) {
        error = e.message || String(e);
      }
      this.#inflight = 0;
      if (error) this.#drop(batch.length, error);
      else this.#sent += batch.length;
    }
  }

  /** Send one batch, retrying what can succeed later. Resolves to null on
   *  success, else to the reason the batch was given up on. */
  async #deliver(body) {
    for (let attempt = 0; ; attempt += 1) {
      const r = await this.#sendOnce(body);
      if (r.ok) return null;
      if (!r.retryable || attempt >= this.#maxRetries) return r.error;
      await sleep(this.#retryBaseMs * 2 ** attempt);
    }
  }

  async #sendOnce(body) {
    let res;
    let text;
    try {
      res = await this.#request("/services/collector/event", body);
      text = await res.text();
    } catch (e) {
      return { ok: false, retryable: true, error: `HEC unreachable: ${e.message || e}` };
    }
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      /* not JSON; the status decides */
    }
    const code = parsed?.code ?? 0;
    if (res.status >= 200 && res.status < 300 && code === 0) {
      if (!this.#ack) return { ok: true };
      if (typeof parsed?.ackId !== "number") {
        return {
          ok: false,
          retryable: false,
          error: "HEC returned no ackId; indexer acknowledgement is not enabled on this token",
        };
      }
      return this.#awaitAck(parsed.ackId);
    }
    const retryable = res.status >= 500 || res.status === 429 || code === 9;
    const detail = parsed ? `code ${code}: ${parsed.text}` : text.slice(0, 200);
    return { ok: false, retryable, error: `HEC ${res.status} ${detail}` };
  }

  async #awaitAck(ackId) {
    const deadline = Date.now() + this.#ackTimeoutMs;
    const body = JSON.stringify({ acks: [ackId] });
    while (Date.now() < deadline) {
      try {
        const res = await this.#request(`/services/collector/ack?channel=${this.#channel}`, body);
        const parsed = await res.json().catch(() => null);
        if (res.ok && parsed?.acks?.[String(ackId)] === true) return { ok: true };
      } catch {
        /* keep polling until the deadline */
      }
      await sleep(this.#ackPollMs);
    }
    return {
      ok: false,
      retryable: true,
      error: `HEC did not acknowledge ackId ${ackId} within ${this.#ackTimeoutMs} ms`,
    };
  }

  async #request(path, body) {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.#requestTimeoutMs);
    try {
      return await this.#fetch(`${this.#base}${path}`, {
        method: "POST",
        headers: {
          authorization: `Splunk ${this.#token}`,
          "content-type": "application/json",
          "x-splunk-request-channel": this.#channel,
        },
        body,
        signal: ctrl.signal,
        // A redirect is final: following it would leave a collector's host.
        redirect: "manual",
      });
    } finally {
      clearTimeout(timer);
    }
  }

  #drop(count, reason) {
    this.#dropped += count;
    this.#lastError = reason;
    this.#healthy = false;
    this.#log(`${count} event(s) dropped:`, reason);
  }
}
