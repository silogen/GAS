// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The read side of the audit store: one query, answered by whichever store
// holds the record.
//
//   query({ session, traceId, event, since, limit }) -> Promise<event[]>
//
// Every filter is optional and they are AND-ed. `since` is epoch seconds and
// `limit` caps the number of events returned. Events come back whole (the
// same JSON that was emitted) and in recorded order: insertion order for
// SQLite, event time for Splunk, which only differ for events emitted within
// the same millisecond by different planes.
//
// Nothing on a request path reads the record; this exists for the evidence
// side: conformance tests reading back what a sink wrote, checks that assert
// against what a store really holds, and comparing the Claude Code hook index
// with the canonical record.

import Database from "better-sqlite3";

import { AUTHORITY_LOG_SOURCETYPE } from "./splunk_hec_sink.js";

export class SqliteAuditReader {
  #dbPath;

  constructor({ dbPath }) {
    this.#dbPath = dbPath;
  }

  get target() {
    return this.#dbPath;
  }

  async query({ session, traceId, event, since, limit } = {}) {
    const where = [];
    const args = [];
    if (session !== undefined) {
      where.push("session = ?");
      args.push(session);
    }
    if (event !== undefined) {
      where.push("event = ?");
      args.push(event);
    }
    if (since !== undefined) {
      where.push("time >= ?");
      args.push(since);
    }
    if (traceId !== undefined) {
      where.push("json_extract(data, '$.trace_id') = ?");
      args.push(traceId);
    }
    let sql = "SELECT data FROM events";
    if (where.length) sql += ` WHERE ${where.join(" AND ")}`;
    sql += " ORDER BY id";
    if (limit !== undefined) {
      sql += " LIMIT ?";
      args.push(limit);
    }
    const db = new Database(this.#dbPath, { readonly: true, fileMustExist: true });
    try {
      return db
        .prepare(sql)
        .all(...args)
        .map((row) => JSON.parse(row.data));
    } finally {
      db.close();
    }
  }
}

/** Quote a value for a Splunk search term. */
export function splunkQuote(value) {
  return `"${String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

/** The SPL for one query. Field filters sit in the base search, so Splunk can
 *  use its term index for them; they rely on its search-time JSON extraction,
 *  which is on by default (SETUP.md). The authority log the ledger shipper
 *  also sends to the index is left out there, before `head`, as the SQLite
 *  reader reads only `events`. */
export function splunkSearchFor(index, { session, traceId, event, limit } = {}) {
  const terms = [`index=${splunkQuote(index)}`, `sourcetype!=${splunkQuote(AUTHORITY_LOG_SOURCETYPE)}`];
  if (session !== undefined) terms.push(`identity.session=${splunkQuote(session)}`);
  if (event !== undefined) terms.push(`event=${splunkQuote(event)}`);
  if (traceId !== undefined) terms.push(`trace_id=${splunkQuote(traceId)}`);
  let spl = `search ${terms.join(" ")} | sort 0 _time`;
  if (limit !== undefined) spl += ` | head ${Number(limit)}`;
  return spl;
}

export class SplunkAuditReader {
  #base;
  #index;
  #authorization;
  #fetch;
  #timeoutMs;

  /**
   * @param {{ url: string, index: string, token?: string, username?: string,
   *           password?: string, fetchImpl?: Function, timeoutMs?: number }} opts
   *   `url` is the management (search) API, usually port 8089 — not the HEC port.
   *   Authenticate with a Splunk authentication token, or a username and password.
   */
  constructor({ url, index, token, username, password, fetchImpl = globalThis.fetch, timeoutMs = 30_000 }) {
    this.#base = String(url ?? "").replace(/\/+$/, "");
    this.#index = index;
    if (token) this.#authorization = `Bearer ${token}`;
    else if (username) this.#authorization = `Basic ${Buffer.from(`${username}:${password ?? ""}`).toString("base64")}`;
    else throw new Error("SplunkAuditReader needs a search token or a username and password");
    this.#fetch = fetchImpl;
    this.#timeoutMs = timeoutMs;
  }

  get target() {
    return `${this.#base} (index=${this.#index})`;
  }

  async query(filters = {}) {
    const params = new URLSearchParams({
      search: splunkSearchFor(this.#index, filters),
      output_mode: "json",
    });
    if (filters.since !== undefined) params.set("earliest_time", String(filters.since));
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.#timeoutMs);
    let res;
    let text;
    try {
      res = await this.#fetch(`${this.#base}/services/search/v2/jobs/export`, {
        method: "POST",
        headers: {
          authorization: this.#authorization,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: params.toString(),
        signal: ctrl.signal,
      });
      text = await res.text();
    } finally {
      clearTimeout(timer);
    }
    if (!res.ok) {
      throw new Error(`Splunk search failed: HTTP ${res.status} ${text.slice(0, 300)}`);
    }
    // The export endpoint streams one JSON object per line; `preview` rows are
    // partial results superseded by the final ones.
    const events = [];
    for (const line of text.split("\n")) {
      if (!line.trim()) continue;
      const row = JSON.parse(line);
      if (row.preview || !row.result || typeof row.result._raw !== "string") continue;
      events.push(JSON.parse(row.result._raw));
    }
    return events;
  }
}
