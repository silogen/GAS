// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Copies the SQLite ledger's committed events to Splunk's main index.
//
// The planes write only the ledger, which stays the record; Splunk holds a
// replica, which can always catch up because the ledger keeps everything.
// Each row's `data` goes to HEC unchanged, prev_hash included, so Splunk holds
// the same events and their chain can be checked against the ledger.
//
// Rows go in id order after a watermark: the id and event_id of the last row
// Splunk accepted, kept in a file beside the ledger, since only the broker
// writes the ledger itself. The watermark moves only after Splunk accepted a
// page of rows (with indexer acknowledgement on, once they are indexed), so a
// failed run resends from there on the next: delivery is at-least-once, and
// readers deduplicate on event_id. A ledger that no longer holds that event at
// that row was replaced, and is refused rather than shipped from the middle.
//
// `layers` (shared/trace_layers.js) leaves whole rows of the other layers out,
// never part of a row, so what Splunk holds is still the rows as written; a
// copy without every layer cannot show its chain unbroken. The watermark names
// the layers it was shipped with, and a run with others is refused, so a copy
// never has layers for only part of its rows.
//
// shipAuthorityLog copies the authority log (`authority_log`: each lease's
// mint, child mint, renew, revoke and end, hash-chained) as its own stream,
// sourcetype `axis:authority_log`, after a watermark of its own. Each page's
// chain is checked before it is sent, and a broken chain is refused, so what
// Splunk holds of it extends an unbroken chain from the first record.

import { readFileSync, renameSync, writeFileSync } from "node:fs";
import Database from "better-sqlite3";

import { GENESIS_PREV, verifyAuthorityRows } from "./authority_log.js";
import { AUTHORITY_LOG_SOURCETYPE, SplunkHecSink } from "./splunk_hec_sink.js";
import { LAYERS, layerOf } from "./trace_layers.js";

export { AUTHORITY_LOG_SOURCETYPE };

export function watermarkPath(dbPath) {
  return `${dbPath}.splunk-shipped`;
}

export const layersKey = (layers) => (!layers || LAYERS.every((l) => layers.has(l)) ? "all" : LAYERS.filter((l) => layers.has(l)).join(","));

/** The watermark as { id, eventId, layers }; row 0 when nothing was shipped yet. */
export function readWatermark(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    if (e.code === "ENOENT") return { id: 0, eventId: null, layers: null };
    throw e;
  }
  const m = /^(\d+) (\S+)(?: (\S+))?\s*$/.exec(text);
  if (!m) throw new Error(`${path} is not a watermark ("<row id> <event_id> [layers]")`);
  return { id: Number(m[1]), eventId: m[2], layers: m[3] ?? "all" };
}

export function writeWatermark(path, id, eventId, layers) {
  writeFileSync(`${path}.tmp`, `${id} ${eventId}${layers === "all" ? "" : ` ${layers}`}\n`, { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}

/**
 * Ship every committed row after the watermark. Throws when the ledger or the
 * watermark cannot be used; a delivery failure is returned as `error`, with
 * the watermark left at the last page Splunk accepted.
 *
 * @param {{ dbPath: string, splunk: { url: string, token: string, index: string, ack?: boolean, eventAsString?: boolean },
 *           statePath?: string, pageSize?: number, sinkOptions?: object, layers?: Set<string>|null }} args
 *   `layers`: ship only rows of these layers (null: every row, whatever its layer)
 *   `splunk.eventAsString`: each row's `data` goes as a string, its bytes as stored
 * @returns {Promise<{ shipped: number, withheld?: number, watermark: number, error: string|null }>}
 *   `withheld`: rows of the layers left out, only when some are
 */
export async function shipLedger({ dbPath, splunk, statePath = watermarkPath(dbPath), pageSize = 500, sinkOptions = {}, layers = null }) {
  const key = layersKey(layers);
  const keep = key === "all" ? () => true : (event) => layers.has(layerOf(event?.event));
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    let { id: watermark, eventId, layers: shippedWith } = readWatermark(statePath);
    if (watermark > 0 && shippedWith !== key) {
      throw new Error(
        `${statePath} was shipped with layers ${shippedWith}, not ${key}; ` +
          `ship with ${shippedWith}, or delete it and clear the index to ship this ledger again with ${key}`,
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
    let shipped = 0;
    let withheld = 0;
    const result = (error) => ({ shipped, ...(key === "all" ? {} : { withheld }), watermark, error });
    for (;;) {
      const rows = page.all(watermark, pageSize);
      if (rows.length === 0) return result(null);
      const events = rows.map((row) => JSON.parse(row.data));
      const sending = rows.map((row, i) => [events[i], row.data]).filter(([event]) => keep(event));
      if (sending.length) {
        const sink = new SplunkHecSink({ ...splunk, ack: Boolean(splunk.ack), log: () => {}, ...sinkOptions });
        for (const [event, data] of sending) sink.emit(event, data);
        await sink.close();
        if (!sink.ok()) {
          return result(sink.health().lastError ?? "Splunk did not accept the events");
        }
      }
      watermark = rows.at(-1).id;
      writeWatermark(statePath, watermark, String(events.at(-1).event_id ?? "-"), key);
      shipped += sending.length;
      withheld += events.length - sending.length;
    }
  } finally {
    db.close();
  }
}

export function authorityWatermarkPath(dbPath) {
  return `${dbPath}.splunk-shipped-authority-log`;
}

/** The authority log's watermark as { seq, head }; seq 0 when nothing was shipped yet. */
export function readAuthorityWatermark(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    if (e.code === "ENOENT") return { seq: 0, head: GENESIS_PREV };
    throw e;
  }
  const m = /^(\d+) ([0-9a-f]{64})\s*$/.exec(text);
  if (!m) throw new Error(`${path} is not an authority log watermark ("<seq> <head>")`);
  return { seq: Number(m[1]), head: m[2] };
}

/** One authority_log row as Splunk holds it: every column, the record's bytes in hex. */
export function authorityLogRecord(row) {
  return {
    stream: "authority_log",
    seq: row.seq, type: row.type, lease_id: row.lease_id, parent_lease_id: row.parent_lease_id ?? null,
    epoch: row.epoch ?? null, state: row.state ?? null, spec_id: row.spec_id ?? null,
    prev_hash: row.prev_hash, payload_sha256: row.payload_sha256, payload: row.payload,
    record: Buffer.from(row.record).toString("hex"), head: row.head, time: row.time,
  };
}

/**
 * Ship every authority_log record after its watermark, each page's chain
 * checked first. Throws when the ledger, the watermark or the chain cannot be
 * used; a delivery failure is returned as `error`, with the watermark left at
 * the last page Splunk accepted.
 *
 * @param {{ dbPath: string, splunk: { url: string, token: string, index: string, ack?: boolean, eventAsString?: boolean },
 *           statePath?: string, pageSize?: number, sinkOptions?: object }} args
 *   `splunk.eventAsString`: each record goes as the string authorityLogRecord() serialises to
 * @returns {Promise<{ shipped: number, seq: number, absent?: true, error: string|null }>}
 *   `absent`: the ledger has no authority log
 */
export async function shipAuthorityLog({ dbPath, splunk, statePath = authorityWatermarkPath(dbPath), pageSize = 500, sinkOptions = {} }) {
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    let { seq, head } = readAuthorityWatermark(statePath);
    if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'authority_log'").get()) {
      if (seq > 0) throw new Error(`${dbPath} has no authority log, but ${statePath} says ${seq} record(s) of one were shipped`);
      return { shipped: 0, seq: 0, absent: true, error: null };
    }
    if (seq > 0) {
      const at = db.prepare("SELECT head FROM authority_log WHERE seq = ?").get(seq);
      if (at?.head !== head) {
        throw new Error(
          `${dbPath} does not hold authority log record ${seq} with head ${head}, so it is not the ledger that was shipped; ` +
            `delete ${statePath} to ship this one from the start`,
        );
      }
    }
    const page = db.prepare(
      `SELECT seq, type, lease_id, parent_lease_id, epoch, state, spec_id, prev_hash, payload_sha256, payload, record, head, time
         FROM authority_log WHERE seq > ? ORDER BY seq LIMIT ?`,
    );
    let shipped = 0;
    for (;;) {
      const rows = page.all(seq, pageSize);
      if (rows.length === 0) return { shipped, seq, error: null };
      const chain = verifyAuthorityRows(rows, { prevSeq: seq, prevHead: head });
      if (!chain.ok) throw new Error(`${dbPath}: ${chain.error}; nothing from there is shipped`);
      const sink = new SplunkHecSink({
        ...splunk, ack: Boolean(splunk.ack), log: () => {}, ...sinkOptions,
        sourcetype: AUTHORITY_LOG_SOURCETYPE, source: "authority_log",
      });
      for (const row of rows) sink.emit(authorityLogRecord(row));
      await sink.close();
      if (!sink.ok()) return { shipped, seq, error: sink.health().lastError ?? "Splunk did not accept the records" };
      seq = chain.seq;
      head = chain.head;
      writeFileSync(`${statePath}.tmp`, `${seq} ${head}\n`, { mode: 0o600 });
      renameSync(`${statePath}.tmp`, statePath);
      shipped += rows.length;
    }
  } finally {
    db.close();
  }
}
