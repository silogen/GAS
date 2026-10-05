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

import { readFileSync, renameSync, writeFileSync } from "node:fs";
import Database from "better-sqlite3";

import { SplunkHecSink } from "./splunk_hec_sink.js";

export function watermarkPath(dbPath) {
  return `${dbPath}.splunk-shipped`;
}

/** The watermark as { id, eventId }; row 0 when nothing was shipped yet. */
export function readWatermark(path) {
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    if (e.code === "ENOENT") return { id: 0, eventId: null };
    throw e;
  }
  const m = /^(\d+) (\S+)\s*$/.exec(text);
  if (!m) throw new Error(`${path} is not a watermark ("<row id> <event_id>")`);
  return { id: Number(m[1]), eventId: m[2] };
}

function writeWatermark(path, id, eventId) {
  writeFileSync(`${path}.tmp`, `${id} ${eventId}\n`, { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}

/**
 * Ship every committed row after the watermark. Throws when the ledger or the
 * watermark cannot be used; a delivery failure is returned as `error`, with
 * the watermark left at the last page Splunk accepted.
 *
 * @param {{ dbPath: string, splunk: { url: string, token: string, index: string, ack?: boolean },
 *           statePath?: string, pageSize?: number, sinkOptions?: object }} args
 * @returns {Promise<{ shipped: number, watermark: number, error: string|null }>}
 */
export async function shipLedger({ dbPath, splunk, statePath = watermarkPath(dbPath), pageSize = 500, sinkOptions = {} }) {
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    let { id: watermark, eventId } = readWatermark(statePath);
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
    for (;;) {
      const rows = page.all(watermark, pageSize);
      if (rows.length === 0) return { shipped, watermark, error: null };
      const events = rows.map((row) => JSON.parse(row.data));
      const sink = new SplunkHecSink({ ...splunk, ack: Boolean(splunk.ack), log: () => {}, ...sinkOptions });
      for (const event of events) sink.emit(event);
      await sink.close();
      if (!sink.ok()) {
        return { shipped, watermark, error: sink.health().lastError ?? "Splunk did not accept the events" };
      }
      watermark = rows.at(-1).id;
      writeWatermark(statePath, watermark, String(events.at(-1).event_id ?? "-"));
      shipped += rows.length;
    }
  } finally {
    db.close();
  }
}
