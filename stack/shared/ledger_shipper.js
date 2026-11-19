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

import { readFileSync, renameSync, writeFileSync } from "node:fs";
import Database from "better-sqlite3";

import { SplunkHecSink } from "./splunk_hec_sink.js";
import { LAYERS, layerOf } from "./trace_layers.js";

export function watermarkPath(dbPath) {
  return `${dbPath}.splunk-shipped`;
}

const layersKey = (layers) => (!layers || LAYERS.every((l) => layers.has(l)) ? "all" : LAYERS.filter((l) => layers.has(l)).join(","));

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

function writeWatermark(path, id, eventId, layers) {
  writeFileSync(`${path}.tmp`, `${id} ${eventId}${layers === "all" ? "" : ` ${layers}`}\n`, { mode: 0o600 });
  renameSync(`${path}.tmp`, path);
}

/**
 * Ship every committed row after the watermark. Throws when the ledger or the
 * watermark cannot be used; a delivery failure is returned as `error`, with
 * the watermark left at the last page Splunk accepted.
 *
 * @param {{ dbPath: string, splunk: { url: string, token: string, index: string, ack?: boolean },
 *           statePath?: string, pageSize?: number, sinkOptions?: object, layers?: Set<string>|null }} args
 *   `layers`: ship only rows of these layers (null: every row, whatever its layer)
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
      const sending = events.filter(keep);
      if (sending.length) {
        const sink = new SplunkHecSink({ ...splunk, ack: Boolean(splunk.ack), log: () => {}, ...sinkOptions });
        for (const event of sending) sink.emit(event);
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
