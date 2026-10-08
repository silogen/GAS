// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authority history inside the desk ledger (AUDIT_DB). Own hash chain.
// Freeze product name: authority chain (plan id L4). Wire later: L4Record.
// Not EVENTS. Toolcalls never enter this table.
//
// prev_hash is sha256 of the previous row's data column — same pointer
// algorithm as events. Genesis is null. Not a signature. Not L3.

import { createHash } from "node:crypto";

export function hashChainData(data) {
  return createHash("sha256").update(String(data), "utf8").digest("hex");
}

export function migrateAuthorityChain(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS authority_history (
      id           INTEGER PRIMARY KEY AUTOINCREMENT,
      time         REAL NOT NULL,
      op           TEXT NOT NULL,
      lease_id     TEXT NOT NULL,
      campaign_id  TEXT,
      command_id   TEXT NOT NULL,
      data         TEXT NOT NULL
    );
  `);
}

/** Bind prepared statements for appends inside an existing SQLite transaction. */
export function bindAuthorityChain(db) {
  const last = db.prepare(
    "SELECT data FROM authority_history ORDER BY id DESC LIMIT 1",
  );
  const insert = db.prepare(`
    INSERT INTO authority_history (time, op, lease_id, campaign_id, command_id, data)
    VALUES (@time, @op, @lease_id, @campaign_id, @command_id, @data)
  `);
  return {
    append(rec) {
      const prev = last.get();
      const time = rec.time ?? Date.now() / 1000;
      const campaign_id = rec.campaign_id ?? null;
      const body = {
        op: rec.op,
        lease_id: rec.lease_id,
        campaign_id,
        command_id: rec.command_id,
        lease_epoch: rec.lease_epoch ?? null,
        state: rec.state ?? null,
        code: rec.code ?? "ok",
        time,
        prev_hash: prev ? hashChainData(prev.data) : null,
      };
      const data = JSON.stringify(body);
      insert.run({
        time,
        op: body.op,
        lease_id: body.lease_id,
        campaign_id,
        command_id: body.command_id,
        data,
      });
      return body;
    },
  };
}
