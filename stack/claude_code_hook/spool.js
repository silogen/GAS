// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The hook's local spool: every event is appended here before it is sent, and
// a ledger beside it (<spool>.sent) lists which version of each event Splunk
// accepted.
//
// claude -p kills async hooks that are still running when the session ends,
// and Splunk can be down, so sending is best-effort and the spool is what is
// kept. drain.mjs ships whatever the ledger does not list. Delivery is
// at-least-once: a hook or drain that dies between Splunk's acceptance and the
// ledger write sends that event again, so readers dedupe on event_id.
//
// Several hook processes can append at once (one per tool call). Each event is
// a single appendFileSync of one line, and O_APPEND writes do not interleave.
//
// An event can be spooled more than once under the same event_id: the hook
// writes a provisional version before it asks DefenseClaw and the complete one
// after. Readers see the last version of each event, in first-spooled order.
// The ledger records versions, so a provisional one the drain sent while its
// hook was still waiting for DefenseClaw does not hide the complete one, which
// the next drain sends if the hook could not.

import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname } from "node:path";

/** One version of an event, as the ledger records it. */
const versionKey = (e) => `${e.event_id} ${createHash("sha256").update(JSON.stringify(e)).digest("hex").slice(0, 16)}`;

function readLines(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8")
    .split("\n")
    .filter((l) => l.trim() !== "");
}

export class HookSpool {
  constructor(path) {
    if (!path) throw new Error("HookSpool needs a path");
    this.path = path;
    this.ledgerPath = `${path}.sent`;
  }

  /** Append one event. Throws if the spool cannot be written; the hook
   *  catches that, because nothing it does may fail the tool call. */
  append(event) {
    mkdirSync(dirname(this.path), { recursive: true, mode: 0o700 });
    appendFileSync(this.path, `${JSON.stringify(event)}\n`, { mode: 0o600 });
  }

  /** Record that Splunk accepted these versions of events. */
  markSent(events) {
    if (!events.length) return;
    appendFileSync(this.ledgerPath, events.map((e) => `${versionKey(e)}\n`).join(""), { mode: 0o600 });
  }

  /** The ids of the events Splunk accepted, in any version. */
  sentIds() {
    return new Set(readLines(this.ledgerPath).map((line) => line.split(" ")[0]));
  }

  /** The last version of every spooled event, in first-spooled order, and how
   *  many lines could not be parsed (a hook killed in the middle of a write). */
  all() {
    const latest = new Map();
    let unreadable = 0;
    for (const line of readLines(this.path)) {
      try {
        const e = JSON.parse(line);
        if (e && typeof e.event_id === "string") latest.set(e.event_id, e);
        else unreadable += 1;
      } catch {
        unreadable += 1;
      }
    }
    return { events: [...latest.values()], unreadable };
  }

  /** The spooled events whose last version the ledger does not mark sent. */
  unsent() {
    const sent = new Set(readLines(this.ledgerPath));
    const { events, unreadable } = this.all();
    return { events: events.filter((e) => !sent.has(versionKey(e))), unreadable };
  }
}
