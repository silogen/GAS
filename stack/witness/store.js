// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The witness's own state: a directory on a host IT controls, never a desk.
//
//   enrolled.json        which keys may sign for which ledger. Written only by
//                        witness-admin on this host; desks cannot enroll.
//   ledgers/<id>.jsonl   accepted checkpoints, append-only, one per line, each
//                        line carrying the hash of the line before it; a
//                        recovery's line (`rewind_to`) sets those after it aside
//   alarms.jsonl         every refusal, self-report and silence, append-only
//   witness-key.pem      Ed25519 key that cosigns accepted checkpoints
//
// The witness holds hashes and signatures only. It never receives a ledger row.

import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync } from "node:crypto";
import {
  closeSync,
  existsSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

import { keyIdOf } from "../shared/ledger_signer.js";

const SAFE_ID = /^[A-Za-z0-9._-]{1,128}$/;

export function sha256hex(text) {
  return createHash("sha256").update(text).digest("hex");
}

function appendLine(path, line) {
  const fd = openSync(path, "a", 0o640);
  try {
    writeSync(fd, `${line}\n`);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function readLines(path) {
  if (!existsSync(path)) return [];
  return readFileSync(path, "utf8").split("\n").filter(Boolean);
}

export class WitnessStore {
  #dir;
  #enrolled = null;
  #enrolledMtime = -1;
  #histories = new Map();

  constructor(dir) {
    if (!dir) throw new Error("witness state dir is required (WITNESS_STATE_DIR)");
    this.#dir = dir;
    mkdirSync(join(dir, "ledgers"), { recursive: true, mode: 0o750 });
  }

  get dir() {
    return this.#dir;
  }

  #enrolledPath() {
    return join(this.#dir, "enrolled.json");
  }

  /** Re-read when the file changes, so witness-admin takes effect without a restart. */
  enrolled() {
    const path = this.#enrolledPath();
    const mtime = existsSync(path) ? statSync(path).mtimeMs : 0;
    if (mtime !== this.#enrolledMtime) {
      this.#enrolled = mtime ? JSON.parse(readFileSync(path, "utf8")) : { ledgers: {} };
      this.#enrolled.ledgers ||= {};
      this.#enrolledMtime = mtime;
    }
    return this.#enrolled;
  }

  saveEnrolled(doc) {
    const path = this.#enrolledPath();
    writeFileSync(`${path}.tmp`, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o640 });
    renameSync(`${path}.tmp`, path);
    this.#enrolledMtime = -1;
  }

  ledgerPath(ledgerId) {
    if (!SAFE_ID.test(String(ledgerId))) throw new Error(`bad ledger id ${ledgerId}`);
    return join(this.#dir, "ledgers", `${ledgerId}.jsonl`);
  }

  #history(ledgerId) {
    let h = this.#histories.get(ledgerId);
    if (!h) {
      const lines = readLines(this.ledgerPath(ledgerId));
      h = { bySeq: new Map(), last: null, lastLineHash: null };
      for (const line of lines) {
        const rec = JSON.parse(line);
        if (rec.rewind_to != null) this.#rewound(h, rec.rewind_to);
        else {
          h.bySeq.set(rec.seq, rec);
          h.last = rec;
        }
        h.lastLineHash = sha256hex(line);
      }
      this.#histories.set(ledgerId, h);
    }
    return h;
  }

  latest(ledgerId) {
    return this.#history(ledgerId).last;
  }

  at(ledgerId, seq) {
    return this.#history(ledgerId).bySeq.get(seq) ?? null;
  }

  append(ledgerId, record) {
    const h = this.#history(ledgerId);
    const rec = { ...record, prev_line: h.lastLineHash };
    const line = JSON.stringify(rec);
    appendLine(this.ledgerPath(ledgerId), line);
    h.bySeq.set(rec.seq, rec);
    h.last = rec;
    h.lastLineHash = sha256hex(line);
    return rec;
  }

  /** Checkpoints after `seq` no longer count; their lines stay in the file. */
  #rewound(h, seq) {
    for (const s of [...h.bySeq.keys()]) if (s > seq) h.bySeq.delete(s);
    h.last = h.bySeq.get(seq) ?? null;
  }

  /** IT's recovery (core.js recover): the ledger's history goes on from checkpoint `rewind_to`. */
  rewind(ledgerId, record) {
    const h = this.#history(ledgerId);
    const line = JSON.stringify({ ...record, prev_line: h.lastLineHash });
    appendLine(this.ledgerPath(ledgerId), line);
    this.#rewound(h, record.rewind_to);
    h.lastLineHash = sha256hex(line);
  }

  alarm(alarm) {
    const rec = { time: Date.now() / 1000, ...alarm };
    appendLine(join(this.#dir, "alarms.jsonl"), JSON.stringify(rec));
    return rec;
  }

  alarms({ since = 0, ledgerId = null } = {}) {
    return readLines(join(this.#dir, "alarms.jsonl"))
      .map((l) => JSON.parse(l))
      .filter((a) => a.time >= since && (!ledgerId || a.ledger_id === ledgerId));
  }

  initKey() {
    const path = join(this.#dir, "witness-key.pem");
    if (existsSync(path)) throw new Error(`${path} exists; the witness key is not replaced in place`);
    const { privateKey, publicKey } = generateKeyPairSync("ed25519");
    writeFileSync(path, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    writeFileSync(join(this.#dir, "witness-key.pub.pem"), publicKey.export({ type: "spki", format: "pem" }), { mode: 0o644 });
    return { keyId: keyIdOf(publicKey) };
  }

  witnessKey() {
    const path = join(this.#dir, "witness-key.pem");
    if (!existsSync(path)) throw new Error(`no witness key at ${path}; run witness-admin init`);
    const privateKey = createPrivateKey(readFileSync(path));
    const publicKey = createPublicKey(privateKey);
    return {
      privateKey,
      publicKeyPem: publicKey.export({ type: "spki", format: "pem" }),
      keyId: keyIdOf(publicKey),
    };
  }
}
