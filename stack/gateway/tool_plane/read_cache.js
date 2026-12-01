// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Repeated-read cache for the gateway's read tool (GAS_READ_CACHE, off unless set).
// It works on lines: a model rarely reads the same range twice, but often reads
// another range of a file it has read, overlapping the first.
//
//   tokens  Every read runs and is recorded as always. Lines the model was already
//           sent, with the same text at the same number, are left out of what it
//           gets, as one note per run of them naming the read that sent them. If
//           any line it was sent has changed, the whole result is sent and the
//           file's record starts again.
//   skip    A read whose every line the turn's lease already got from earlier
//           reads, with no write, edit or run since in this session, is answered
//           from those lines without running. It is recorded as
//           axis.toolcall.cached. Nothing is read beyond what the model asks for,
//           so ingress screening sees the same content as without the cache.
//   both    skip, then tokens.
//
// Only a result made of numbered lines is used; a refusal, a hold, a withheld
// notice or an empty file passes through untouched. tokens assumes the model
// still holds what it was sent: a harness that drops old tool results from its
// context (compaction) can lose those lines, so it is off by default. skip trusts
// that nothing but write, edit and run changes the workspace, under one lease.

import { READ_MAX_LINES } from "./file_tools.js";

const MODES = new Set(["off", "tokens", "skip", "both"]);

// The read program's limit on one result (OUT_CHARS in file_tools.js), less a
// margin for how it counts. A range that comes near it is run, so the cut and
// its note stay the program's own.
const READ_OUT_CHARS = 100000 - 4096;
// Shorter runs of already-sent lines are sent again: a note costs about as much.
const MIN_RUN = 5;

/** GAS_READ_CACHE: off (the default), tokens, skip or both. Any other value stops the gateway. */
export function readCacheMode(env = process.env) {
  const value = String(env.GAS_READ_CACHE ?? "").trim() || "off";
  if (!MODES.has(value)) throw new Error(`GAS_READ_CACHE must be off|tokens|skip|both, got ${value}`);
  return value;
}

const NUMBERED = /^ *(\d+)\t(.*)$/;
const MORE = /^\[more lines follow: read again with offset=(\d+)\]$/;
const NOTE = /^\[[^\]\n]*\]$/;

/**
 * A read's result as `{ first, lines, more, tail }`, or null when it is not numbered
 * lines in order. The result is the read program's output, trimmed (the first line
 * can come without its padding), then `[exit 0]` and any notes after it, kept as `tail`.
 */
export function parseRead(text) {
  if (typeof text !== "string") return null;
  const rows = text.split("\n");
  const exit = rows.indexOf("[exit 0]");
  if (exit < 1 || !rows.slice(exit + 1).every((r) => NOTE.test(r))) return null;
  const lines = [];
  let first = null;
  let more = null;
  for (let i = 0; i < exit; i += 1) {
    const m = NUMBERED.exec(rows[i]);
    if (m && more === null) {
      const n = Number(m[1]);
      if (first === null) first = n;
      else if (n !== first + lines.length) return null;
      lines.push(m[2]);
      continue;
    }
    const t = i === exit - 1 ? MORE.exec(rows[i]) : null;
    if (!t) return null;
    more = Number(t[1]);
  }
  return lines.length ? { first, lines, more, tail: rows.slice(exit).join("\n") } : null;
}

const numbered = (n, text) => `${String(n).padStart(6)}\t${text}\n`;
const span = (a, b) => (a === b ? `line ${a}` : `lines ${a}-${b}`);

export function unsentNote(from, to, earlier) {
  return `[${span(from, to)} not repeated: unchanged since your read of ${span(earlier.first, earlier.last)} of this file]\n`;
}

function readSucceeded(out) {
  return out?.ran === true && out?.result?.code === 0 && !out?.result?.timedOut && typeof out?.mcpText === "string";
}

/** @param {{ mode: string, emit?: (event: string, fields: object) => void }} opts */
export function createReadCache({ mode, emit = () => {} }) {
  const tokensOn = mode === "tokens" || mode === "both";
  const skipOn = mode === "skip" || mode === "both";
  const sent = new Map(); // path -> Map(line -> { text, read })     (tokens)
  const held = new Map(); // path -> { leaseId, lines: Map, eof }     (skip)
  const stats = { reads: 0, skipped: 0, trimmed: 0, lines_unsent: 0, chars_saved: 0 };

  return {
    mode,
    stats,
    /** A write, edit or run: anything may have changed in the workspace. */
    mutated() {
      held.clear();
    },
    /**
     * A read through the cache. `run()` runs it as the gateway always does.
     * @param {object} args the read's arguments
     * @param {string|null} leaseId the turn's lease
     * @param {() => Promise<object>} run
     */
    async read(args, leaseId, run) {
      stats.reads += 1;
      const path = String(args?.file_path ?? "");
      const start = args?.offset ?? 1;
      const count = args?.limit ?? READ_MAX_LINES;
      if (skipOn) {
        const text = fromHeld(path, leaseId, start, count);
        if (text !== null) {
          stats.skipped += 1;
          emit("axis.toolcall.cached", { tool: { name: "read" }, lease_id: leaseId, file_path: path, chars: text.length });
          return trim(path, { ran: true, cached: true, result: { code: 0, timedOut: false }, mcpText: text });
        }
      }
      const out = await run();
      if (!readSucceeded(out)) return out;
      if (skipOn) hold(path, leaseId, out.mcpText);
      return trim(path, out);
    },
  };

  function hold(path, leaseId, text) {
    const r = parseRead(text);
    if (!r) return;
    let h = held.get(path);
    if (!h || h.leaseId !== leaseId) held.set(path, (h = { leaseId, lines: new Map(), eof: null, tail: r.tail }));
    r.lines.forEach((line, i) => h.lines.set(r.first + i, line));
    if (r.more === null) h.eof = r.first + r.lines.length - 1;
    h.tail = r.tail;
  }

  // The read's text built from held lines as the read program would print it, or
  // null when a line it needs is not held, or the result would reach its limit.
  function fromHeld(path, leaseId, start, count) {
    const h = held.get(path);
    if (!h || !leaseId || h.leaseId !== leaseId) return null;
    const end = start + count - 1;
    let text = "";
    for (let n = start; n <= end; n += 1) {
      if (h.eof !== null && n > h.eof) return n > start ? text + h.tail : null;
      if (!h.lines.has(n)) return null;
      text += numbered(n, h.lines.get(n));
      if (text.length >= READ_OUT_CHARS) return null;
    }
    if (h.eof !== null && end >= h.eof) return text + h.tail;
    if (!h.lines.has(end + 1) && h.eof === null) return null;
    return text + `[more lines follow: read again with offset=${end + 1}]\n` + h.tail;
  }

  function trim(path, out) {
    if (!tokensOn) return out;
    const r = parseRead(out.mcpText);
    if (!r) return out;
    const read = { first: r.first, last: r.first + r.lines.length - 1 };
    let seen = sent.get(path);
    if (seen && r.lines.some((line, i) => seen.has(r.first + i) && seen.get(r.first + i).text !== line)) seen = null;
    if (!seen) sent.set(path, (seen = new Map()));

    let text = "";
    let unsent = 0;
    const earlierReads = new Set();
    for (let i = 0; i < r.lines.length; ) {
      const prior = seen.get(r.first + i)?.read;
      let j = i;
      while (j < r.lines.length && prior && seen.get(r.first + j)?.read === prior) j += 1;
      if (prior && j - i >= MIN_RUN) {
        text += unsentNote(r.first + i, r.first + j - 1, prior);
        unsent += j - i;
        earlierReads.add(prior);
        i = j;
        continue;
      }
      const stop = prior ? j : i + 1;
      for (; i < stop; i += 1) {
        text += numbered(r.first + i, r.lines[i]);
        seen.set(r.first + i, { text: r.lines[i], read });
      }
    }
    if (!unsent) return out;
    if (r.more !== null) text += `[more lines follow: read again with offset=${r.more}]\n`;
    text += r.tail;
    stats.trimmed += 1;
    stats.lines_unsent += unsent;
    stats.chars_saved += out.mcpText.length - text.length;
    emit("axis.read.unchanged", {
      tool: { name: "read" },
      file_path: path,
      lines_unsent: unsent,
      chars_saved: out.mcpText.length - text.length,
      earlier_reads: [...earlierReads].map((e) => span(e.first, e.last)),
    });
    return { ...out, mcpText: text };
  }
}
