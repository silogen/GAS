// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Does a file's content in the view follow from the native calls announced
// for it since the last commit? The commit's check (native_commit.js). It
// verifies what Claude Code did rather than predicting it: it accepts
// whichever occurrence Claude Code picked and the quote style it kept, and
// still refuses an announced Edit that wrote something else.
//
//   Write: the file is the announced content.
//   Edit: some occurrence of old_string in the file before, replaced by
//         new_string. Any start counts, overlapping ones included; with
//         replace_all, the occurrences are taken non-overlapping, left to
//         right, and every one is replaced.
//
// Outside the replaced text the file must be unchanged, byte for byte.
// Inside it, curly and straight quotes count as the same (Claude Code finds
// old_string with its quotes straightened, and writes the file's own quote
// style); a file with CRLF line endings is matched with old_string's and
// new_string's \n read as \r\n; and new_string may arrive without the spaces
// and tabs at the ends of its lines, which Claude Code strips in every file
// but Markdown. Several calls to one file are followed in order from the
// lease's content; the contents in between are never seen, so each
// candidate keeps the spans its Edits replaced, and only those are compared
// with quotes straightened.

const QUOTES = { "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"' };
const straighten = (s) => s.replace(/[\u2018\u2019\u201c\u201d]/g, (q) => QUOTES[q]);

/** Candidates a chain may branch into before the check gives up. */
const MAX_CANDIDATES = 1024;

/** Every start of `needle` in `hay`, overlapping ones included. */
function starts(hay, needle) {
  const out = [];
  if (!needle) return out;
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + 1)) out.push(i);
  return out;
}

/** Non-overlapping starts, left to right, as replaceAll takes them. */
function startsLeftToRight(hay, needle) {
  const out = [];
  if (!needle) return out;
  for (let i = hay.indexOf(needle); i >= 0; i = hay.indexOf(needle, i + needle.length)) out.push(i);
  return out;
}

/** The forms Claude Code may have written an Edit in, for a file `text`. */
function forms(input, text) {
  const trim = (s) => s.replace(/[ \t]+(?=\r?\n|$)/g, "");
  const base = [{ old: input.old_string, next: input.new_string }];
  if (text.includes("\r\n")) {
    const crlf = (s) => s.replace(/\r?\n/g, "\r\n");
    base.push({ old: crlf(input.old_string), next: crlf(input.new_string) });
  }
  const out = [...base];
  for (const f of base) if (trim(f.next) !== f.next) out.push({ old: f.old, next: trim(f.next) });
  return out;
}

/** `candidate` with `old` replaced by `next` at each of `at` (starts in its
 *  text), the replaced spans added to those it carries. */
function replace(candidate, at, oldLength, next) {
  const shift = next.length - oldLength;
  let text = "";
  let from = 0;
  const spans = [];
  at.forEach((p, i) => {
    text += candidate.text.slice(from, p) + next;
    from = p + oldLength;
    const start = p + i * shift;
    spans.push([start, start + next.length]);
  });
  text += candidate.text.slice(from);
  // A span carried from an earlier Edit moves with the text before it, and
  // one an occurrence overlapped becomes part of the new span.
  const moved = [];
  for (const [s, e] of candidate.spans) {
    const before = at.filter((p) => p + oldLength <= s).length;
    const overlaps = at.some((p) => p < e && s < p + oldLength);
    if (!overlaps) moved.push([s + before * shift, e + before * shift]);
  }
  return { text, spans: [...moved, ...spans].sort((a, b) => a[0] - b[0]) };
}

function edits(candidate, input) {
  const out = [];
  const plain = straighten(candidate.text);
  for (const { old, next } of forms(input, candidate.text)) {
    const needle = straighten(old);
    if (input.replace_all) {
      const at = startsLeftToRight(plain, needle);
      if (at.length) out.push(replace(candidate, at, old.length, next));
    } else {
      for (const p of starts(plain, needle)) out.push(replace(candidate, [p], old.length, next));
    }
  }
  return out;
}

/** `observed` is `candidate`'s text, with quotes straightened only inside
 *  the spans an Edit replaced. */
function same(candidate, observed) {
  if (candidate.text.length !== observed.length) return false;
  let at = 0;
  for (const [s, e] of candidate.spans) {
    if (candidate.text.slice(at, s) !== observed.slice(at, s)) return false;
    if (straighten(candidate.text.slice(s, e)) !== straighten(observed.slice(s, e))) return false;
    at = e;
  }
  return candidate.text.slice(at) === observed.slice(at);
}

/**
 * Whether `observed` follows from `before` by `calls`, in order: each
 * `{ tool, input }` a call Claude Code reported as done. `before` and
 * `observed` are the file's text, or null where there is no file.
 * @returns {{ ok: boolean, how: string }}
 */
export function followsFrom(before, calls, observed) {
  if (!calls.length) return before === observed ? { ok: true, how: "no call, no change" } : { ok: false, how: "changed with no call announced" };
  if (observed === null) return { ok: false, how: "deleted, which no native file tool does" };
  let candidates = before === null ? [null] : [{ text: before, spans: [] }];
  for (const [i, call] of calls.entries()) {
    const next = [];
    for (const c of candidates) {
      if (call.tool === "Write") {
        if (typeof call.input?.content !== "string") return { ok: false, how: `call ${i + 1} is a Write with no content` };
        next.push({ text: call.input.content, spans: [] });
      } else if (call.tool === "Edit") {
        if (typeof call.input?.old_string !== "string" || typeof call.input?.new_string !== "string") {
          return { ok: false, how: `call ${i + 1} is an Edit with no old_string or new_string` };
        }
        if (c) next.push(...edits(c, call.input));
      } else {
        return { ok: false, how: `call ${i + 1} is ${call.tool}, which changes no file` };
      }
    }
    const seen = new Set();
    candidates = next.filter((c) => {
      const key = `${c.text}\u0000${JSON.stringify(c.spans)}`;
      return seen.has(key) ? false : (seen.add(key), true);
    });
    if (!candidates.length) return { ok: false, how: `call ${i + 1} (${call.tool}) could not apply: no occurrence of its old_string` };
    if (candidates.length > MAX_CANDIDATES) return { ok: false, how: `more than ${MAX_CANDIDATES} ways the calls could have applied` };
  }
  return candidates.some((c) => same(c, observed))
    ? { ok: true, how: calls.length === 1 ? `the ${calls[0].tool} as announced` : `the ${calls.length} calls as announced, in order` }
    : { ok: false, how: "the file is not what the announced calls give" };
}

/** A file's bytes as text, or undefined when they are not UTF-8: an Edit is
 *  text, and bytes that are not cannot be compared as text. */
export function textOf(bytes) {
  if (bytes === null || bytes === undefined) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return undefined;
  }
}
