#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Does a file's new content follow from the native call that was announced?
// This is the check the commit makes (section 3 of the plan): it verifies
// what Claude Code did rather than predicting it, so it accepts whichever
// occurrence Claude Code picked and the quote style it kept, and still
// refuses an announced Edit that wrote something else.
//
//   Edit: some occurrence of old_string in the file before, replaced by
//         new_string, gives the file after. Any start position counts,
//         overlapping ones included. With replace_all, the occurrences are
//         taken non-overlapping, left to right, and every one is replaced.
//   Write: the file after is the announced content.
//
// Outside the replaced text the file must be unchanged, byte for byte.
// Inside it, curly and straight quotes count as the same (Claude Code finds
// old_string with its quotes straightened, and keeps the file's own quote
// style in what it writes); a file with CRLF line endings is matched with
// old_string's and new_string's \n read as \r\n; and new_string may arrive
// without the spaces and tabs at the ends of its lines, which Claude Code
// strips in every file but Markdown.
//
// node edit_check.mjs --corpus FILE   checks each entry of a corpus written by
//   probes.py edits ({name, tool, input, before, after, changed}), and a
//   planted mismatch for each, and prints PASS, FAIL and NOTE lines.

import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const QUOTES = { "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"' };
const straighten = (s) => s.replace(/[\u2018\u2019\u201c\u201d]/g, (q) => QUOTES[q]);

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

/** `after` is `before` with `old` replaced by `next` at `at` (positions in
 *  `before`), unchanged elsewhere; quotes count as the same inside. */
function replacedAt(before, after, at, oldLength, next) {
  let expectedLength = before.length;
  for (const _ of at) expectedLength += next.length - oldLength;
  if (after.length !== expectedLength) return false;
  let from = 0;
  let to = 0;
  for (const p of at) {
    const kept = before.slice(from, p);
    if (after.slice(to, to + kept.length) !== kept) return false;
    to += kept.length;
    if (straighten(after.slice(to, to + next.length)) !== straighten(next)) return false;
    to += next.length;
    from = p + oldLength;
  }
  return after.slice(to) === before.slice(from);
}

function forms(input, before) {
  const trim = (s) => s.replace(/[ \t]+(?=\r?\n|$)/g, "");
  const base = [{ how: "as announced", old: input.old_string, next: input.new_string }];
  if (before.includes("\r\n")) {
    const crlf = (s) => s.replace(/\r?\n/g, "\r\n");
    base.push({ how: "with CRLF line endings", old: crlf(input.old_string), next: crlf(input.new_string) });
  }
  const out = [...base];
  for (const f of base) {
    if (trim(f.next) !== f.next) out.push({ how: `${f.how}, line ends trimmed`, old: f.old, next: trim(f.next) });
  }
  return out;
}

/** Whether `after` follows from `before` by the Edit `input`, and how. */
export function editMatches(before, input, after) {
  if (typeof input?.old_string !== "string" || typeof input?.new_string !== "string") return { ok: false, how: "no old_string or new_string" };
  const plain = straighten(before);
  for (const { how, old, next } of forms(input, before)) {
    const needle = straighten(old);
    if (input.replace_all) {
      const at = startsLeftToRight(plain, needle);
      if (at.length && replacedAt(before, after, at, old.length, next)) return { ok: true, how, occurrences: at.length };
      continue;
    }
    for (const p of starts(plain, needle)) {
      if (replacedAt(before, after, [p], old.length, next)) return { ok: true, how, at: p };
    }
  }
  return { ok: false, how: "no occurrence of old_string, replaced by new_string, gives the file after" };
}

/** Whether `after` is what the Write `input` announced. */
export function writeMatches(input, after) {
  return after === input?.content ? { ok: true, how: "as announced" } : { ok: false, how: "not the announced content" };
}

export function matches(tool, input, before, after) {
  if (tool === "Edit") return editMatches(before ?? "", input, after);
  if (tool === "Write") return writeMatches(input, after);
  return { ok: false, how: `no check for ${tool}` };
}

/** A content that no announced call justifies: one more line after the change. */
export function planted(after) {
  return `${after}planted by the check\n`;
}

function corpus(path) {
  const entries = JSON.parse(readFileSync(path, "utf8"));
  let fails = 0;
  for (const e of entries) {
    if (!e.changed) {
      // Claude Code refused the call (an error result): the file must be as it was.
      const same = e.after === e.before;
      console.log(`  ${same ? "NOTE" : "FAIL"}  ${e.label}: Claude Code did not make the ${e.tool}${e.error ? ` (${e.error.slice(0, 120)})` : ""}; the file ${same ? "is unchanged" : "changed anyway"}`);
      if (!same) fails += 1;
      continue;
    }
    const real = matches(e.tool, e.input, e.before, e.after);
    const fake = matches(e.tool, e.input, e.before, planted(e.after));
    if (real.ok && !fake.ok) {
      console.log(`  PASS  ${e.label}: the check accepts Claude Code's ${e.tool} (${real.how}) and refuses a planted line`);
    } else {
      fails += 1;
      const why = !real.ok ? `refuses Claude Code's ${e.tool}: ${real.how}; before ${JSON.stringify(e.before).slice(0, 80)}, after ${JSON.stringify(e.after).slice(0, 80)}` : "accepts a planted line";
      console.log(`  FAIL  ${e.label}: the check ${why}`);
    }
  }
  return fails;
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  const at = process.argv.indexOf("--corpus");
  if (at < 0) {
    console.error("usage: edit_check.mjs --corpus FILE");
    process.exit(2);
  }
  process.exit(corpus(process.argv[at + 1]) ? 1 : 0);
}
