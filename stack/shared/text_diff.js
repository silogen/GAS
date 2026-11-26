// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A unified diff of two texts, line by line (Myers' O(ND) shortest edit
// script), for a person to read: what an approver is shown of a work's
// changed files (gateway/work_changes.js). Texts whose edit script is longer
// than `maxEdits` lines give null instead, unless one side is empty; the
// caller then shows the file as it is now.

/** The lines of `text`, each without its line end; a last line end adds no empty line. */
export function linesOf(text) {
  const lines = String(text).split("\n");
  if (lines.length && lines.at(-1) === "") lines.pop();
  return lines;
}

// The middle of an edit script, between a common head and tail, as
// [op, line] with op " ", "-" or "+"; null once it would take more than
// maxEdits insertions and deletions. Each step keeps only the diagonals it
// reached, so memory grows with maxEdits squared, not with the texts.
function middleScript(a, b, maxEdits) {
  const n = a.length;
  const m = b.length;
  const max = Math.min(n + m, maxEdits);
  const at = (row, d, k) => row[k + d + 1];
  const trace = [];
  let prev = new Int32Array(3);
  let found = -1;
  for (let d = 0; d <= max && found < 0; d += 1) {
    const row = new Int32Array(2 * d + 3);
    for (let k = -d; k <= d; k += 2) {
      const down = k === -d || (k !== d && at(prev, d - 1, k - 1) < at(prev, d - 1, k + 1));
      let x = d === 0 ? 0 : down ? at(prev, d - 1, k + 1) : at(prev, d - 1, k - 1) + 1;
      let y = x - k;
      while (x < n && y < m && a[x] === b[y]) {
        x += 1;
        y += 1;
      }
      row[k + d + 1] = x;
      if (x >= n && y >= m) {
        found = d;
        break;
      }
    }
    trace.push(row);
    prev = row;
  }
  if (found < 0) return null;
  const out = [];
  let x = n;
  let y = m;
  for (let d = found; d > 0; d -= 1) {
    const before = trace[d - 1];
    const k = x - y;
    const down = k === -d || (k !== d && at(before, d - 1, k - 1) < at(before, d - 1, k + 1));
    const pk = down ? k + 1 : k - 1;
    const px = at(before, d - 1, pk);
    const py = px - pk;
    while (x > px && y > py) {
      x -= 1;
      y -= 1;
      out.push([" ", a[x]]);
    }
    if (down) {
      y -= 1;
      out.push(["+", b[y]]);
    } else {
      x -= 1;
      out.push(["-", a[x]]);
    }
  }
  while (x > 0 && y > 0) {
    x -= 1;
    y -= 1;
    out.push([" ", a[x]]);
  }
  return out.reverse();
}

function editScript(a, b, maxEdits) {
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head += 1;
  let tail = 0;
  while (tail < a.length - head && tail < b.length - head && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail += 1;
  const [from, to] = [a.slice(head, a.length - tail), b.slice(head, b.length - tail)];
  // One side empty: every line of the other is the edit, however many.
  const middle =
    !from.length || !to.length
      ? [...from.map((line) => ["-", line]), ...to.map((line) => ["+", line])]
      : middleScript(from, to, maxEdits);
  if (!middle) return null;
  const same = (lines) => lines.map((line) => [" ", line]);
  return [...same(a.slice(0, head)), ...middle, ...same(a.slice(a.length - tail))];
}

/**
 * The hunks of a unified diff from `before` to `after` (texts), with
 * `context` unchanged lines around each change, without the file header;
 * "" when they are the same, null when the edit script passes `maxEdits`.
 */
export function unifiedHunks(before, after, { context = 3, maxEdits = 2000 } = {}) {
  const a = linesOf(before);
  const b = linesOf(after);
  const script = editScript(a, b, maxEdits);
  if (!script) return null;
  const changed = script.map(([op]) => op !== " ");
  if (!changed.includes(true)) return "";
  const out = [];
  let i = 0;
  while (i < script.length) {
    if (!changed[i]) {
      i += 1;
      continue;
    }
    const start = Math.max(0, i - context);
    let end = i;
    // A hunk runs on while the next change is within two contexts of the last.
    for (let j = i; j < script.length; j += 1) {
      if (changed[j]) end = j;
      else if (j - end > 2 * context) break;
    }
    end = Math.min(script.length - 1, end + context);
    let aStart = 0;
    let bStart = 0;
    for (let j = 0; j < start; j += 1) {
      if (script[j][0] !== "+") aStart += 1;
      if (script[j][0] !== "-") bStart += 1;
    }
    const body = script.slice(start, end + 1);
    const aLen = body.filter(([op]) => op !== "+").length;
    const bLen = body.filter(([op]) => op !== "-").length;
    out.push(`@@ -${aLen ? aStart + 1 : aStart},${aLen} +${bLen ? bStart + 1 : bStart},${bLen} @@`);
    for (const [op, line] of body) out.push(`${op}${line}`);
    i = end + 1;
  }
  return `${out.join("\n")}\n`;
}

/** The lines `after` adds to `before`, joined: what is new in a changed file. */
export function addedLines(before, after, { maxEdits = 2000 } = {}) {
  const script = editScript(linesOf(before), linesOf(after), maxEdits);
  if (!script) return null;
  return script
    .filter(([op]) => op === "+")
    .map(([, line]) => line)
    .join("\n");
}
