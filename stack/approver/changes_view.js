// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// How gas-approve and gas-ask print changed files: the advice on them, one
// line per file, a held release's changes, and a file's diff page by page.
// `cmd` is what the reader types for the next step (gas-approve, gas-ask).

import { shown } from "./show.js";

export const indent = (text, n) =>
  String(text ?? "")
    .split("\n")
    .slice(0, n)
    .map((l) => `    | ${shown(l)}`)
    .join("\n");

// DefenseClaw reads what the changes add and advises; whether to clear is
// the approver's, and both are recorded with the decision.
export function adviceLine(a) {
  if (!a) return "DefenseClaw on these changes: not configured, so nothing read them";
  const read = `${a.read} changed file(s) read${a.unread ? `, ${a.unread} not (binary or too large)` : ""}${a.truncated ? ", the rest past its scan limit not" : ""}`;
  if (!a.reachable || a.class === "unreachable" || a.class === "unavailable") {
    return `DefenseClaw on these changes: no answer${a.reason ? ` (${shown(a.reason)})` : ""}, so nothing was checked`;
  }
  if (a.class === "clean") return `DefenseClaw on these changes: no concerns found (${read})`;
  const rules = a.rule_ids?.length ? ` [${a.rule_ids.join(",")}]` : "";
  const where = a.flagged?.length ? ` in ${a.flagged.map(shown).join(", ")}` : "";
  return `DefenseClaw on these changes: concerns, ${a.class}${rules}${where} (${read})`;
}

// DefenseClaw on one changed file: what it found there, if anything.
function fileVerdict(f) {
  const a = f.advice;
  if (!a) return f.change === "deleted" ? "nothing added" : "not read by DefenseClaw";
  if (a.class === "clean") return "DefenseClaw: no concerns";
  if (a.class === "unread") return "DefenseClaw: not read (binary, too large or past its scan limit)";
  if (a.class === "unreachable" || a.class === "unavailable") return "DefenseClaw: no answer";
  return `DefenseClaw: CONCERNS ${a.class}${a.rule_ids?.length ? ` [${a.rule_ids.join(",")}]` : ""}`;
}

const SHOWN_AS = { whole: ", shown as it is now", listed: ", listed only" };
export const fileLine = (f) =>
  `${String(f.change).padEnd(8)} ${shown(f.path)} (${f.before ?? "-"} -> ${f.after ?? "-"} bytes${SHOWN_AS[f.shown] ?? ""})  ${fileVerdict(f)}`;

// A held release's change to the head, and how to approve it by its digest.
export function printReleaseChanges(c, id, { whole = false, cmd }) {
  const n = c.counts;
  if (Number.isSafeInteger(c.base_generation)) {
    console.log(`    since generation ${c.base_generation}, the head as a person last approved it, with what GAS's own checks released onto it after: ${n.added} added, ${n.modified} modified, ${n.deleted} deleted`);
  } else console.log(`    it changes the head by: ${n.added} added, ${n.modified} modified, ${n.deleted} deleted`);
  for (const f of c.files) console.log(`      ${fileLine(f)}`);
  const total = n.added + n.modified + n.deleted;
  if (total > c.files.length) console.log(`      (${total - c.files.length} more: ${cmd} files ${id})`);
  if (c.diff) console.log(indent(c.diff.replace(/\n$/, ""), Infinity));
  if (c.clipped) console.log(`    (the diff stops here; every file whole, page by page: ${cmd} files ${id})`);
  else if (c.diff_clipped) console.log(`    (more of the diff: ${cmd} show ${id})`);
  console.log(`    every changed file with DefenseClaw's verdict on it: ${cmd} files ${id}`);
  console.log(`    ${adviceLine(c.advice)}; advice only`);
  if (c.digest && whole) console.log(`    approve this release with: ${cmd} approve ${id} ${c.digest}`);
  else console.log(`    read it whole, with the digest approving it takes: ${cmd} show ${id}`);
}

// One page of one changed file's diff, and where the next one is.
export function printPage(id, r, cmd) {
  console.log(`${fileLine(r)}  page ${r.page} of ${r.pages}`);
  console.log(indent(String(r.text).replace(/\n$/, ""), Infinity));
  if (r.page < r.pages) console.log(`    next page: ${cmd} show ${id} ${shown(r.path)} ${r.page + 1}`);
  else console.log(`    end of ${shown(r.path)}; every changed file: ${cmd} files ${id}`);
}

export function printFiles(id, files, cmd) {
  if (!files.length) {
    console.log("no page of any changed file reached the approver service; the list and diff in show are all there is");
    return;
  }
  const flagged = files.filter((f) => f.advice && !["clean", "unread", "unreachable", "unavailable"].includes(f.advice.class));
  console.log(`${files.length} changed file(s); DefenseClaw found concerns in ${flagged.length}`);
  for (const f of files) {
    const missing = f.received < f.pages ? `, ${f.pages - f.received} not received` : "";
    console.log(`  ${fileLine(f)}  ${f.pages} page(s)${missing}`);
  }
  console.log(`  read one: ${cmd} show ${id} <file> [page]`);
}
