// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The catalog's `tainted_exits` (shared/catalog.js), for each exit it sets to
// "auto_check": GAS's own checks on what a tainted session's work would take
// out of the sandbox (a release onto the work's head, a pull of it into the
// developer's checkout, a review of it into a directory of its own) before a
// person is asked.
//
// Two checks read every file a change adds, and both must pass:
//   the publish scan (shared/publish_scan.js), deterministic: a secret's
//     shape or a secret file's name;
//   DefenseClaw's review of what the changes add (work_changes.js
//     screenChanges), every rule for every file: the approver's advice
//     counts only content rules outside scripts, but a Makefile or a
//     package.json runs what it says.
// Fails closed: no DefenseClaw, no answer, a file it could not read as text,
// or more than it reads (GAS_INGRESS_SCAN_CHARS) passes nothing.
//
// A pass lets that one release or pull through. It grants nothing else and
// clears no taint: what tainted the session is still in its conversation, so
// the taint cap stays and the next exit is checked again. What does not pass
// goes to an approver as before. Neither check finds an encoded, split or
// short secret, nor code that does harm without a known shape, and neither
// reads what a change removes: a deleted file or line passes unread.

import { scanPublish } from "../shared/publish_scan.js";
import { screenChanges } from "./work_changes.js";

export const AUTO_CHECK = "auto_check";

/** Pure. Whether `advice` (screenChanges) and `scan` (scanPublish) pass:
 *  { pass: true } or { pass: false, why }. `why` names no rule and no path:
 *  it may reach the agent, and naming the shape tells an injection what to avoid. */
export function exitVerdict({ advice, scan }) {
  if (!advice) return { pass: false, why: "DefenseClaw is not configured to review the changes" };
  if (advice.reachable === false || advice.class === "unreachable") return { pass: false, why: "DefenseClaw did not answer" };
  if (advice.unread > 0) return { pass: false, why: `${advice.unread} changed file(s) could not be read as text` };
  if (advice.truncated) return { pass: false, why: "the changes are longer than DefenseClaw reads" };
  if (advice.class !== "clean" || advice.flagged?.length) return { pass: false, why: "DefenseClaw flagged what the changes add" };
  if (!scan || scan.findings_total > 0) return { pass: false, why: "the publish scan found what looks like a secret" };
  return { pass: true };
}

/** Both checks on `added` (manifestChanges' added: { path, text, script }).
 *  Returns exitVerdict's answer with `record`, the counts the ledger keeps:
 *  never a path, a rule id or content. */
export async function checkExit(added, { consult, env = {} }) {
  const list = Array.isArray(added) ? added : [];
  const scan = scanPublish(list.filter((f) => f.text !== null).map((f) => ({ path: f.path, bytes: Buffer.from(f.text, "utf8") })));
  let advice = null;
  try {
    advice = await screenChanges(list, { consult, env, allRules: true });
  } catch {
    advice = { class: "unreachable", reachable: false };
  }
  const verdict = exitVerdict({ advice, scan });
  return {
    ...verdict,
    record: {
      pass: verdict.pass,
      files: list.length,
      scan_findings: scan.findings_total,
      advice_class: advice?.class ?? null,
      flagged: advice?.flagged?.length ?? 0,
      unread: advice?.unread ?? 0,
      truncated: Boolean(advice?.truncated),
      ...(verdict.pass ? {} : { why: verdict.why }),
    },
  };
}
