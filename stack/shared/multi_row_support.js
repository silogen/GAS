// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Candidate rules for multi-row selection, measured by
// scripts/selector_multi_eval.mjs before any turn uses them. Nothing at run
// time imports this yet.
//
// The model names every row a request needs. A row that would auto-mint more
// than ReadOnly is granted only when LAYA backs it; one LAYA does not back is
// sent to the approver instead. Rows that need approval go to the approver,
// and ReadOnly rows and rows that fold into the turn are not checked, as for
// one row today (shared/llm_selector.js).

import { catalogByLabel } from "./catalog.js";
import { DEFAULT_TOP_FLOOR, ENVELOPE_RANK } from "./catalog_admit.js";

export const SUPPORT_RULES = ["none", "rank", "floor", "relative", "anchored"];
export const DEFAULT_RELATIVE = 0.5;

function rankOf(row) {
  return ENVELOPE_RANK[row?.envelope] ?? 0;
}

function needsSupport(row) {
  return row?.approval === "allow" && rankOf(row) > ENVELOPE_RANK.ReadOnly;
}

function noul(scores, label) {
  const v = scores?.[label]?.noul;
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

/** Catalog labels by LAYA's score, highest first; "other" is not a row. */
function layaOrder(rows, scores) {
  return [...rows.keys()].filter((l) => l !== "other").sort((a, b) => noul(scores, b) - noul(scores, a));
}

/**
 * Whether LAYA backs `label` under `rule`, for a set of `picked` rows:
 * none: always (the model alone decides; the exposure the cross-check removes).
 * rank: the row is in LAYA's top n, n the number of rows picked.
 * floor: its score is at least `floor`.
 * relative: its score is at least `relative` times LAYA's top score.
 * anchored: it is the row today's single-row selector granted (`anchor`, the
 * labels that selector's cross-checked pick gave the turn), whatever LAYA's
 * scores; the model's list adds no row wider than ReadOnly by itself.
 * Every rule but none and anchored also needs the row to score above "other".
 * No scores (LAYA failed) backs nothing.
 */
export function layaBacks({ rule, label, picked, rows, scores, anchor = [], floor = DEFAULT_TOP_FLOOR, relative = DEFAULT_RELATIVE }) {
  if (rule === "none") return true;
  if (rule === "anchored") return anchor.includes(label);
  if (!scores) return false;
  const s = noul(scores, label);
  if (s <= noul(scores, "other")) return false;
  const order = layaOrder(rows, scores);
  if (rule === "rank") return order.indexOf(label) >= 0 && order.indexOf(label) < picked.length;
  if (rule === "floor") return s >= floor;
  if (rule === "relative") return order.length > 0 && s >= relative * noul(scores, order[0]);
  throw new Error(`unknown support rule ${rule}`);
}

/** The row that leads a turn among `granted`: the widest envelope; on a tie a
 *  row that folds into the turn, whose egress only the turn can carry, then
 *  catalog order. Null for none. */
export function leadRow(rows, granted) {
  const order = [...rows.keys()];
  let best = null;
  for (const label of granted) {
    const row = rows.get(label);
    if (!row) continue;
    if (!best) {
      best = label;
      continue;
    }
    const b = rows.get(best);
    const fold = (r) => (r.authority_boundary === true ? 0 : 1);
    if (
      rankOf(row) > rankOf(b) ||
      (rankOf(row) === rankOf(b) && fold(row) > fold(b)) ||
      (rankOf(row) === rankOf(b) && fold(row) === fold(b) && order.indexOf(label) < order.indexOf(best))
    ) {
      best = label;
    }
  }
  return best;
}

/**
 * What a turn gets for the rows the model `picked` under `rule`: rows granted
 * without a person, rows sent to the approver (`held` the subset the
 * cross-check sent), the row leading the turn, and `reached`, the rows the
 * turn can use or asks for. A folding row is reached only when it leads.
 */
export function multiRowOutcome({ catalog, picked, scores, rule, anchor, floor, relative }) {
  const rows = catalogByLabel(catalog);
  const set = [...new Set((picked || []).filter((l) => rows.has(l) && l !== "other"))];
  const granted = [];
  const approval = [];
  const held = [];
  for (const label of set) {
    const row = rows.get(label);
    if (row.approval !== "allow") approval.push(label);
    else if (needsSupport(row) && !layaBacks({ rule, label, picked: set, rows, scores, anchor, floor, relative })) held.push(label);
    else granted.push(label);
  }
  const lead = leadRow(rows, granted);
  const reached = [...granted.filter((l) => rows.get(l).authority_boundary === true || l === lead), ...approval, ...held];
  return { picked: set, granted, approval: [...approval, ...held], held, lead, reached };
}
