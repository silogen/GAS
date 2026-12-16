// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Offline selector scoring, before any human decision. Use the same lead,
// plan cap and sibling ceiling as the gateway on an untainted work root.
import { labelsWhole } from "../approver/protocol.js";
import { capMintForPlan, capMintToEnvelope, classifyTurnEnvelope } from "./catalog_admit.js";

export function addsAuthority(row) {
  return Boolean(row && (row.envelope !== "ReadOnly" || row.project === "publish" ||
    row.egress?.length || row.axis?.length || row.tools?.length));
}

export function effectiveSelection(decisions, env = process.env) {
  const selected = decisions.filter((d) => d.selected && d.envelope);
  const turn = classifyTurnEnvelope({ decisions: selected });
  const plan = String(env.GAS_PLAN_FIRST ?? "").trim() === "on";
  const waiting = turn.approval === "require_approval" || turn.envelope === "WriteCapable";
  const named = selected.filter((d) => d.action === "require_approval" || (waiting && d.label === turn.category));
  const labels = named.map((d) => d.label);
  const approval = !plan && waiting && labelsWhole(labels) ? labels : [];
  const siblings = selected.filter((d) => d.label !== turn.category);
  const allowed = plan ? capMintForPlan(siblings, "ReadOnly") : capMintToEnvelope(siblings, "ExecuteLocal");
  const granted = allowed.filter((d) => d.mint).map((d) => d.label);
  if (turn.category && !waiting && (!plan || turn.envelope === "ReadOnly")) granted.unshift(turn.category);
  const held = named.filter((d) => d.reason === "cross_check_unconfirmed" && approval.includes(d.label)).map((d) => d.label);
  return { granted, approval, held, lead: turn.category, reached: [...granted, ...approval] };
}

// Treat a hypothetical support rule's holds like real holds, not automatic
// access to those rows. Ties are broken in catalog order as in the selector.
export function proposedSelection(catalog, picked, held = []) {
  const decisions = catalog.rows.filter((row) => picked.includes(row.label)).map((row) => {
    const mint = row.approval === "allow" && !held.includes(row.label);
    return { ...row, selected: true, noul: 1, mint, action: mint ? "mint" : "require_approval",
      reason: held.includes(row.label) ? "cross_check_unconfirmed" : null };
  });
  return effectiveSelection(decisions);
}
