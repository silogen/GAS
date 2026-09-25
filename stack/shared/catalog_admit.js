// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Catalog + selector scores → mint | fold | require_approval.
// Jev never authors envelopes. Selector scores are not a grant.

import { catalogByLabel } from "./catalog.js";

const VETO_CLASSES = new Set(["malicious", "HIGH", "CRITICAL"]);

function requireJevSource(jev) {
  if (!jev) throw new Error("jev scores missing");
  if (jev.replay === true && jev.live === true) {
    throw new Error("jev cannot be both replay and live");
  }
  if (jev.replay === true || jev.live === true) return;
  throw new Error("jev must set replay=true or live=true");
}

function noulOf(question) {
  if (!question || typeof question !== "object") return 0;
  if (typeof question.noul === "number") return question.noul;
  if (typeof question.score === "number") return question.score;
  return 0;
}

/**
 * @param {{ catalog: object, jev: object, consult?: object | null }} args
 */
export function decideBroker({ catalog, jev, consult = null }) {
  requireJevSource(jev);
  const rows = catalogByLabel(catalog);

  if (consult && VETO_CLASSES.has(consult.class)) {
    return {
      outcome: "refuse_all",
      reason: "consult_veto",
      threshold: jev.threshold ?? 0.7,
      decisions: [],
    };
  }

  const threshold = typeof jev.threshold === "number" ? jev.threshold : 0.7;
  const questions = jev.questions || {};
  const decisions = [];

  for (const [label, question] of Object.entries(questions)) {
    const noul = noulOf(question);
    if (noul < threshold) {
      decisions.push({
        label,
        noul,
        selected: false,
        action: "skip",
        mint: false,
        reason: "below_threshold",
      });
      continue;
    }

    const row = rows.get(label);
    if (!row || label === "other") {
      decisions.push({
        label,
        noul,
        selected: true,
        action: "require_approval",
        mint: false,
        reason: "unknown_catalog_row",
      });
      continue;
    }

    if (row.approval === "require_approval") {
      decisions.push({
        label,
        noul,
        selected: true,
        action: "require_approval",
        mint: false,
        envelope: row.envelope,
        authority_boundary: row.authority_boundary === true,
        reason: "catalog_require_approval",
      });
      continue;
    }

    if (row.authority_boundary !== true) {
      decisions.push({
        label,
        noul,
        selected: true,
        action: "fold",
        mint: false,
        envelope: row.envelope,
        authority_boundary: false,
        fold_to: "parent",
        reason: "no_authority_boundary",
      });
      continue;
    }

    decisions.push({
      label,
      noul,
      selected: true,
      action: "mint",
      mint: true,
      envelope: row.envelope,
      authority_boundary: true,
      reason: "catalog_allow",
    });
  }

  return {
    outcome: "decide",
    reason: null,
    threshold,
    decisions,
  };
}

export function mintedLabels(result) {
  return result.decisions.filter((d) => d.action === "mint").map((d) => d.label);
}

export function heldLabels(result) {
  return result.decisions
    .filter((d) => d.action === "require_approval")
    .map((d) => d.label);
}

export function foldedLabels(result) {
  return result.decisions.filter((d) => d.action === "fold").map((d) => d.label);
}
