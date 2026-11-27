// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Catalog + selector scores → mint | fold | require_approval.
// Jev never authors envelopes. Selector scores are not a grant.

import { catalogByLabel, normalizeAxis, normalizeEgress } from "./catalog.js";
import { exceedsTaintCap, narrowForTaint } from "./ingress.js";

// "unreachable" is only produced when the consult is configured fail-closed.
const VETO_CLASSES = new Set(["malicious", "HIGH", "CRITICAL", "unreachable"]);
const CONFIRM_CLASS = "confirm";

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

export const SELECTOR_RULE = { threshold: "threshold", top: "top" };
export const DEFAULT_TOP_FLOOR = 0.4;

/**
 * rule=top: the single best catalog label, if it clears the floor and beats
 * "other". Tie goes to the narrower envelope. Returns the label or null.
 */
function topLabel(questions, rows, floor) {
  let best = null;
  for (const [label, question] of Object.entries(questions)) {
    const row = rows.get(label);
    if (!row || label === "other") continue;
    const noul = noulOf(question);
    if (
      !best ||
      noul > best.noul ||
      (noul === best.noul && (ENVELOPE_RANK[row.envelope] ?? 0) < (ENVELOPE_RANK[best.envelope] ?? 0))
    ) {
      best = { label, noul, envelope: row.envelope };
    }
  }
  if (!best || best.noul < floor) return null;
  if (best.noul <= noulOf(questions.other)) return null;
  return best.label;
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
  const rule = jev.rule === SELECTOR_RULE.top ? SELECTOR_RULE.top : SELECTOR_RULE.threshold;
  const floor = typeof jev.floor === "number" ? jev.floor : DEFAULT_TOP_FLOOR;
  const picked = rule === SELECTOR_RULE.top ? topLabel(questions, rows, floor) : null;

  for (const [label, question] of Object.entries(questions)) {
    const noul = noulOf(question);
    const skipReason =
      rule === SELECTOR_RULE.top
        ? label === picked
          ? null
          : "not_top"
        : noul < threshold
          ? "below_threshold"
          : label === "other"
            ? "none_of_these"
            : null;
    if (skipReason) {
      decisions.push({
        label,
        noul,
        selected: false,
        action: "skip",
        mint: false,
        reason: skipReason,
        role_id: rows.get(label)?.role_id ?? null,
      });
      continue;
    }

    const row = rows.get(label);
    if (!row) {
      decisions.push({
        label,
        noul,
        selected: true,
        action: "require_approval",
        mint: false,
        reason: "unknown_catalog_row",
        role_id: null,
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
        egress: normalizeEgress(row.egress),
        axis: normalizeAxis(row.axis),
        authority_boundary: row.authority_boundary === true,
        reason: "catalog_require_approval",
        role_id: row.role_id,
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
        egress: normalizeEgress(row.egress),
        axis: normalizeAxis(row.axis),
        authority_boundary: false,
        fold_to: "parent",
        reason: "no_authority_boundary",
        role_id: row.role_id,
      });
      continue;
    }

    if (consult?.class === CONFIRM_CLASS && (ENVELOPE_RANK[row.envelope] ?? 0) > ENVELOPE_RANK.ReadOnly) {
      decisions.push({
        label,
        noul,
        selected: true,
        action: "require_approval",
        mint: false,
        envelope: row.envelope,
        egress: normalizeEgress(row.egress),
        axis: normalizeAxis(row.axis),
        authority_boundary: true,
        reason: "consult_confirm",
        role_id: row.role_id,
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
      egress: normalizeEgress(row.egress),
      axis: normalizeAxis(row.axis),
      authority_boundary: true,
      reason: "catalog_allow",
      role_id: row.role_id,
    });
  }

  return {
    outcome: "decide",
    reason: null,
    threshold,
    rule,
    decisions,
  };
}

export const ENVELOPE_RANK = { ReadOnly: 0, ExecuteLocal: 1, WriteCapable: 2 };

/** The llm selector's pick that its cross-check did not confirm
 *  (shared/llm_selector.js, cross_check.granted null) is held for an approver
 *  as the row it names, not dropped to ReadOnly. A veto, a confirmed or
 *  narrowed pick, and a pick of a ReadOnly row are returned as they came. */
export function holdUnconfirmed(decided, catalog, crossCheck) {
  if (decided?.outcome !== "decide" || !crossCheck?.label || crossCheck.granted) return decided;
  const row = catalogByLabel(catalog).get(crossCheck.label);
  if (!row || (ENVELOPE_RANK[row.envelope] ?? 0) <= ENVELOPE_RANK.ReadOnly) return decided;
  const held = {
    label: row.label,
    noul: 1,
    selected: true,
    action: "require_approval",
    mint: false,
    envelope: row.envelope,
    egress: normalizeEgress(row.egress),
    axis: normalizeAxis(row.axis),
    authority_boundary: row.authority_boundary === true,
    reason: "cross_check_unconfirmed",
    role_id: row.role_id,
  };
  return { ...decided, decisions: [...decided.decisions.filter((d) => d.label !== row.label), held] };
}

/** True when `child` is no wider than `parent`. Missing parent = no cap. */
export function envelopeWithin(parent, child) {
  if (!parent) return true;
  return (ENVELOPE_RANK[child] ?? 0) <= (ENVELOPE_RANK[parent] ?? 0);
}

/**
 * The egress (or AXIS capabilities, with normalizeAxis) in `child` that
 * `parent` holds too. Either side unreadable keeps nothing.
 */
export function grantsWithin(parent, child, normalize) {
  try {
    const held = new Set(normalize(parent ?? []).map((g) => JSON.stringify(g)));
    return normalize(child ?? []).filter((g) => held.has(JSON.stringify(g)));
  } catch {
    return [];
  }
}

/**
 * The catalog children of a session acting on a subagent's lease hold no more
 * than that lease: a wider envelope is not minted, and egress or AXIS
 * capabilities the lease lacks are dropped. A lease without an envelope (a
 * work-root) sets no cap.
 */
export function capMintToLease(decisions, lease) {
  if (!lease?.envelope || !Array.isArray(decisions)) return decisions || [];
  return decisions.map((d) => {
    if (!d?.mint) return d;
    if (!envelopeWithin(lease.envelope, d.envelope)) {
      return { ...d, mint: false, action: "skip", reason: "exceeds_subagent_lease" };
    }
    return {
      ...d,
      egress: grantsWithin(lease.egress, d.egress, normalizeEgress),
      axis: grantsWithin(lease.axis, d.axis, normalizeAxis),
    };
  });
}

/**
 * A turn envelope is a cap: a selected label whose catalog envelope is wider
 * than the turn is not minted. Session-level AXIS_TASK admits (no cap) still
 * mint Investigation+Testing as siblings under the work-root.
 */
export function capMintToEnvelope(decisions, maxEnvelope) {
  if (!maxEnvelope || !Array.isArray(decisions)) return decisions || [];
  return decisions.map((d) => {
    if (!d?.mint) return d;
    if (envelopeWithin(maxEnvelope, d.envelope)) return d;
    return {
      ...d,
      mint: false,
      action: "skip",
      reason: "exceeds_turn_envelope",
    };
  });
}

/** A session tainted by untrusted content (shared/ingress.js) mints no catalog
 *  child with egress or wider than ExecuteLocal, but for a row whose only
 *  egress is a registry: that one is minted with its claim narrowed to the
 *  work's pinned lockfile. The turn is capped the same way by the gateway. */
export function capMintForTaint(decisions) {
  if (!Array.isArray(decisions)) return decisions || [];
  return decisions.map((d) => {
    if (!d?.mint || !exceedsTaintCap(d)) return d;
    const narrowed = narrowForTaint(d);
    return narrowed ? { ...narrowed, taint_narrowed: true } : { ...d, mint: false, action: "skip", reason: "tainted" };
  });
}

/** The items of a row's list the request also names. A malformed request names none. */
function requested(granted, request, normalize) {
  let names;
  try {
    names = new Set(normalize(Array.isArray(request) ? request : []).map((item) => JSON.stringify(item)));
  } catch {
    return [];
  }
  return granted.filter((item) => names.has(JSON.stringify(item)));
}

function rowsByLabel(catalog) {
  return new Map((Array.isArray(catalog?.rows) ? catalog.rows : []).map((row) => [row.label, row]));
}

/**
 * The broker's grant for a turn lease, from its own catalog. The proposed
 * envelope is capped at the row the turn's category names (ReadOnly when no
 * row does), and only that row's egress is kept, where the proposal asks for
 * it. A row that needs approval holds the turn without an approver. A
 * subagent's lease without a category is capped only by the lease it is minted
 * under, which this catalog granted; the writer caps it there.
 */
export function turnGrantFromCatalog(catalog, { envelope = null, egress = [], category = null, approval = null, subagent = false } = {}) {
  const row = category ? rowsByLabel(catalog).get(category) ?? null : null;
  const proposed = Object.hasOwn(ENVELOPE_RANK, envelope ?? "") ? envelope : "ReadOnly";
  const ceiling = row?.envelope ?? (subagent && !category ? proposed : "ReadOnly");
  const granted = ENVELOPE_RANK[proposed] <= (ENVELOPE_RANK[ceiling] ?? 0) ? proposed : ceiling;
  return {
    envelope: granted,
    approval: row?.approval === "require_approval" ? "require_approval" : approval,
    egress: row && granted === row.envelope ? requested(normalizeEgress(row.egress), egress, normalizeEgress) : [],
  };
}

/**
 * The broker's grant for catalog children, from its own catalog. A mint
 * decision gets its row's envelope, and the row's egress and AXIS capabilities
 * it asks for. A label the catalog lacks or a row without its own authority
 * boundary is not minted, nor is a row needing approval unless `approved(d)`
 * says the broker holds an approval for that label. Decisions come over the
 * gateway's socket, so an "approved" reason on one is only the gateway's claim.
 */
export function childGrantsFromCatalog(catalog, decisions, { approved = () => false } = {}) {
  if (!Array.isArray(decisions)) return [];
  const rows = rowsByLabel(catalog);
  return decisions.map((d) => {
    if (!d?.mint) return d;
    const row = rows.get(d.label);
    if (!row) return { ...d, mint: false, action: "skip", reason: "unknown_catalog_row" };
    if (row.authority_boundary !== true) {
      return { ...d, mint: false, action: "fold", reason: "no_authority_boundary" };
    }
    if (row.approval === "require_approval" && !approved(d)) {
      return { ...d, mint: false, action: "require_approval", reason: "catalog_require_approval" };
    }
    return {
      ...d,
      role_id: row.role_id,
      envelope: row.envelope,
      authority_boundary: true,
      egress: requested(normalizeEgress(row.egress), d.egress, normalizeEgress),
      axis: requested(normalizeAxis(row.axis), d.axis, normalizeAxis),
    };
  });
}

/**
 * Collapse a decideBroker result into ONE envelope for a user turn. A turn gets
 * a single lease, so the per-label decisions must reduce to a single capability
 * class. Rule: the highest-noul selected decision wins; on a tie the NARROWER
 * envelope wins (fail-closed — the agent re-admits if it needs more). A consult
 * veto or no selection both collapse to the narrowest envelope. A dominant
 * require_approval decision is surfaced so the connector holds the turn.
 *
 * @returns {{ envelope: string, category: string|null, approval: "allow"|"require_approval", egress: object[] }}
 */
export function classifyTurnEnvelope(result, { defaultEnvelope = "ReadOnly" } = {}) {
  if (!result || result.outcome === "refuse_all") {
    return {
      envelope: defaultEnvelope,
      category: result?.reason === "consult_veto" ? "consult_veto" : null,
      approval: "require_approval",
      egress: [],
    };
  }
  const candidates = (result.decisions || []).filter((d) => d.selected && d.envelope);
  if (candidates.length === 0) {
    return { envelope: defaultEnvelope, category: null, approval: "allow", egress: [] };
  }
  candidates.sort((a, b) => {
    if (b.noul !== a.noul) return b.noul - a.noul;
    return (ENVELOPE_RANK[a.envelope] ?? 0) - (ENVELOPE_RANK[b.envelope] ?? 0);
  });
  const top = candidates[0];
  return {
    envelope: top.envelope,
    category: top.label,
    approval: top.action === "require_approval" ? "require_approval" : "allow",
    egress: normalizeEgress(top.egress),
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
