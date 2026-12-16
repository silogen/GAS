// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Taint belongs to the work, its root lease (stack/PLANNED_ROUTES.md,
// "Provenance across sessions"). A session's state is its own newest
// axis.taint row on the work: tainted while that row has `cleared` null,
// cleared once an approver cleared it. A session that started tainted names
// the sessions it inherited from; when it is cleared, each of them is lifted,
// for as long as that session writes no uncleared row after the one that named
// it. The work is tainted while any session on it is tainted and not lifted.
//
// A tainted session carries its taint to a later one only where the outside
// content can reach it: through the work's files, when the session ran a call
// that could change them after it was tainted (`wrote`), or through its
// conversation, when the later session continues it. A row that does not say
// (`wrote` absent, or no conversation on either side) carries.

const KEEP = 4;

const strings = (v) => (Array.isArray(v) ? v.filter((s) => typeof s === "string") : []);

/** The sessions an axis.taint row says it inherited from: `inherited`, and a
 *  delegate subagent's `inherited_from`. */
export function inheritedSessions(taint) {
  const out = new Set();
  for (const s of Array.isArray(taint?.inherited) ? taint.inherited : []) {
    if (typeof s?.session === "string" && s.session) out.add(s.session);
  }
  if (typeof taint?.inherited_from === "string" && taint.inherited_from) out.add(taint.inherited_from);
  return [...out];
}

/** How one tainted session's taint reaches a session on `conversation` (null
 *  when that session's conversation is not known): "files", "conversation",
 *  both, or neither. */
export function carriedBy(taint, conversation = null) {
  const via = [];
  if (taint?.wrote !== false) via.push("files");
  const own = typeof taint?.conversation_id === "string" && taint.conversation_id ? taint.conversation_id : null;
  if (!own || !conversation || own === conversation) via.push("conversation");
  return via;
}

/** What a later session is shown of one tainted session: its taint id, why,
 *  from which tools, how it reaches this session, the lease its changes to the
 *  work's files start from (`wrote_base`; with staging, the head's
 *  `wrote_generation`) and when they began (`wrote_at`), each null when not
 *  recorded, and its newest digests and evidence. */
function source(session, taint, via) {
  return {
    session,
    carried_by: via,
    wrote_base: typeof taint.wrote_base === "string" && taint.wrote_base ? taint.wrote_base : null,
    wrote_at: Number.isFinite(taint.wrote_at) ? taint.wrote_at : null,
    wrote_generation: Number.isSafeInteger(taint.wrote_generation) && taint.wrote_generation >= 0 ? taint.wrote_generation : null,
    taint_id: typeof taint.taint_id === "string" ? taint.taint_id : null,
    reasons: strings(taint.reasons),
    tools: strings(taint.tools),
    rule_ids: strings(taint.rule_ids),
    digests: strings(taint.digests).slice(-KEEP),
    evidence: (Array.isArray(taint.evidence) ? taint.evidence : []).slice(-KEEP).map((e) => ({
      tool: typeof e?.tool === "string" ? e.tool : null,
      source_class: typeof e?.source_class === "string" ? e.source_class : null,
      digest: typeof e?.digest === "string" ? e.digest : null,
      reasons: strings(e?.reasons),
    })),
  };
}

/**
 * The work's taint from its axis.taint rows, oldest first, each
 * { session, taint }, for a session starting on `conversation` (the harness
 * conversation it continues, or null when not known). Returns
 * { tainted, sources }: the sessions that keep the work tainted for it, each
 * as source() shows it, oldest first.
 */
export function workTaint(rows, { conversation = null } = {}) {
  const sessions = new Map();
  (Array.isArray(rows) ? rows : []).forEach((row, i) => {
    const session = row?.session;
    const taint = row?.taint;
    if (typeof session !== "string" || !session || !taint || typeof taint !== "object") return;
    let s = sessions.get(session);
    if (!s) sessions.set(session, (s = { last: null, open: [], named: new Map() }));
    s.last = taint;
    if (!taint.cleared) s.open.push(i);
    for (const from of inheritedSessions(taint)) s.named.set(from, i);
  });
  const lifted = new Set();
  for (const s of sessions.values()) {
    if (!s.last?.cleared) continue;
    for (const [from, at] of s.named) {
      const other = sessions.get(from);
      if (other && !other.open.some((i) => i > at)) lifted.add(from);
    }
  }
  const sources = [];
  for (const [session, s] of sessions) {
    if (s.last.cleared || lifted.has(session)) continue;
    const via = carriedBy(s.last, conversation);
    if (via.length) sources.push(source(session, s.last, via));
  }
  return { tainted: sources.length > 0, sources };
}
