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

/** What a later session is shown of one tainted session: its taint id, why,
 *  from which tools, and its newest digests and evidence. */
function source(session, taint) {
  return {
    session,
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
 * { session, taint }. Returns { tainted, sources }: the sessions that keep the
 * work tainted, each as source() shows it, oldest first.
 */
export function workTaint(rows) {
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
    if (!s.last.cleared && !lifted.has(session)) sources.push(source(session, s.last));
  }
  return { tainted: sources.length > 0, sources };
}
