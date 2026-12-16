// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// WebSearch on the gateway's /mcp (PLANNED_ROUTES.md, "WebSearch"): a query
// sent from the host, since the session sandbox has no network interface, to
// the search provider the turn's catalog row names, with the gateway's own
// key. Its primary risk is what a query discloses, not what the results bring
// in, so the query is checked before anything leaves:
//
//   lease     a lease of the turn carrying a `search` egress item
//             (shared/web_search.js): the row the call names, else the
//             least privileged that holds one (shared/route.js), which may
//             be a sibling's. None: no search. Two leases neither below the
//             other: the call names a row. The same lease must still hold
//             the same item once the checks and the approver have
//             answered, or nothing is sent.
//   red       an empty query, one longer than the row allows, one with a URL,
//             a control character or a credential of a shape GAS knows in it,
//             and one past the session's count are refused here; no setting
//             lifts these. A query takes its place in the count here, and a
//             refusal gives it back.
//   checks    the data rules on the query (shared/ingress.js outboundConsult):
//             a match, or no answer, refuses it; a confirm holds it.
//   approver  a row whose queries need approval, a confirm, or a tainted
//             session holds the query for the approver, who sees it redacted
//             and approves that one query. With no approver it is refused.
//   record    axis.search.intent before the query leaves, axis.search when
//             the call ends, refused calls included. The query is kept
//             redacted, as a command is (tool_plane/axis.js), with its digest.
//   provider  the item's URL only, no redirect, at most response_bytes in
//             timeout_ms (shared/web_search.js SEARCH_LIMITS).
//   results   web results only, each cut to a title, a link and a snippet.
//             The ingress screen reads them as outside content, so they taint
//             the session, whichever sites they come from.

import { randomUUID } from "node:crypto";

import { consultSummary, createPromptConsult } from "../shared/admit_consult.js";
import { WITHHOLD_CLASSES, combineConsults, ingressDigest, outboundConsult, scanChunks } from "../shared/ingress.js";
import { readTokenFile } from "../shared/secret_file.js";
import { SEARCH_AUDIENCE, providerRequest, queryRefusal, resultsText, searchLimits, trimResults } from "../shared/web_search.js";
import { guardedFetch } from "./outside_mcp.js";
import { redactCommand } from "./tool_plane/axis.js";

const QUERY_RECORD_CHARS = 512;

const REFUSALS = {
  no_search: "no catalog row of this turn names a search provider",
  empty: "the query is empty",
  too_long: "the query is longer than this row allows",
  control_chars: "the query has a control character in it",
  url: "the query has a URL in it; a page is fetched, not searched for",
  credential: "the query has a credential in it",
  session_limit: "this session has sent as many queries as it may",
  data_rule: "the query carried data that may not leave the box",
  rules_unreachable: "the data check did not answer",
  no_approver: "the query needs the approver, and there is none",
  not_approved: "the approver did not approve the query",
  lease_changed: "the lease it was asked under ended or changed while it waited",
  name_a_row: "more than one row of this turn may search and none is the least privileged; name one with authority",
  unknown_row: "authority names no row of this catalog",
  ambiguous_row: "authority reads as a role_id and is another row's label; give the role_id as a number, or the label of the row you mean",
  row_not_held: "this turn holds no lease for that row that names a search provider",
};

/** Same turn, primary, effective row grant and search item. */
function sameGrant(asked, now) {
  return Boolean(now) && now.binding === asked.binding && now.lease_id === asked.lease_id && JSON.stringify(now.item) === JSON.stringify(asked.item);
}

/** True when a row of `catalog` names a search provider. */
export function catalogNamesSearch(catalog) {
  return (catalog?.rows ?? []).some((row) => (row.egress ?? []).some((e) => e?.audience === SEARCH_AUDIENCE));
}

/** GAS_WEBSEARCH_KEY_FILE: the file that holds the gateway's key for the
 *  search provider. Unset: null. A file that cannot be read stops the gateway. */
export function webSearchKeyFromEnv(env = {}) {
  const path = String(env.GAS_WEBSEARCH_KEY_FILE ?? "").trim();
  return path ? readTokenFile(path) : null;
}

/**
 * @param {{ env?: object, catalog?: object|null, key?: string|null,
 *   consult?: Function|null, approver?: object|null, isTainted?: () => boolean,
 *   grantOf?: (asked: { authority?: number|string, query?: string }) =>
 *     ({ lease_id: string, item: object, route?: object, binding?: string }|{ refused: string }|null),
 *   approvalContext?: () => object, emit?: (phase: "intent"|"result", record: object) => void,
 *   onApproval?: (kind: "pending"|"decided", approval: object) => void,
 *   log?: Function, fetchImpl?: Function }} args
 *   consult defaults to the DefenseClaw consult the screen uses; grantOf
 *   returns the search item a query acts under, the lease holding it and
 *   how it was chosen, or why none is chosen.
 */
export function createWebSearch({
  env = {},
  catalog = null,
  key = undefined,
  consult = undefined,
  approver = null,
  isTainted = () => false,
  grantOf = () => null,
  approvalContext = () => ({}),
  emit = () => {},
  onApproval = () => {},
  log = () => {},
  fetchImpl = fetch,
} = {}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const providerKey = key === undefined ? webSearchKeyFromEnv(env) : key;
  const named = catalogNamesSearch(catalog);
  if (named && !providerKey) log("web_search not offered: a catalog row names a search provider, but GAS_WEBSEARCH_KEY_FILE is unset");
  let sent = 0;

  async function rulesVerdict(text, trace) {
    if (!ask) return null;
    const { chunks } = scanChunks(text);
    try {
      return outboundConsult(consultSummary(combineConsults(await Promise.all(chunks.map((c) => ask({ text: c, trace }))))));
    } catch (e) {
      return { class: "unreachable", reachable: false, rule_ids: [], reason: `the consult failed: ${e?.message || e}` };
    }
  }

  function refuse(record, why, sent = false) {
    emit("result", { ...record, decision: "refused", reasons: [...record.reasons, why] });
    const outcome = sent ? "The response was withheld." : "Nothing was sent.";
    return { isError: true, content: [{ type: "text", text: `[GAS blocked this search: ${REFUSALS[why]}. ${outcome}]` }] };
  }

  // The approver decides this one query; its decision clears no taint.
  async function askApprover(record, holds) {
    const approval = {
      approval_id: randomUUID(),
      kind: "search",
      ...approvalContext(),
      lease_id: record.lease_id,
      provider: record.provider,
      rule_ids: record.rule_ids,
      reason: holds.join(","),
      requested_at: Date.now() / 1000,
    };
    onApproval("pending", approval);
    log(`web_search: approval ${approval.approval_id} requested (${approval.reason})`);
    const d = await approver.request({ ...approval, query: record.query_redacted });
    onApproval("decided", {
      approval_id: approval.approval_id,
      kind: "search",
      decision: d.decision,
      approver: d.approver ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
    });
    return { approval_id: approval.approval_id, held_for: holds, decision: d.decision, approver: d.approver ?? null };
  }

  /** `toolUseId` is the harness's id for the call; `trace` its turn's. */
  async function call({ query, authority } = {}, { toolUseId = null, trace = null } = {}) {
    const text = typeof query === "string" ? query : "";
    const asked = { authority, query: text };
    const routed = grantOf(asked);
    const grant = routed?.refused ? null : routed;
    const limits = searchLimits(grant?.item);
    const record = {
      tool_use_id: typeof toolUseId === "string" && toolUseId ? toolUseId.slice(0, 256) : null,
      tainted: isTainted(),
      lease_id: grant?.lease_id ?? null,
      ...(grant?.route ? { route: grant.route } : {}),
      provider: grant ? new URL(grant.item.provider).host : null,
      query_redacted: redactCommand(text.slice(0, QUERY_RECORD_CHARS)),
      query_digest: ingressDigest(text),
      query_chars: text.length,
      reasons: [],
      rule_ids: [],
    };
    if (routed?.refused) return refuse(record, routed.refused);
    if (!grant) return refuse(record, "no_search");
    const red = queryRefusal(text, limits);
    if (red) return refuse(record, red);
    if (sent >= limits.per_session) return refuse(record, "session_limit");
    // Counted before the first await, so calls made meanwhile see it.
    sent += 1;
    let leaves = false;
    try {
      const refused = await admit(record, text, grant, trace, asked);
      if (refused) return refused;
      if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed");
      leaves = true;
    } finally {
      if (!leaves) sent -= 1;
    }
    emit("intent", { ...record, decision: "admitted" });
    const req = providerRequest(grant.item, text, providerKey, limits);
    const started = performance.now();
    const latency = () => Math.round(performance.now() - started);
    try {
      const res = await guardedFetch({ maxBytes: limits.response_bytes, fetchImpl })(req.url, {
        headers: req.headers,
        signal: AbortSignal.timeout(limits.timeout_ms),
      });
      if (!res.ok) throw new Error(`the provider answered HTTP ${res.status}`);
      const body = await res.json();
      if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed", true);
      const { results, dropped, ignored_fields } = trimResults(body, {
        provider: grant.item.provider,
        sites: grant.item.sites ?? null,
        limits,
      });
      const out = resultsText(results);
      emit("result", {
        ...record,
        decision: "sent",
        results: results.length,
        urls: results.map((r) => r.url),
        result_digest: ingressDigest(out),
        result_chars: out.length,
        dropped,
        ignored_fields,
        latency_ms: latency(),
      });
      return { content: [{ type: "text", text: out }] };
    } catch (e) {
      const reason = String(e?.message || e).slice(0, 300);
      emit("result", { ...record, decision: "failed", reason, latency_ms: latency() });
      return { isError: true, content: [{ type: "text", text: `[the search provider failed: ${reason}]` }] };
    }
  }

  // The checks after the red rules: the data rules, then the approver when
  // something holds the query. Either may take a while, so the lease is asked
  // again after them. Returns the refusal, or null when the query may leave.
  async function admit(record, text, grant, trace, asked) {
    const rules = await rulesVerdict(text, trace);
    if (rules) {
      record.rule_ids = rules.rule_ids ?? [];
      record.consult = { class: rules.class, policy_digest: rules.policy_digest ?? null };
      if (WITHHOLD_CLASSES.has(rules.class)) return refuse(record, "data_rule");
      if (rules.class === "unreachable") return refuse(record, "rules_unreachable");
      if (rules.class === "unavailable") record.reasons.push("rules_unavailable");
    } else {
      record.reasons.push("rules_off");
    }
    const holds = [
      ...(rules?.class === "confirm" ? ["confirm"] : []),
      ...(grant.item.queries === "require_approval" ? ["row"] : []),
      ...(record.tainted ? ["tainted"] : []),
    ];
    if (holds.length) {
      if (!approver) return refuse({ ...record, reasons: [...record.reasons, ...holds] }, "no_approver");
      if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed");
      record.approval = await askApprover(record, holds);
      if (record.approval.decision !== "approved") return refuse(record, "not_approved");
    }
    return null;
  }

  return { offered: named && Boolean(providerKey), call };
}
