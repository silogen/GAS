// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// WebFetch on the gateway's /mcp (PLANNED_ROUTES.md, "WebFetch"): a GET
// sent from the host, since the session sandbox has no network interface,
// to a URL on a site the turn's catalog row names. No credentials and no
// cookies. Each redirect is checked again from the first step.
//
//   lease     a lease of the turn carrying a `web` egress item
//             (shared/web_fetch.js): the row the call names, else the least
//             privileged lease whose item lists the URL, or, when none
//             does, that holds one (shared/route.js). It may be a sibling's
//             beside a turn that runs code; the page is screened, and
//             taints, as any page is and does. None: no fetch. Two leases neither
//             below the other: the call names a row. The same lease must
//             still hold the same item once the checks and the approver
//             have answered, or nothing is sent.
//   red       a URL that is empty, longer than the row allows, not https
//             (plain http only to this machine), an IP, credentials, a
//             credential of a shape GAS knows (escapes decoded), a control
//             character, a path that hides a slash, a backslash or a dot
//             segment in an escape, or a file by extension, and a response
//             that is not text, are refused here; no setting lifts these. A
//             call takes its place in the session's count here, and a
//             refusal gives it back.
//   catalog   a URL that is not under a site the row names is refused. In a
//             tainted session only trusted prefixes are fetched.
//   checks    the data rules on the URL (shared/ingress.js outboundConsult):
//             a match, or no answer, refuses it; a confirm holds it.
//   approver  a row whose pages need approval, or a confirm, holds the URL
//             for the approver, who sees the URL that will leave, up to
//             url_chars, with known credential shapes masked and nothing
//             else, and approves that one page. The ledger keeps the
//             redacted form. With no approver it is refused.
//   record    axis.fetch.intent before the GET leaves, axis.fetch when the
//             call ends, refused calls included. The URL is kept redacted,
//             as a command is (tool_plane/axis.js), with its digest.
//   page      text only, up to page_bytes. The body is kept for the session.
//             A call returns at most result_chars of it, from `start`
//             (the beginning when start is omitted). Omitting start fetches
//             the page. A later start reads the body already fetched and
//             sends nothing, and it takes no place in the session's count.
//             The turn's lease must still hold the item, and a tainted
//             session gets that slice only from a trusted prefix.
//             The data rules and the approver are not asked again; they
//             judged the URL when it left. A cut names the characters kept,
//             the page's digest, and the next start. A start past the end,
//             and a refusal or a failure, are GAS's own words. The ingress
//             screen reads a returned slice as outside content; it taints
//             unless the URL was trusted (shared/ingress.js trusted_origin).

import { randomUUID } from "node:crypto";

import { consultSummary, createPromptConsult } from "../shared/admit_consult.js";
import { TRUSTED_ORIGIN, WITHHOLD_CLASSES, combineConsults, ingressDigest, outboundConsult, scanChunks } from "../shared/ingress.js";
import {
  FetchFailure,
  WEB_AUDIENCE,
  cutPage,
  decodedAscii,
  fetchLimits,
  fetchUrl,
  isRedirectStatus,
  isTrustedPage,
  pageText,
  readCapped,
  resultCharsFrom,
  urlClass,
  urlRefusal,
} from "../shared/web_fetch.js";
import { PRIVATE_KEY_HEADER, PROVIDER_KEY_SHAPES } from "../shared/credential_shapes.js";
import { redactCommand } from "./tool_plane/axis.js";

const URL_RECORD_CHARS = 512;

const REFUSALS = {
  no_fetch: "no catalog row of this turn names sites this session may fetch",
  empty: "the URL is empty",
  too_long: "the URL is longer than this row allows",
  control_chars: "the URL has a control character in it",
  not_a_url: "that is not a URL",
  credentials: "the URL carries credentials",
  credential: "the URL has a credential in it",
  not_https: "the URL is not https",
  ip_address: "the URL is an IP address",
  encoded_path: "the URL's path hides a slash, a backslash or a dot segment in an escape, or has a stray %",
  not_text: "WebFetch takes a text page, not a file",
  not_listed: "that site is not one this row names",
  tainted: "a tainted session fetches only trusted prefixes",
  session_limit: "this session has fetched as many pages as it may",
  data_rule: "the URL carried data that may not leave the box",
  rules_unreachable: "the data check did not answer",
  no_approver: "the page needs the approver, and there is none",
  not_approved: "the approver did not approve the page",
  lease_changed: "the lease it was asked under ended or changed while it waited",
  too_many_redirects: "the page redirected more times than this row allows",
  name_a_row: "more than one row of this turn may fetch it and none is the least privileged; name one with authority",
  unknown_row: "authority names no row of this catalog",
  ambiguous_row: "authority reads as a role_id and is another row's label; give the role_id as a number, or the label of the row you mean",
  row_not_held: "this turn holds no lease for that row that names sites to fetch",
};

/** Same turn, primary, effective row grant and web item, including on a redirect. */
function sameGrant(asked, now) {
  return Boolean(now) && now.binding === asked.binding && now.lease_id === asked.lease_id && JSON.stringify(now.item) === JSON.stringify(asked.item);
}

/** The URL as the record keeps it: its first URL_RECORD_CHARS, redacted as
 *  a command is, and decoded first where its escapes hide something
 *  redaction masks, so a key written as escapes is masked too. */
function recordedUrl(url) {
  const kept = String(url).slice(0, URL_RECORD_CHARS);
  const decoded = decodedAscii(kept);
  const masked = redactCommand(decoded);
  return masked === decoded ? redactCommand(kept) : masked;
}

/** The URL the approver is shown: the page that will leave, whole, with
 *  known credential shapes masked. Not redactCommand. That masks by name and
 *  its `\S+` after `password=` or `TOKEN=` swallows every later parameter,
 *  so the approver would be asked to approve a URL they were not shown.
 *  A URL longer than url_chars is already refused and never held. */
function approverUrl(href) {
  const masked = PROVIDER_KEY_SHAPES.reduce((text, shape) => text.replace(shape.re, shape.label), href);
  return masked.replace(PRIVATE_KEY_HEADER, "<redacted-private-key>");
}

/** What the data rules read: the URL, and the URL decoded where escapes
 *  change it, so a rule matches what the server receives. */
function consultText(href) {
  const decoded = decodedAscii(href);
  return decoded === href ? href : `${href}\n${decoded}`;
}

/** What the model is told when a fetch fails: GAS's words only, so it does
 *  not taint. The site's own error text stays in the ledger. */
function failureText(e, limits) {
  if (e instanceof FetchFailure) return e.message;
  if (e?.name === "TimeoutError" || e?.name === "AbortError") return `the site did not answer within ${limits.timeout_ms} ms (timeout)`;
  return "the site could not be reached";
}

/** The note a cut slice ends with: the characters kept, the whole page's
 *  digest, and the start that reads the next slice of that same body. */
function cutNote(text, start, kept, hash) {
  const end = start + kept - 1;
  return `\n\n[GAS cut this page: characters ${start}-${end} of ${text.length}. Content hash: ${hash}. To continue, call web_fetch with start=${start + kept}.]`;
}

/** What the model is told when start is at or past the end: GAS's words,
 *  naming the offset it asked for and how long the page is. */
function pastEndText(start, total) {
  return `[Requested start offset ${start} is past end of page (${total} characters).]`;
}

/** The page as returned: at most `max` characters of `text` from `start`,
 *  the cut note included in that. A start at or past the end is the
 *  past-end message. */
function returnedPage(text, max, start, hash) {
  if (start >= text.length) return { text: pastEndText(start, text.length), cut: false, pastEnd: true };
  if (text.length - start <= max) return { text: text.slice(start), cut: false, pastEnd: false };
  let kept = max;
  let note = cutNote(text, start, kept, hash);
  for (let i = 0; i < 4 && kept + note.length > max; i += 1) {
    kept = Math.max(0, max - note.length);
    note = cutNote(text, start, kept, hash);
  }
  let head = cutPage(text.slice(start), kept).text;
  if (head.length !== kept) {
    kept = head.length;
    note = cutNote(text, start, kept, hash);
  }
  if (head.length + note.length > max) {
    head = cutPage(text.slice(start), Math.max(0, max - note.length)).text;
    note = cutNote(text, start, head.length, hash);
  }
  return { text: `${head}${note}`, cut: true, pastEnd: false };
}

/** True when a row of `catalog` names sites to fetch. */
export function catalogNamesWeb(catalog) {
  return (catalog?.rows ?? []).some((row) => (row.egress ?? []).some((e) => e?.audience === WEB_AUDIENCE));
}

/**
 * @param {{ env?: object, catalog?: object|null,
 *   consult?: Function|null, approver?: object|null, isTainted?: () => boolean,
 *   grantOf?: (asked: { url: string, authority?: number|string }) =>
 *     ({ lease_id: string, item: object, route?: object, binding?: string }|{ refused: string }|null),
 *   approvalContext?: () => object, emit?: (phase: "intent"|"result", record: object) => void,
 *   onApproval?: (kind: "pending"|"decided", approval: object) => void,
 *   onTrusted?: (digest: string, origin: string) => void,
 *   log?: Function, fetchImpl?: Function }} args
 *   consult defaults to the DefenseClaw consult the screen uses; grantOf
 *   returns the web item a fetch of that URL acts under, the lease holding
 *   it and how it was chosen, or why none is chosen.
 *   onTrusted is told the digest of each result that should not taint by
 *   origin, and why (TRUSTED_ORIGIN): a page from a trusted prefix, as
 *   returned, or GAS's own words, which the screen does not consult.
 */
export function createWebFetch({
  env = {},
  catalog = null,
  consult = undefined,
  approver = null,
  isTainted = () => false,
  grantOf = () => null,
  approvalContext = () => ({}),
  emit = () => {},
  onApproval = () => {},
  onTrusted = () => {},
  log = () => {},
  fetchImpl = fetch,
} = {}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const offered = catalogNamesWeb(catalog);
  const resultChars = resultCharsFrom(env);
  let sent = 0;
  // The body of each page this session has fetched, keyed by the URL it was
  // asked with. A later start reads it; a call that omits start fetches again
  // and replaces it. One entry is one page, at most page_bytes.
  const pages = new Map();

  async function rulesVerdict(text, trace) {
    if (!ask) return null;
    const { chunks } = scanChunks(text);
    try {
      return outboundConsult(consultSummary(combineConsults(await Promise.all(chunks.map((c) => ask({ text: c, trace }))))));
    } catch (e) {
      return { class: "unreachable", reachable: false, rule_ids: [], reason: `the consult failed: ${e?.message || e}` };
    }
  }

  // GAS's own words, not the site's: they do not taint by origin.
  function ownWords(text) {
    onTrusted(ingressDigest(text), TRUSTED_ORIGIN.ownWords);
    return { isError: true, content: [{ type: "text", text }] };
  }

  function refuse(record, why, sent = false) {
    emit("result", { ...record, decision: "refused", reasons: [...record.reasons, why] });
    return ownWords(`[GAS blocked this fetch: ${REFUSALS[why]}. ${sent ? "The response was withheld." : "Nothing was sent."}]`);
  }

  async function askApprover(record, holds, shownUrl) {
    const approval = {
      approval_id: randomUUID(),
      kind: "web_fetch",
      ...approvalContext(),
      lease_id: record.lease_id,
      rule_ids: record.rule_ids,
      reason: holds.join(","),
      requested_at: Date.now() / 1000,
    };
    // The ledger keeps the redacted form. The approver is shown the URL
    // that will leave: the same split as a held command.
    onApproval("pending", { ...approval, url: record.url_redacted });
    log(`web_fetch: approval ${approval.approval_id} requested (${approval.reason})`);
    const d = await approver.request({ ...approval, url: shownUrl });
    onApproval("decided", {
      approval_id: approval.approval_id,
      kind: "web_fetch",
      decision: d.decision,
      approver: d.approver ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
    });
    return { approval_id: approval.approval_id, held_for: holds, decision: d.decision, approver: d.approver ?? null };
  }

  async function admit(record, href, grant, trace, asked) {
    const red = urlRefusal(href, fetchLimits(grant.item));
    if (red) return refuse(record, red);
    if (urlClass(href, grant.item) !== "green") return refuse(record, "not_listed");
    if (record.tainted && !isTrustedPage(href, grant.item)) return refuse(record, "tainted");
    const rules = await rulesVerdict(consultText(href), trace);
    if (rules) {
      record.rule_ids = rules.rule_ids ?? [];
      record.consult = { class: rules.class, policy_digest: rules.policy_digest ?? null };
      if (WITHHOLD_CLASSES.has(rules.class)) return refuse(record, "data_rule");
      if (rules.class === "unreachable") return refuse(record, "rules_unreachable");
      if (rules.class === "unavailable") record.reasons.push("rules_unavailable");
    } else {
      if (!record.reasons.includes("rules_off")) record.reasons.push("rules_off");
    }
    const holds = [
      ...(rules?.class === "confirm" ? ["confirm"] : []),
      ...(grant.item.pages === "require_approval" ? ["row"] : []),
    ];
    if (holds.length) {
      if (!approver) return refuse({ ...record, reasons: [...record.reasons, ...holds] }, "no_approver");
      if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed", Boolean(record.hops));
      record.approval = await askApprover(record, holds, approverUrl(href));
      if (record.approval.decision !== "approved") return refuse(record, "not_approved");
    }
    return null;
  }

  /** A later slice sends nothing, so the data rules and the approver are not
   *  asked again. Every URL the first fetch was checked at is checked again,
   *  on the same terms as admit: the start, then each redirect target the
   *  page came through. A row that no longer names one of them stops the
   *  read, and a tainted session gets only trusted pages. The lease is the
   *  one this call read from grantOf, with no await since, so it still holds
   *  the item. */
  function continuationRefusal(record, href, page, grant) {
    const limits = fetchLimits(grant.item);
    for (const target of [href, ...page.redirectsTo]) {
      const red = urlRefusal(target, limits);
      if (red) return refuse(record, red);
      if (urlClass(target, grant.item) !== "green") return refuse(record, "not_listed");
      if (record.tainted && !isTrustedPage(target, grant.item)) return refuse(record, "tainted");
    }
    return null;
  }

  /** One slice of a fetched page: screened and trusted as the text returned.
   *  A start past the end is GAS's own words. `fromCache` wrote no intent,
   *  because nothing left. */
  function deliver(record, page, grant, start, fromCache, latency) {
    const max = Math.min(grant.item?.limits?.result_chars ?? resultChars, resultChars);
    const returned = returnedPage(page.text, max, start, page.hash);
    const digest = ingressDigest(returned.text);
    const base = {
      ...record,
      decision: "sent",
      host: new URL(page.finalHref).host,
      hops: page.hops,
      content_type: page.contentType,
      result_digest: digest,
      result_chars: returned.text.length,
      page_digest: page.hash,
      start,
      ...(fromCache ? { from_cache: true } : {}),
      latency_ms: latency(),
    };
    if (returned.pastEnd) {
      onTrusted(digest, TRUSTED_ORIGIN.ownWords);
      emit("result", { ...base, trusted: false, page_chars: page.text.length, past_end: true });
      return { isError: true, content: [{ type: "text", text: returned.text }] };
    }
    const trusted = isTrustedPage(page.finalHref, grant.item);
    if (trusted) onTrusted(digest, TRUSTED_ORIGIN.page);
    emit("result", {
      ...base,
      trusted,
      ...(returned.cut ? { page_chars: page.text.length, cut: true } : {}),
    });
    return { content: [{ type: "text", text: returned.text }] };
  }

  /** `toolUseId` is the harness's id for the call; `trace` its turn's. */
  async function call({ url, start, authority } = {}, { toolUseId = null, trace = null } = {}) {
    const paging = start !== undefined && start !== null;
    if (paging && (!Number.isInteger(start) || start < 0)) {
      return ownWords("[web_fetch start must be a whole number, 0 or more.]");
    }
    const raw = typeof url === "string" ? url : "";
    const asked = { url: raw, authority };
    const routed = grantOf(asked);
    const grant = routed?.refused ? null : routed;
    const limits = fetchLimits(grant?.item);
    const record = {
      tool_use_id: typeof toolUseId === "string" && toolUseId ? toolUseId.slice(0, 256) : null,
      tainted: isTainted(),
      lease_id: grant?.lease_id ?? null,
      ...(grant?.route ? { route: grant.route } : {}),
      url_redacted: recordedUrl(raw),
      url_digest: ingressDigest(raw),
      url_chars: raw.length,
      reasons: [],
      rule_ids: [],
    };
    if (routed?.refused) return refuse(record, routed.refused);
    if (!grant) return refuse(record, "no_fetch");
    const firstRed = urlRefusal(raw, limits);
    if (firstRed) return refuse(record, firstRed);
    const startHref = fetchUrl(raw);
    record.url_redacted = recordedUrl(startHref);
    record.url_digest = ingressDigest(startHref);
    const offset = paging ? start : 0;
    const cached = paging ? pages.get(startHref) : undefined;
    if (cached) {
      const refused = continuationRefusal(record, startHref, cached, grant);
      if (refused) return refused;
      record.host = new URL(cached.finalHref).host;
      const started = performance.now();
      return deliver(record, cached, grant, offset, true, () => Math.round(performance.now() - started));
    }
    if (sent >= limits.per_session) return refuse(record, "session_limit");
    sent += 1;
    let leaves = false;
    const hops = [];
    const hopHosts = () => hops.map((h) => ({ from_host: new URL(h.from).host, to_host: new URL(h.to).host, status: h.status }));
    try {
      const refused = await admit(record, startHref, grant, trace, asked);
      if (refused) return refused;
      if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed");
      leaves = true;
      record.host = new URL(startHref).host;
      emit("intent", { ...record, decision: "admitted" });
      const started = performance.now();
      const latency = () => Math.round(performance.now() - started);
      try {
        let href = startHref;
        let res;
        for (let hop = 0; hop <= limits.redirects; hop += 1) {
          res = await fetchImpl(href, {
            method: "GET",
            redirect: "manual",
            credentials: "omit",
            headers: {
              Accept: "text/*, application/json, application/xml, application/xhtml+xml",
              "User-Agent": "GAS-WebFetch",
            },
            signal: AbortSignal.timeout(limits.timeout_ms),
          });
          if (!isRedirectStatus(res.status)) break;
          if (res.body) await res.body.cancel().catch(() => {});
          const location = res.headers.get("location");
          if (!location) throw new FetchFailure(`the server answered HTTP ${res.status} with no Location`);
          let next;
          try {
            next = fetchUrl(new URL(location, href).href);
          } catch {
            throw new FetchFailure("the redirect was not a URL");
          }
          hops.push({ from: href, to: next, status: res.status });
          record.hops = hopHosts();
          if (hop === limits.redirects) return refuse({ ...record, latency_ms: latency() }, "too_many_redirects");
          href = next;
          record.host = new URL(href).host;
          record.url_redacted = recordedUrl(href);
          record.url_digest = ingressDigest(href);
          const hopRefused = await admit(record, href, grant, trace, asked);
          if (hopRefused) return hopRefused;
          if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed", true);
        }
        if (!res.ok) throw new FetchFailure(`the server answered HTTP ${res.status}`);
        const { bytes, contentType } = await readCapped(res, limits.page_bytes);
        if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed", true);
        const page = pageText(bytes, contentType);
        const typeName = String(contentType ?? "").split(";")[0].trim().slice(0, 128) || null;
        if (page.refuse) return refuse({ ...record, hops: hopHosts(), content_type: typeName, latency_ms: latency() }, page.refuse);
        const stored = {
          text: page.text,
          finalHref: href,
          // Every redirect target, in order; the last is finalHref. A later
          // start is checked against each, as the first fetch checked them.
          redirectsTo: hops.map((h) => h.to),
          contentType: typeName,
          hops: hopHosts(),
          hash: ingressDigest(page.text),
        };
        pages.set(startHref, stored);
        return deliver(record, stored, grant, offset, false, latency);
      } catch (e) {
        const reason = String(e?.message || e).slice(0, 300);
        emit("result", { ...record, decision: "failed", reason, hops: hopHosts(), latency_ms: latency() });
        return ownWords(`[the fetch failed: ${failureText(e, limits)}]`);
      }
    } finally {
      if (!leaves) sent -= 1;
    }
  }

  return { offered, call };
}
