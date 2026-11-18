// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// WebSearch, the parts without I/O (gateway/web_search.js sends the query):
// the catalog egress item that names a search provider, the red rules on a
// query, and what of a provider's answer reaches the model. A query is what
// leaves the box, and nothing recalls it once sent, so most of this limits
// the query. The results are outside content: the ingress screen reads them
// and they taint the session (shared/ingress.js).

import { PRIVATE_KEY_HEADER, PROVIDER_KEY_SHAPES } from "./credential_shapes.js";

export const SEARCH_AUDIENCE = "search";
/** The tool's name on the gateway's /mcp (mcp__<server>__web_search). */
export const WEB_SEARCH_TOOL = "web_search";
export const SEARCH_FORMATS = Object.freeze(["brave"]);
export const SEARCH_QUERY_APPROVALS = Object.freeze(["allow", "require_approval"]);

/** The most a search may take or bring back. A catalog row can lower the
 *  ones in ROW_LIMITS, never raise them: a longer query is a wider way out,
 *  and more results a wider way in. */
export const SEARCH_LIMITS = Object.freeze({
  query_chars: 400,
  results: 10,
  title_chars: 200,
  snippet_chars: 500,
  url_chars: 2048,
  total_chars: 16 * 1024,
  response_bytes: 1024 * 1024,
  timeout_ms: 10_000,
  per_session: 20,
});
const ROW_LIMITS = Object.freeze(["query_chars", "results", "per_session"]);

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

function catalogUrl(raw, what, { loopbackHttp }) {
  let u;
  try {
    u = new URL(String(raw ?? "").trim());
  } catch {
    throw new Error(`${what} is not a URL`);
  }
  if (u.username || u.password) throw new Error(`${what} carries credentials`);
  if (u.hash) throw new Error(`${what} has a fragment`);
  const plainLocal = loopbackHttp && u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname);
  if (u.protocol !== "https:" && !plainLocal) {
    throw new Error(`${what} must be https${loopbackHttp ? " (plain http only to this machine)" : ""}`);
  }
  return u;
}

/**
 * A catalog `search` egress item: { audience: "search", provider, format,
 * queries, sites?, limits? }. `provider` is the provider's API endpoint,
 * https (plain http only to this machine, for a local stand-in), with no
 * query string; `format` the shape of its answer; `queries` "allow" (a
 * query goes on once the checks pass) or "require_approval" (every query
 * waits for the approver); `sites` the https URL prefixes results may come
 * from; `limits` lower ROW_LIMITS. Normalizing a normalized item gives it back.
 */
export function normalizeSearchEgress(item) {
  const provider = catalogUrl(item?.provider, "catalog search provider", { loopbackHttp: true });
  if (provider.search) throw new Error("catalog search provider takes no query string");
  const format = String(item?.format ?? "").trim();
  if (!SEARCH_FORMATS.includes(format)) throw new Error(`catalog search format must be ${SEARCH_FORMATS.join("|")}`);
  const queries = String(item?.queries ?? "").trim();
  if (!SEARCH_QUERY_APPROVALS.includes(queries)) {
    throw new Error(`catalog search queries must be ${SEARCH_QUERY_APPROVALS.join(" or ")}`);
  }
  const out = { provider: provider.href, format, queries };
  if (item?.sites != null) {
    if (!Array.isArray(item.sites) || item.sites.length === 0 || item.sites.length > 64) {
      throw new Error("catalog search sites must be a list of 1 to 64 URL prefixes");
    }
    out.sites = item.sites.map((s) => catalogUrl(s, "catalog search site", { loopbackHttp: false }).href);
  }
  if (item?.limits != null) {
    if (typeof item.limits !== "object" || Array.isArray(item.limits)) throw new Error("catalog search limits must be an object");
    const limits = {};
    for (const [key, value] of Object.entries(item.limits)) {
      if (!ROW_LIMITS.includes(key)) throw new Error(`catalog search limit ${key} is not one a row sets (${ROW_LIMITS.join(", ")})`);
      if (!Number.isInteger(value) || value < 1 || value > SEARCH_LIMITS[key]) {
        throw new Error(`catalog search limits only lower the defaults: ${key} is at most ${SEARCH_LIMITS[key]}`);
      }
      limits[key] = value;
    }
    out.limits = limits;
  }
  return out;
}

/** The limits a search under `item` runs with. */
export function searchLimits(item) {
  return { ...SEARCH_LIMITS, ...(item?.limits ?? {}) };
}

const URL_IN_QUERY = /[a-z][a-z0-9+.-]*:\/\/|\bwww\.[a-z0-9-]+\./i;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const CREDENTIAL_SHAPES = Object.freeze([...PROVIDER_KEY_SHAPES.map((s) => s.re), PRIVATE_KEY_HEADER]);

/** The red rules on a query: null when it may go on to the checks, else
 *  why not. A URL is WebFetch's to class, and a provider that fetched it
 *  would carry the query to a site the attacker picked. A credential of a
 *  shape GAS knows (shared/credential_shapes.js) never leaves, whatever the
 *  data rules answer. */
export function queryRefusal(query, limits = SEARCH_LIMITS) {
  if (typeof query !== "string" || !query.trim()) return "empty";
  if (query.length > limits.query_chars) return "too_long";
  if (CONTROL_CHARS.test(query)) return "control_chars";
  if (URL_IN_QUERY.test(query)) return "url";
  if (CREDENTIAL_SHAPES.some((re) => [...query.matchAll(re)].length > 0)) return "credential";
  return null;
}

/** The provider request for a query: the URL and headers to send, with the
 *  gateway's key. Nothing about the developer or the session goes with it. */
export function providerRequest(item, query, key, limits = searchLimits(item)) {
  const url = new URL(item.provider);
  url.searchParams.set("q", query);
  url.searchParams.set("count", String(limits.results));
  url.searchParams.set("result_filter", "web");
  url.searchParams.set("text_decorations", "false");
  return {
    url: url.href,
    headers: { Accept: "application/json", "X-Subscription-Token": key },
  };
}

const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", "#39": "'", nbsp: " " };

function plainText(raw, maxChars) {
  const text = String(raw ?? "")
    .replace(/<[^>]*>/g, "")
    .replace(/&(amp|lt|gt|quot|apos|#39|nbsp);/g, (_, e) => ENTITIES[e])
    .replace(/\s+/g, " ")
    .trim();
  return text.length > maxChars ? `${text.slice(0, maxChars - 1)}…` : text;
}

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

// A result's link as the model gets it, or why it is dropped. A link through
// the provider (a click redirect) would have WebFetch fetch the provider, and
// a long one carries text past the snippet's cap.
function resultLink(raw, providerHost, maxChars) {
  if (String(raw ?? "").length > maxChars) return { drop: "url_too_long" };
  let u;
  try {
    u = new URL(String(raw ?? ""));
  } catch {
    return { drop: "not_a_url" };
  }
  if (u.protocol !== "https:") return { drop: "not_https" };
  if (u.username || u.password) return { drop: "credentials" };
  if (IPV4.test(u.hostname) || u.hostname.startsWith("[")) return { drop: "ip_address" };
  if (u.hostname === providerHost || u.hostname.endsWith(`.${providerHost}`)) return { drop: "provider_link" };
  return { href: u.href };
}

/** One result as text for the model, numbered from 1. */
export function resultEntry(r, i) {
  return `${i + 1}. ${r.title}\n   ${r.url}\n   ${r.snippet}`;
}

/**
 * What of a provider's answer reaches the model: its web results, each cut
 * to a title, a link and a snippet, as text. Anything else in the answer (a
 * summary, an answer the provider's model wrote, news, videos) is not read.
 * Returns the results kept, the count dropped per reason, and the top-level
 * fields of the answer that were not read.
 */
export function trimResults(body, { provider, sites = null, limits = SEARCH_LIMITS } = {}) {
  const providerHost = new URL(provider).hostname;
  const raw = Array.isArray(body?.web?.results) ? body.web.results : [];
  const ignored = body && typeof body === "object" ? Object.keys(body).filter((k) => !["type", "query", "web"].includes(k)) : [];
  const dropped = {};
  const drop = (why) => {
    dropped[why] = (dropped[why] ?? 0) + 1;
  };
  const results = [];
  let chars = 0;
  for (const r of raw) {
    const link = resultLink(r?.url, providerHost, limits.url_chars);
    if (link.drop) {
      drop(link.drop);
      continue;
    }
    if (sites && !sites.some((s) => link.href.startsWith(s))) {
      drop("off_sites");
      continue;
    }
    if (results.length >= limits.results) {
      drop("over_count");
      continue;
    }
    const entry = { title: plainText(r?.title, limits.title_chars), url: link.href, snippet: plainText(r?.description, limits.snippet_chars) };
    const size = resultEntry(entry, results.length).length + 2;
    if (chars + size > limits.total_chars) {
      drop("over_size");
      continue;
    }
    chars += size;
    results.push(entry);
  }
  return { results, dropped, ignored_fields: ignored };
}

/** The results as the model reads them. */
export function resultsText(results) {
  return results.length ? results.map(resultEntry).join("\n\n") : "No results.";
}
