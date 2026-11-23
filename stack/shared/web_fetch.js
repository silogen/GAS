// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// WebFetch, the parts without I/O (gateway/web_fetch.js does the GET):
// the catalog egress item that names sites, the red rules on a URL, and
// whether a page is trusted so that it does not taint by origin. The URL is
// data leaving. The page is outside content: the ingress screen reads it
// (shared/ingress.js) and it taints the session unless its prefix is trusted.

import { PRIVATE_KEY_HEADER, PROVIDER_KEY_SHAPES } from "./credential_shapes.js";
import { namingOf } from "./harness_profile.js";

export const WEB_AUDIENCE = "web";
/** The tool's name on the gateway's /mcp (to Claude Code, mcp__<server>__web_fetch). */
export const WEB_FETCH_TOOL = "web_fetch";
export const FETCH_PAGE_APPROVALS = Object.freeze(["allow", "require_approval"]);

/** The most a fetch may take or bring back. A catalog row can lower the
 *  ones in ROW_LIMITS, never raise them: a larger page is a wider way in,
 *  more hops a wider walk, a longer wait a wider hang. */
export const FETCH_LIMITS = Object.freeze({
  page_bytes: 256 * 1024,
  timeout_ms: 15_000,
  per_session: 20,
  redirects: 5,
  url_chars: 2048,
  result_chars: 24_000,
});
const ROW_LIMITS = Object.freeze(["page_bytes", "timeout_ms", "per_session", "redirects", "result_chars"]);

/** The least a result may return. A cut note takes about 200 characters
 *  with a six-digit page, so a smaller cap could return only the note, which
 *  names the same start again: a read that never reaches the end of the page. */
export const RESULT_CHARS_MIN = 512;

/** How much of a page the gateway returns: GAS_WEB_FETCH_RESULT_CHARS, else
 *  FETCH_LIMITS.result_chars, never more than page_bytes nor less than
 *  RESULT_CHARS_MIN. It must stay under what the harness passes to the model
 *  unchanged (Claude Code's MCP output cap is 25,000 tokens by default), or a
 *  trusted page reaches the screen altered and no longer matches its digest.
 *  A longer page is kept for the session and read onward with start
 *  (gateway/web_fetch.js). */
export function resultCharsFrom(env = {}) {
  const raw = String(env.GAS_WEB_FETCH_RESULT_CHARS ?? "").trim();
  if (!raw) return FETCH_LIMITS.result_chars;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < RESULT_CHARS_MIN || n > FETCH_LIMITS.page_bytes) {
    throw new Error(`GAS_WEB_FETCH_RESULT_CHARS must be a whole number from ${RESULT_CHARS_MIN} to ${FETCH_LIMITS.page_bytes}`);
  }
  return n;
}

/** `text` cut to at most `max` characters, not inside a surrogate pair. */
export function cutPage(text, max) {
  if (text.length <= max) return { text, cut: false };
  let end = max;
  const last = text.charCodeAt(end - 1);
  if (last >= 0xd800 && last <= 0xdbff) end -= 1;
  return { text: text.slice(0, end), cut: true };
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;
const CONTROL_CHARS = /[\u0000-\u001f\u007f]/;
const CREDENTIAL_SHAPES = Object.freeze([...PROVIDER_KEY_SHAPES.map((s) => s.re), PRIVATE_KEY_HEADER]);
const ESCAPE = /%([0-9A-Fa-f]{2})/g;
const PRINTABLE_ESCAPE = /%([2-6][0-9A-Fa-f]|7[0-9A-Ea-e])/g;
const STRAY_PERCENT = /%(?![0-9A-Fa-f]{2})/;
const UNRESERVED = /^[A-Za-z0-9._~-]$/;

// A file by URL is red: WebFetch is for pages, not artifacts. The hop is
// the route for packages; a wheel, archive or binary here is refused.
const BINARY_EXT =
  /\.(?:whl|zip|tar|tgz|gz|bz2|xz|7z|rar|exe|dll|so|dylib|bin|dmg|iso|img|pdf|png|jpe?g|gif|webp|ico|bmp|svg|woff2?|ttf|otf|eot|mp[34]|wav|ogg|mov|avi|mkv|wasm|class|jar|apk|msi)(?:\?|$)/i;

/** Hosts where anyone can publish: a catalog row cannot mark them trusted.
 *  Trust is by prefix, and these names are the design's examples plus the
 *  same kind of user-content CDN. */
export const UNTRUSTABLE_HOST_SUFFIXES = Object.freeze([
  "readthedocs.io",
  "github.io",
  "githubusercontent.com",
  "gist.github.com",
  "gitlab.io",
  "herokuapp.com",
  "netlify.app",
  "vercel.app",
  "pages.dev",
  "blogspot.com",
  "wordpress.com",
  "medium.com",
  "substack.com",
  "tumblr.com",
  "reddit.com",
  "stackoverflow.com",
  "stackexchange.com",
]);

/** Path of an issue, forum, blog or Q&A: never trusted, even under a
 *  trusted prefix, so reading one and then pushing still needs the approver. */
const UNTRUSTABLE_PATH =
  /\/(?:issues|pulls?|discussions?|forums?|blogs?|answers|questions|qna|community)(?:\/|$|\?)/i;

const TEXT_TYPES = new Set([
  "application/json",
  "application/ld+json",
  "application/problem+json",
  "application/javascript",
  "application/xml",
  "application/xhtml+xml",
  "application/rss+xml",
  "application/atom+xml",
  "application/xml-dtd",
]);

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

function prefixList(raw, what, one, { loopbackHttp }) {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 64) {
    throw new Error(`${what} must be a list of 1 to 64 URL prefixes`);
  }
  return raw.map((s) => {
    const u = catalogUrl(s, one, { loopbackHttp });
    if (hidesPath(u.pathname)) throw new Error(`${one} hides a slash, a backslash or a dot segment in an escape`);
    return fetchUrl(u.href);
  });
}

/** An escaped letter, digit, "-", ".", "_" or "~" is that character
 *  (RFC 3986 6.2.2.2), so prefixes and the path rules read it as one. */
function decodeUnreserved(s) {
  return String(s ?? "").replace(ESCAPE, (m, h) => {
    const c = String.fromCharCode(parseInt(h, 16));
    return UNRESERVED.test(c) ? c : m;
  });
}

/** `s` with its printable ASCII escapes decoded, again until nothing
 *  changes (%2549 is %49, then I): what a server that decodes, even twice,
 *  may read. For the rules only. */
export function decodedAscii(s) {
  let out = String(s ?? "");
  for (;;) {
    const next = out.replace(PRINTABLE_ESCAPE, (_, h) => String.fromCharCode(parseInt(h, 16)));
    if (next === out) return out;
    out = next;
  }
}

/** True when a parsed path hides a slash, a backslash or a dot segment in
 *  an escape (..%2F, %5C, %252E%252E), has a ".." segment with parameters
 *  (..;), or has a stray %: a server could serve another path than the one
 *  the prefixes matched. */
function hidesPath(pathname) {
  if (STRAY_PERCENT.test(pathname)) return true;
  const decoded = decodedAscii(pathname);
  if (decoded.includes("\\")) return true;
  const segments = decoded.split("/");
  if (segments.length !== pathname.split("/").length) return true;
  return segments.some((s) => {
    const name = s.split(";")[0];
    return name === "." || name === "..";
  });
}

function hasCredential(text) {
  return CREDENTIAL_SHAPES.some((re) => [...text.matchAll(re)].length > 0);
}

/** True when `url` sits under `prefix` at a path boundary, so
 *  https://docs.example/3 does not match https://docs.example/30. */
export function urlUnderPrefix(url, prefix) {
  const href = String(url ?? "");
  const p = String(prefix ?? "");
  if (!href || !p) return false;
  if (href === p) return true;
  if (p.endsWith("/")) return href.startsWith(p);
  return href.startsWith(`${p}/`) || href.startsWith(`${p}?`);
}

export function underAnyPrefix(url, prefixes) {
  return Array.isArray(prefixes) && prefixes.some((p) => urlUnderPrefix(url, p));
}

function hostUntrustable(hostname) {
  const host = String(hostname ?? "").replace(/^\[|\]$/g, "").toLowerCase();
  return UNTRUSTABLE_HOST_SUFFIXES.some((s) => host === s || host.endsWith(`.${s}`));
}

/** Why a prefix cannot be trusted, or null when it may. */
export function trustRefusal(prefix) {
  let u;
  try {
    u = new URL(prefix);
  } catch {
    return "not_a_url";
  }
  if (hostUntrustable(u.hostname)) return "untrustable_host";
  if (UNTRUSTABLE_PATH.test(`${u.pathname}${u.search}`)) return "untrustable_path";
  return null;
}

/**
 * A catalog `web` egress item: { audience: "web", sites, pages, trusted?,
 * limits? }. `sites` the https URL prefixes that may be fetched (plain http
 * only to this machine, for a local stand-in); `pages` "allow" (a page on
 * those prefixes goes on once the checks pass) or "require_approval" (every
 * page waits for the approver); `trusted` the prefixes whose pages do not
 * taint by origin, each under a site, none a host where anyone can publish;
 * `limits` lower ROW_LIMITS. Normalizing a normalized item gives it back.
 */
export function normalizeWebEgress(item) {
  const sites = prefixList(item?.sites, "catalog web sites", "catalog web site", { loopbackHttp: true });
  const pages = String(item?.pages ?? "").trim();
  if (!FETCH_PAGE_APPROVALS.includes(pages)) {
    throw new Error(`catalog web pages must be ${FETCH_PAGE_APPROVALS.join(" or ")}`);
  }
  const out = { sites, pages };
  if (item?.trusted != null) {
    const trusted = prefixList(item.trusted, "catalog web trusted prefixes", "catalog web trusted prefix", { loopbackHttp: true });
    for (const t of trusted) {
      if (!underAnyPrefix(t, sites)) throw new Error("catalog web trusted prefix must sit under a site the row names");
      const why = trustRefusal(t);
      if (why === "untrustable_host") throw new Error("catalog web trusted prefix is a host where anyone can publish");
      if (why === "untrustable_path") throw new Error("catalog web trusted prefix is an issue, forum or blog");
    }
    out.trusted = trusted;
  }
  if (item?.limits != null) {
    if (typeof item.limits !== "object" || Array.isArray(item.limits)) throw new Error("catalog web limits must be an object");
    const limits = {};
    for (const [key, value] of Object.entries(item.limits)) {
      if (!ROW_LIMITS.includes(key)) throw new Error(`catalog web limit ${key} is not one a row sets (${ROW_LIMITS.join(", ")})`);
      if (key === "result_chars" && Number.isInteger(value) && value < RESULT_CHARS_MIN) {
        throw new Error(`catalog web limit result_chars must be at least ${RESULT_CHARS_MIN}`);
      }
      if (!Number.isInteger(value) || value < 1 || value > FETCH_LIMITS[key]) {
        throw new Error(`catalog web limits only lower the defaults: ${key} is at most ${FETCH_LIMITS[key]}`);
      }
      limits[key] = value;
    }
    out.limits = limits;
  }
  return out;
}

/** The limits a fetch under `item` runs with. */
export function fetchLimits(item) {
  return { ...FETCH_LIMITS, ...(item?.limits ?? {}) };
}

function loopbackHttp(u) {
  return u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname);
}

/** The red rules on a URL: null when it may go on to the catalog class, else
 *  why not. No catalog row or approver lifts these. A credential of a shape
 *  GAS knows in the URL never leaves, whatever the data rules answer, even
 *  written as escapes. */
export function urlRefusal(raw, limits = FETCH_LIMITS) {
  if (typeof raw !== "string" || !raw.trim()) return "empty";
  if (raw.length > limits.url_chars) return "too_long";
  if (CONTROL_CHARS.test(raw)) return "control_chars";
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    return "not_a_url";
  }
  if (u.username || u.password) return "credentials";
  if (hasCredential(raw) || hasCredential(decodedAscii(raw))) return "credential";
  if (u.protocol !== "https:" && !loopbackHttp(u)) return "not_https";
  if (IPV4.test(u.hostname) && !LOOPBACK_HOSTS.has(u.hostname)) return "ip_address";
  if (u.hostname.startsWith("[")) return "ip_address";
  if (hidesPath(u.pathname)) return "encoded_path";
  if (BINARY_EXT.test(decodeUnreserved(u.pathname))) return "not_text";
  return null;
}

/** Canonical https (or loopback http) href, fragment dropped and unreserved
 *  escapes decoded: what is fetched and what prefixes match. */
export function fetchUrl(raw) {
  const u = new URL(String(raw ?? "").trim());
  u.hash = "";
  u.pathname = decodeUnreserved(u.pathname);
  u.search = decodeUnreserved(u.search);
  return u.href;
}

/** Green: the URL sits under a site the row names. Else the catalog does not
 *  list it. */
export function urlClass(href, item) {
  return underAnyPrefix(href, item?.sites) ? "green" : "not_listed";
}

/** True when this page does not taint by origin: under a trusted prefix, and
 *  not an issue, forum, blog or a host where anyone can publish. A flagged
 *  page still taints (shared/ingress.js). */
export function isTrustedPage(href, item) {
  if (!underAnyPrefix(href, item?.trusted)) return false;
  return trustRefusal(href) == null;
}

/** `naming`: a toolNaming (shared/harness_profile.js), or an MCP server name
 *  for Claude Code's. */
export function isWebFetchTool(name, naming = "axis") {
  const n = String(name ?? "");
  return n === WEB_FETCH_TOOL || namingOf(naming).tool(n) === WEB_FETCH_TOOL;
}

function mediaType(contentType) {
  const raw = String(contentType ?? "").split(";")[0].trim().toLowerCase();
  return raw || "";
}

/** Why a response is not a text page, or null when the body may be read. */
export function responseRefusal(contentType) {
  const type = mediaType(contentType);
  if (!type) return null;
  if (type.startsWith("text/")) return null;
  if (TEXT_TYPES.has(type)) return null;
  return "not_text";
}

/** Decode a capped GET body as UTF-8 text, or why it is red. */
export function pageText(bytes, contentType) {
  const why = responseRefusal(contentType);
  if (why) return { refuse: why };
  if (!bytes || bytes.byteLength === 0) return { text: "" };
  if (bytes.includes(0)) return { refuse: "not_text" };
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    return { refuse: "not_text" };
  }
}

/** A failure GAS words itself, with nothing the site sent in its message. */
export class FetchFailure extends Error {}

/** Read at most `maxBytes` of `res`, failing rather than filling memory. */
export async function readCapped(res, maxBytes) {
  if (!res.body || [101, 204, 205, 304].includes(res.status)) {
    return { bytes: new Uint8Array(0), contentType: res.headers.get("content-type") };
  }
  const reader = res.body.getReader();
  const chunks = [];
  let seen = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    seen += value.byteLength;
    if (seen > maxBytes) {
      try {
        await reader.cancel();
      } catch {
        /* already closed */
      }
      throw new FetchFailure(`the page passed ${maxBytes} bytes`);
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(seen);
  let at = 0;
  for (const c of chunks) {
    bytes.set(c, at);
    at += c.byteLength;
  }
  return { bytes, contentType: res.headers.get("content-type") };
}

export function isRedirectStatus(status) {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}
