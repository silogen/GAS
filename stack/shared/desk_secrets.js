// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The header values of a desk user's own MCP servers (gateway/desk_mcp.js),
// the credential proxy's side. The gateway's desk list holds a server's header
// names; the values are here, in the proxy's store, under the uid the kernel
// named when they were set:
//
//   set   scripts/gas_mcp.mjs reads each value at a prompt, never from its
//         command line, and sends it on the sign-in socket, where the kernel
//         names the caller (SO_PEERCRED). A value is for one server name and
//         one URL.
//   use   the gateway asks on the ticket socket (/desk-headers) for the values
//         of one request: the server, the URL it is about to send to, its
//         session's root lease and the uid the session door read. The answer
//         comes only for that uid's row with that URL, and only while the
//         broker says the root lease is live and that uid's (the check a
//         person's sign-in uses, broker/checks.js checkPersonLease). The gateway
//         sets them on that request and keeps none.
//
// Each set, removal and refusal is logged with the uid, the server and the
// header names; a value never is.

import { SERVER_NAME_RE } from "./person_auth.js";

export const MAX_DESK_HEADERS = 16;
export const MAX_HEADER_VALUE = 4096;
const HEADER_NAME_RE = /^[A-Za-z0-9-]{1,64}$/;
const HOP_HEADERS = new Set(["host", "connection", "content-length", "content-type", "transfer-encoding", "upgrade", "te", "trailer", "keep-alive", "accept", "mcp-session-id", "mcp-protocol-version"]);
const KEY = (server) => `desk:${server}`;

const refused = (reason, detail = null) => ({ ok: false, reason, ...(detail ? { detail } : {}) });

/** Why `name` cannot be a desk server's header, or null. */
export function headerNameProblem(name) {
  if (typeof name !== "string" || !HEADER_NAME_RE.test(name)) return "not_a_header_name";
  if (HOP_HEADERS.has(name.toLowerCase())) return "reserved_header";
  return null;
}

/** The header names of a desk entry, checked: a list of unique names. Throws { code }. */
export function headerNamesOf(raw) {
  if (raw === undefined || raw === null) return [];
  if (!Array.isArray(raw)) {
    const err = new Error("headers is a list of header names; a value goes to the credential proxy (gas_mcp.mjs prompts for it)");
    err.code = "header_values_here";
    throw err;
  }
  if (raw.length > MAX_DESK_HEADERS) {
    const err = new Error(`at most ${MAX_DESK_HEADERS} headers`);
    err.code = "bad_headers";
    throw err;
  }
  const seen = new Set();
  return raw.map((name) => {
    const problem = headerNameProblem(name);
    if (problem) {
      const err = new Error(`${JSON.stringify(name)}: ${problem === "reserved_header" ? "the gateway sets that header itself" : "not a header name"}`);
      err.code = "bad_headers";
      throw err;
    }
    const low = name.toLowerCase();
    if (seen.has(low)) {
      const err = new Error(`${name} is listed twice`);
      err.code = "bad_headers";
      throw err;
    }
    seen.add(low);
    return name;
  });
}

function sameUrl(a, b) {
  try {
    return new URL(String(a)).href === new URL(String(b)).href;
  } catch {
    return false;
  }
}

/**
 * Desk server secrets over `store` (shared/person_signin.js PersonTokenStore,
 * rows under "desk:<server>"). `broker` answers person.check; without one no
 * value is handed out.
 */
export class DeskSecrets {
  #store;
  #broker;
  #log;
  #now;

  constructor({ store, broker = null, log = () => {}, now = () => Date.now() }) {
    this.#store = store;
    this.#broker = broker;
    this.#log = log;
    this.#now = now;
  }

  /** Sets uid's header values for one server and URL, replacing what was there. */
  set(uid, { server, url, headers } = {}) {
    const name = String(server ?? "");
    if (!SERVER_NAME_RE.test(name)) return refused("bad_name");
    let parsed;
    try {
      parsed = new URL(String(url ?? ""));
    } catch {
      return refused("bad_url");
    }
    if (parsed.protocol !== "https:" || parsed.username || parsed.password) return refused("bad_url");
    if (!headers || typeof headers !== "object" || Array.isArray(headers)) return refused("bad_headers");
    let names;
    try {
      names = headerNamesOf(Object.keys(headers));
    } catch (e) {
      return refused(e.code ?? "bad_headers", e.message);
    }
    if (!names.length) return refused("bad_headers", "no header to set");
    for (const n of names) {
      const v = headers[n];
      if (typeof v !== "string" || !v || v.length > MAX_HEADER_VALUE || /[\r\n\0]/.test(v)) {
        return refused("bad_header_value", `${n} must be one line of at most ${MAX_HEADER_VALUE} characters`);
      }
    }
    const values = Object.fromEntries(names.map((n) => [n, headers[n]]));
    this.#store.put(uid, KEY(name), { url: parsed.href, headers: values, set_at: Math.floor(this.#now() / 1000) });
    this.#log(`desk secret: uid ${uid} ${name}: set ${names.join(", ")} for ${parsed.origin}`);
    return { ok: true, server: name, url: parsed.href, headers: names };
  }

  remove(uid, server) {
    const name = String(server ?? "");
    if (!SERVER_NAME_RE.test(name)) return refused("bad_name");
    const had = this.#store.remove(uid, KEY(name));
    if (had) this.#log(`desk secret: uid ${uid} ${name}: removed`);
    return { ok: true, server: name, had };
  }

  /** What uid holds: [{ server, url, headers: names, set_at }]. Never a value. */
  status(uid) {
    return this.#store
      .keys(uid)
      .filter((k) => k.startsWith("desk:"))
      .map((k) => {
        const row = this.#store.get(uid, k);
        return { server: k.slice(5), url: row?.url ?? null, headers: Object.keys(row?.headers ?? {}), set_at: row?.set_at ?? null };
      });
  }

  /** One request's values for the gateway: { ok, headers } or { ok: false, reason }. */
  async headersFor({ server, url, lease_id, uid, session = null } = {}) {
    const name = String(server ?? "");
    const refuse = (reason) => {
      this.#log(`desk secret: uid ${Number.isInteger(uid) ? uid : "?"} ${name || "?"}: refused, ${reason}`);
      return refused(reason);
    };
    if (!SERVER_NAME_RE.test(name)) return refuse("bad_name");
    if (!Number.isInteger(uid) || uid < 0) return refuse("no_uid");
    if (!this.#broker) return refuse("no_broker");
    const checked = await this.#broker({ op: "person.check", lease_id: String(lease_id ?? ""), server: name, session });
    if (!checked?.ok) return refuse(checked?.error || "broker_refused");
    if (checked.uid !== uid) return refuse("uid_mismatch");
    const row = this.#store.get(uid, KEY(name));
    if (!row) return refuse("secret_missing");
    if (!sameUrl(url, row.url)) return refuse("url_mismatch");
    return { ok: true, headers: { ...row.headers } };
  }
}
