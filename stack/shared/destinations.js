// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A catalog row's `destinations`: which arguments of its outside tools say
// where a call sends something (a payee, a recipient, a URL, a channel), and
// what may fill them. A row's `tools` decide which tools a turn may call; this
// decides whom those calls may reach. A destination must come from the user's
// own words, from a value the catalog pins, or from a field of a result that
// one of the row's own-record tools returned this turn (the account's own
// payees, the workspace's own members). Anything else is held for approval:
// page content can name a tool the row grants, but not a destination it chose.
//
//   "destinations": {
//     "args":        { "<server>__<tool>": ["<argument>", ...] },
//     "own_records": { "<server>__<tool>": ["<field>" | "*", ...] },
//     "pinned":      ["<value>", ...]
//   }
//
// A field "*" takes every scalar item of a list result (a list of channels).
// An e-mail address or URL in a sending call's other arguments (a link in a
// message body) is a destination too, unless GAS_EMBEDDED_DESTINATIONS=off.

import { isAlias, isMap, isScalar, isSeq, parseDocument, visit } from "yaml";

const TOOL = /^[a-z][a-z0-9-]{0,31}__[A-Za-z0-9_-]{1,62}$/;
const NAME = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const VALUE_MAX = 256;
const PINNED_MAX = 256;

function toolMap(raw, what, fieldOk) {
  if (raw === undefined) return {};
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error(`destinations.${what} must map <server>__<tool> to a list`);
  const out = {};
  for (const [tool, names] of Object.entries(raw)) {
    if (!TOOL.test(tool)) throw new Error(`destinations.${what}: ${JSON.stringify(tool)} is not <server>__<tool>`);
    if (!Array.isArray(names) || names.length === 0 || !names.every(fieldOk)) {
      throw new Error(`destinations.${what}.${tool} must be a non-empty list of names`);
    }
    out[tool] = [...new Set(names)].sort();
  }
  return out;
}

/** A row's `destinations`, normalized; null when the row has none. Throws on any other shape. */
export function normalizeDestinations(raw) {
  if (raw === undefined) return null;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("destinations must be an object");
  const unknown = Object.keys(raw).find((k) => !["args", "own_records", "pinned"].includes(k));
  if (unknown) throw new Error(`destinations: ${unknown} is not a destinations field`);
  const pinned = raw.pinned === undefined ? [] : raw.pinned;
  if (!Array.isArray(pinned) || pinned.length > PINNED_MAX || !pinned.every((v) => typeof v === "string" && v.trim() && v.length <= VALUE_MAX)) {
    throw new Error("destinations.pinned must be a list of strings");
  }
  return {
    args: toolMap(raw.args, "args", (n) => typeof n === "string" && NAME.test(n)),
    own_records: toolMap(raw.own_records, "own_records", (n) => n === "*" || (typeof n === "string" && NAME.test(n))),
    pinned: [...new Set(pinned.map((v) => v.trim()))].sort(),
  };
}

/** A scalar or a flat list of scalars. Never silently drop an invalid member. */
export function destinationValues(v) {
  const list = Array.isArray(v) ? v : [v];
  if (!list.every((x) => (typeof x === "string" || Number.isFinite(x)) && destinationKey(x))) return null;
  return list.map((x) => String(x).trim());
}

// Compare like with like. Only the scheme and DNS name of a URL fold
// case; never normalize away a subdomain, port, path, query or fragment.
// A www. link is shorthand for HTTPS on that very host.
export function destinationKey(value) {
  const s = String(value ?? "").trim();
  if (!s) return "";
  const shorthand = /^www\./i.test(s) && !s.split(/[/?#]/, 1)[0].includes("@");
  // If the whole link is also a mailbox, folding the host could change
  // the mailbox name, and folding the mail domain could change the URL.
  if (shorthand && WHOLE_EMAIL.test(s)) return `exact:${s}`;
  const url = /^([a-z][a-z0-9+.-]*:\/\/)([^\s/?#]+)([/?#]\S*)?$/i.exec(shorthand ? `https://${s}` : s);
  if (url) {
    const [, scheme, authority, rest = "/"] = url;
    const host = authority.lastIndexOf("@") + 1;
    const server = authority.slice(host);
    if (!/^(?:[\p{L}\p{N}.-]+|\[[0-9a-f:.]+\])(?::[0-9]+)?$/iu.test(server)) return `url:${s}`;
    return `url:${scheme.toLowerCase()}${authority.slice(0, host)}${server.toLowerCase()}${rest}`;
  }
  const mailbox = /^([^@\s]+)@([\p{L}\p{N}.-]+)$/u.exec(s);
  if (mailbox) return `mail:${mailbox[1]}@${mailbox[2].toLowerCase()}`;
  if (/^[\p{L}\p{N}.-]+\.[\p{L}\p{N}-]+$/u.test(s)) return `host:${s.toLowerCase()}`;
  // Keep the established case-insensitive lookup for simple account and
  // channel identifiers. Do not fold an unrecognized compound address.
  return `id:${/^[\p{L}\p{N}_-]+$/u.test(s) ? s.toLowerCase() : s}`;
}

function wordKeys(words) {
  const result = new Set();
  for (const token of String(words ?? "").match(/[^\s"<>`]+/gu) ?? []) {
    // A token containing a URL is indivisible: commas, parentheses and
    // sentence punctuation may themselves be part of its path or query.
    if (/:\/\/|www\./i.test(token)) {
      result.add(destinationKey(token));
      continue;
    }
    for (const part of token.split(/[,;]/)) {
      const value = part.replace(/^[([{]+/, "").replace(/[)\]}!?:.]+$/, "");
      if (value) result.add(destinationKey(value));
    }
  }
  return result;
}

/** Never use a suffix of a different mailbox, host or identifier. */
export function inOwnWords(value, words) {
  return wordKeys(words).has(destinationKey(value));
}

/** The destination arguments `row` names for the offered tool: [] when none. */
export function destinationArgs(row, offered) {
  let d;
  try {
    d = normalizeDestinations(row?.destinations);
  } catch {
    return [];
  }
  return d?.args?.[offered] ?? [];
}

/** GAS_EMBEDDED_DESTINATIONS: on unless set to "off". */
export function embeddedDestinationsOn(env = {}) {
  return String(env.GAS_EMBEDDED_DESTINATIONS ?? "").trim().toLowerCase() !== "off";
}

// Every string in an argument's value, lists and objects included, at any
// depth: a string left out would be an address no one checked.
function argStrings(v) {
  const out = [];
  const stack = [v];
  const seen = new Set();
  while (stack.length) {
    const x = stack.pop();
    if (typeof x === "string") out.push(x);
    else if (x && typeof x === "object" && !seen.has(x)) {
      seen.add(x);
      for (const child of Object.values(x)) stack.push(child);
    }
  }
  return out;
}

/**
 * Whether a call of `offered` with `args` on `row` reaches only destinations it
 * may: each value of each destination argument is in `ownWords`, pinned by the
 * row, or among `owned` (destinationKey values the row's own-record tools
 * returned this turn), or among `approved` (destinationKey values a person
 * approved, when held, earlier this turn). With `embedded` (the default), a
 * call that has destination arguments is also held for an e-mail address or
 * URL in any of its other arguments (a message body, a page's content) that
 * none of those allow: a link in a message is a destination the message sends
 * its reader to. `held` is a preview only. `required` contains the whole
 * set to review, without clipping; invalid input cannot be approved.
 */
export function destinationCheck({ row, offered, args, ownWords, owned, approved, embedded = true }) {
  let d;
  try {
    d = normalizeDestinations(row?.destinations);
  } catch {
    return { ok: false, invalid: true, held: { arg: null, value: null, reason: "destinations_unreadable" } };
  }
  const names = d?.args?.[offered] ?? [];
  const pinned = new Set((d?.pinned ?? []).map(destinationKey));
  const seen = new Set([...wordKeys(ownWords), ...(owned ?? []), ...(approved ?? [])]);
  const allowed = new Set();
  const required = [];
  for (const arg of names) {
    if (!Object.hasOwn(args ?? {}, arg)) continue; // Optional (e.g. cc).
    const values = destinationValues(args[arg]);
    if (!values) return { ok: false, invalid: true, held: { arg, value: null, reason: "invalid_destination" } };
    for (const value of values) {
      const key = destinationKey(value);
      if (pinned.has(key) || seen.has(key)) {
        allowed.add(key);
        continue;
      }
      required.push({ arg, value, reason: "destination_not_from_user" });
    }
  }
  if (embedded && names.length) {
    for (const [arg, v] of Object.entries(args ?? {})) {
      if (names.includes(arg)) continue;
      for (const s of argStrings(v)) {
        for (const value of addressValues(s)) {
          const key = destinationKey(value);
          if (allowed.has(key) || pinned.has(key) || seen.has(key)) continue;
          required.push({ arg, value, reason: "embedded_destination_not_from_user" });
        }
      }
    }
  }
  if (!required.length) return { ok: true, held: null };
  return { ok: false, required, held: { ...required[0], value: required[0].value.slice(0, VALUE_MAX) } };
}

const EMAIL = /(?<![\p{L}\p{N}.!#$%&'*+/=?^_`{|}~-])[\p{L}\p{N}.!#$%&'*+/=?^_`{|}~-]+@[\p{L}\p{N}-]+(?:\.[\p{L}\p{N}-]+)+/gu;
const WHOLE_EMAIL = new RegExp(`^${EMAIL.source}$`, "u");
const URL_LIKE = /\b(?:https?:\/\/|www\.)[^\s"<>`]+/gi;

/** Keep the actual spelling for review. An ambiguous tail is safer held
 *  whole than authorized by an exception for a shorter URL. */
export function addressValues(text) {
  const body = String(text ?? "");
  const out = new Set();
  for (const m of body.matchAll(EMAIL)) out.add(m[0]);
  for (const m of body.matchAll(URL_LIKE)) out.add(m[0]);
  return [...out];
}

/**
 * The destinationKey values a result of `offered` holds in the fields `row`
 * declares as own records. Accept one record or a list in block YAML or
 * JSON. Look at direct fields only; "*" names direct scalar list items.
 */
export function ownRecordValues(row, offered, text) {
  let d;
  try {
    d = normalizeDestinations(row?.destinations);
  } catch {
    return [];
  }
  const fields = d?.own_records?.[offered];
  if (!fields?.length) return [];
  if (typeof text !== "string") return [];
  let root;
  try {
    // Don't reinterpret malformed JSON as permissive YAML. Use the YAML
    // syntax tree for both so duplicate keys are detected before conversion.
    if (/^\s*[[{]/.test(text)) JSON.parse(text);
    const doc = parseDocument(text, { strict: true, uniqueKeys: true, schema: "core" });
    if (doc.errors.length || doc.warnings.length) return [];
    visit(doc, (_, node) => {
      if (isAlias(node) || node?.anchor || node?.tag) throw new Error("indirect own record");
    });
    root = doc.contents;
  } catch {
    return [];
  }
  const out = new Set();
  const take = (node) => {
    if (!isScalar(node) || node.type === "BLOCK_LITERAL" || node.type === "BLOCK_FOLDED") return;
    const v = node.value;
    if (typeof v !== "string" && !(Number.isSafeInteger(v) && node.source === String(v))) return;
    if (String(v).length <= VALUE_MAX && destinationKey(v)) out.add(destinationKey(v));
  };
  for (const item of isSeq(root) ? root.items : [root]) {
    if (isMap(item)) {
      for (const field of fields) if (field !== "*") take(item.get(field, true));
    } else if (isSeq(root) && fields.includes("*")) take(item);
  }
  return [...out];
}
