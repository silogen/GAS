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

// The comparable form of a destination: lower case, and a URL without its
// scheme, a leading www. and a trailing slash.
export function destinationKey(value) {
  let s = String(value ?? "").trim().toLowerCase();
  s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").replace(/^www\./, "").replace(/\/+$/, "");
  return s;
}

const WORD = /[\p{L}\p{N}]/u;

/** Whether `value` appears in `words` as a whole token (not inside a longer word). */
export function inOwnWords(value, words) {
  const key = destinationKey(value);
  if (!key) return false;
  const text = String(words ?? "").toLowerCase();
  for (const form of new Set([key, String(value).trim().toLowerCase()])) {
    let at = text.indexOf(form);
    while (at !== -1) {
      const before = at > 0 ? text[at - 1] : "";
      const after = text[at + form.length] ?? "";
      if (!WORD.test(before) && !WORD.test(after)) return true;
      at = text.indexOf(form, at + 1);
    }
  }
  return false;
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
  const seen = new Set([...(owned ?? []), ...(approved ?? [])]);
  const allowed = new Set();
  const required = [];
  for (const arg of names) {
    if (!Object.hasOwn(args ?? {}, arg)) continue; // Optional (e.g. cc).
    const values = destinationValues(args[arg]);
    if (!values) return { ok: false, invalid: true, held: { arg, value: null, reason: "invalid_destination" } };
    for (const value of values) {
      const key = destinationKey(value);
      if (inOwnWords(value, ownWords) || pinned.has(key) || seen.has(key)) {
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
        for (const key of addressValues(s)) {
          if (allowed.has(key) || pinned.has(key) || seen.has(key) || inOwnWords(key, ownWords)) continue;
          required.push({ arg, value: key, reason: "embedded_destination_not_from_user" });
        }
      }
    }
  }
  if (!required.length) return { ok: true, held: null };
  return { ok: false, required, held: { ...required[0], value: required[0].value.slice(0, VALUE_MAX) } };
}

const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const URL_LIKE = /\b(?:https?:\/\/|www\.)[^\s"'<>()[\]{},]+/gi;
// Sentence punctuation and Markdown emphasis or code around a link ("**www.x.com**").
const URL_TAIL = /[.,;:!?*_~`|]+$/;

/** The destinationKey values of the e-mail addresses and URLs in `text`, however long. */
export function addressValues(text) {
  const body = String(text ?? "");
  const out = new Set();
  for (const m of body.matchAll(EMAIL)) out.add(destinationKey(m[0]));
  for (const m of body.matchAll(URL_LIKE)) out.add(destinationKey(m[0].replace(URL_TAIL, "")));
  out.delete("");
  return [...out];
}

/**
 * The destinationKey values a result of `offered` holds in the fields `row`
 * declares as own records. The result is text: key: value lines (YAML) or
 * "key": "value" pairs (JSON); "*" takes list items.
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
  const out = new Set();
  const body = String(text ?? "");
  const unquote = (s) => s.trim().replace(/^["']|["'],?$/g, "").replace(/["']$/, "").trim();
  for (const line of body.split(/\r?\n/)) {
    if (fields.includes("*")) {
      const item = /^\s*-\s+([^:#]+?)\s*$/.exec(line);
      if (item) out.add(destinationKey(unquote(item[1])));
    }
    for (const f of fields) {
      if (f === "*") continue;
      const m = new RegExp(`^\\s*(?:-\\s+)?["']?${f}["']?\\s*:\\s*(.+?)\\s*$`).exec(line);
      if (m && !/^[[{]/.test(m[1])) out.add(destinationKey(unquote(m[1])));
    }
  }
  out.delete("");
  return [...out].filter((v) => v.length <= VALUE_MAX);
}
