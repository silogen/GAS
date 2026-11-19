// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// PEP 508 environment markers, evaluated for the session sandbox's
// interpreter (its facts come from a probe run in the sandbox), not for the
// host's. A marker that does not parse is refused, never guessed.

import { parseSpecifiers, parseVersion, satisfies } from "./pep440.js";
import { normalizeName } from "./requirements.js";

const VARIABLES = new Set([
  "python_version",
  "python_full_version",
  "os_name",
  "sys_platform",
  "platform_release",
  "platform_system",
  "platform_version",
  "platform_machine",
  "platform_python_implementation",
  "implementation_name",
  "implementation_version",
  "extra",
]);
const ALIASES = {
  "os.name": "os_name",
  "sys.platform": "sys_platform",
  "platform.version": "platform_version",
  "platform.machine": "platform_machine",
  "platform.python_implementation": "platform_python_implementation",
  python_implementation: "platform_python_implementation",
};
const TOKEN_RE = /\s*(?:(\(|\))|(===|==|!=|<=|>=|~=|<|>)|('[^']*'|"[^"]*")|(not\s+in\b|in\b|and\b|or\b)|([A-Za-z_][A-Za-z0-9_.]*))/y;

/** The marker environment of a CPython on Linux, from the sandbox's facts. */
export function guestEnvironment({ version, machine, release = "", platformVersion = "" }) {
  const [major, minor, micro = 0] = version;
  return {
    python_version: `${major}.${minor}`,
    python_full_version: `${major}.${minor}.${micro}`,
    os_name: "posix",
    sys_platform: "linux",
    platform_system: "Linux",
    platform_machine: machine,
    platform_release: release,
    platform_version: platformVersion,
    platform_python_implementation: "CPython",
    implementation_name: "cpython",
    implementation_version: `${major}.${minor}.${micro}`,
  };
}

function tokenize(text) {
  const tokens = [];
  let at = 0;
  while (at < text.length && text.slice(at).trim()) {
    TOKEN_RE.lastIndex = at;
    const m = TOKEN_RE.exec(text);
    if (!m) throw new Error(`cannot read the marker at "${text.slice(at).trim()}"`);
    at = TOKEN_RE.lastIndex;
    if (m[1]) tokens.push({ t: m[1] });
    else if (m[2]) tokens.push({ t: "op", v: m[2] });
    else if (m[3]) tokens.push({ t: "str", v: m[3].slice(1, -1) });
    else if (m[4]) {
      const word = m[4].replace(/\s+/, " ");
      tokens.push(word === "in" || word === "not in" ? { t: "op", v: word } : { t: word });
    } else tokens.push({ t: "var", v: m[5] });
  }
  return tokens;
}

function parse(tokens, text) {
  let at = 0;
  const peek = () => tokens[at];
  const take = (t) => {
    const tok = tokens[at];
    if (!tok || (t && tok.t !== t)) throw new Error(`not a marker: ${text}`);
    at += 1;
    return tok;
  };
  const value = () => {
    const tok = take();
    if (tok.t === "str") return { str: tok.v };
    if (tok.t !== "var") throw new Error(`not a marker: ${text}`);
    const name = ALIASES[tok.v] ?? tok.v;
    if (!VARIABLES.has(name)) throw new Error(`unknown marker variable ${tok.v}`);
    return { variable: name };
  };
  const atom = () => {
    if (peek()?.t === "(") {
      take("(");
      const node = or();
      take(")");
      return node;
    }
    const left = value();
    const op = take("op").v;
    return { cmp: [left, op, value()] };
  };
  const and = () => {
    let node = atom();
    while (peek()?.t === "and") {
      take();
      node = { and: [node, atom()] };
    }
    return node;
  };
  const or = () => {
    let node = and();
    while (peek()?.t === "or") {
      take();
      node = { or: [node, and()] };
    }
    return node;
  };
  const node = or();
  if (at !== tokens.length) throw new Error(`not a marker: ${text}`);
  return node;
}

/** Whether `marker` holds in `env`, with the requested `extras`. "" holds. */
export function evaluateMarker(marker, env, { extras = [] } = {}) {
  const text = String(marker ?? "").trim();
  if (!text) return true;
  const wanted = new Set(extras.map(normalizeName));
  const valueOf = (side) => {
    if ("str" in side) return side.str;
    const v = env[side.variable];
    if (v == null) throw new Error(`the sandbox's ${side.variable} is not known`);
    return String(v);
  };
  const evaluate = (node) => {
    if (node.or) return evaluate(node.or[0]) || evaluate(node.or[1]);
    if (node.and) return evaluate(node.and[0]) && evaluate(node.and[1]);
    const [left, op, right] = node.cmp;
    if (left.variable === "extra" || right.variable === "extra") {
      const other = left.variable === "extra" ? right : left;
      if (!("str" in other) || (op !== "==" && op !== "!=")) throw new Error(`extra only compares with == or != to a name: ${text}`);
      return wanted.has(normalizeName(other.str)) === (op === "==");
    }
    const [l, r] = [valueOf(left), valueOf(right)];
    if (op === "in") return r.includes(l);
    if (op === "not in") return !r.includes(l);
    const v = parseVersion(l);
    let specs = null;
    try {
      specs = v ? parseSpecifiers(`${op}${r}`) : null;
    } catch {
      specs = null;
    }
    if (specs) return satisfies(v, specs, { prereleases: true });
    switch (op) {
      case "==":
      case "===":
        return l === r;
      case "!=":
        return l !== r;
      case "<":
        return l < r;
      case "<=":
        return l <= r;
      case ">":
        return l > r;
      case ">=":
        return l >= r;
      default:
        throw new Error(`${op} needs versions on both sides: ${text}`);
    }
  };
  return evaluate(parse(tokenize(text), text));
}
