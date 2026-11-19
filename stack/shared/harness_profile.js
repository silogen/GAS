// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What GAS needs to know about a harness to govern it, as data in a closed
// shape: the model APIs it speaks (wires), how it names a tool of the
// gateway's MCP server, which tools are its own bookkeeping, what it writes
// into a user's message that is not the user's ask, and how it asks for a
// compaction summary. A harness these fields cannot describe needs a new
// wire, not a profile that carries code: an unknown field refuses the start.
//
// The operator names the harness (GAS_HARNESS, as for its agent id); what the
// harness says about itself picks nothing. A wrong profile can only keep the
// gateway's own tools from the model, never admit another's: the gateway's
// tools are matched against the names its /mcp lists.

import { DEFAULT_HARNESS } from "./work_conversation.js";

export const WIRES = Object.freeze(["anthropic-messages", "openai-chat", "openai-responses"]);

const FIELDS = ["id", "wires", "toolNames", "bookkeeping", "injected", "compactionMarker"];
const ID = /^[a-z][a-z0-9-]{0,63}$/;
const TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const LITERAL = /^[A-Za-z0-9_-]*$/;

const fail = (id, why) => {
  throw new Error(`harness profile ${id || "(no id)"}: ${why}`);
};
const once = (s, part) => s.split(part).length === 2;

// A tool name form: a string with {server} and then {tool}, each once, and
// otherwise only characters a tool name may hold; or, for the Responses API,
// { namespace: "...{server}...", name: "{tool}" }.
function checkForm(id, form, wires) {
  if (typeof form === "string") {
    if (!once(form, "{server}") || !once(form, "{tool}") || form.indexOf("{server}") > form.indexOf("{tool}")) {
      fail(id, `tool name form ${JSON.stringify(form)} must hold {server} and then {tool}, each once`);
    }
    if (!form.replace("{server}", "").replace("{tool}", "").match(LITERAL)) fail(id, `tool name form ${JSON.stringify(form)} holds a character no tool name may`);
    return form;
  }
  if (form && typeof form === "object" && !Array.isArray(form)) {
    const keys = Object.keys(form).sort().join(",");
    if (keys !== "name,namespace") fail(id, `a namespaced tool name form has namespace and name, nothing else (got ${keys})`);
    if (!wires.includes("openai-responses")) fail(id, "a namespaced tool name form needs the openai-responses wire");
    const ns = String(form.namespace);
    if (!once(ns, "{server}") || ns.includes("{tool}") || !ns.replace("{server}", "").match(LITERAL)) {
      fail(id, `namespace ${JSON.stringify(ns)} must hold {server} once, and otherwise only characters a tool name may`);
    }
    if (form.name !== "{tool}") fail(id, 'a namespaced tool name form names the tool as "{tool}"');
    return Object.freeze({ namespace: ns, name: "{tool}" });
  }
  return fail(id, `tool name form ${JSON.stringify(form)} is neither a string nor { namespace, name }`);
}

/** A profile, checked and frozen. Every field is required and no other is
 *  taken. */
export function defineProfile(row) {
  if (!row || typeof row !== "object" || Array.isArray(row)) fail(null, "not an object");
  const id = typeof row.id === "string" ? row.id : null;
  const unknown = Object.keys(row).filter((k) => !FIELDS.includes(k));
  if (unknown.length) fail(id, `unknown field ${unknown.join(", ")}: a harness these fields cannot describe needs a wire, not a profile`);
  const missing = FIELDS.filter((k) => !Object.hasOwn(row, k));
  if (missing.length) fail(id, `missing ${missing.join(", ")}`);
  if (!id || !ID.test(id)) fail(id, "id must be lower-case letters, digits and hyphens");
  const list = (k) => (Array.isArray(row[k]) ? row[k] : fail(id, `${k} must be a list`));
  const wires = list("wires");
  if (!wires.length || wires.some((w) => !WIRES.includes(w)) || new Set(wires).size !== wires.length) {
    fail(id, `wires must name one or more of ${WIRES.join(", ")}, each once`);
  }
  const toolNames = list("toolNames");
  if (!toolNames.length) fail(id, "toolNames must give at least one form");
  const bookkeeping = list("bookkeeping");
  if (bookkeeping.some((n) => typeof n !== "string" || !TOOL_NAME.test(n)) || new Set(bookkeeping).size !== bookkeeping.length) {
    fail(id, "bookkeeping must list tool names, each once");
  }
  for (const source of list("injected")) {
    let re;
    try {
      re = new RegExp(source);
    } catch (e) {
      fail(id, `injected pattern ${JSON.stringify(source)} does not compile: ${e.message}`);
    }
    if (typeof source !== "string" || re.test("")) fail(id, `injected pattern ${JSON.stringify(source)} must be a string that matches some text, not none`);
  }
  const marker = row.compactionMarker;
  if (marker !== null && (typeof marker !== "string" || !marker.trim())) fail(id, "compactionMarker must be text or null");
  return Object.freeze({
    id,
    wires: Object.freeze([...wires]),
    toolNames: Object.freeze(toolNames.map((f) => checkForm(id, f, wires))),
    bookkeeping: Object.freeze([...bookkeeping]),
    injected: Object.freeze([...row.injected]),
    compactionMarker: marker,
  });
}

// Each profile is written from its harness's captures (stack/harness/captures,
// scripts/capture_harness.mjs), and held to them by the conformance test.
export const HARNESS_PROFILES = Object.freeze(
  Object.fromEntries(
    [
      defineProfile({
        id: "claude-code",
        wires: ["anthropic-messages"],
        toolNames: ["mcp__{server}__{tool}"],
        // TodoWrite up to 2.1.121; the Task tools from 2.1.317 (HARNESS_BOOKKEEPING_TOOLS).
        bookkeeping: ["TodoWrite", "TaskCreate", "TaskGet", "TaskList", "TaskUpdate", "AskUserQuestion", "EnterPlanMode", "ExitPlanMode"],
        injected: [],
        // The start of Claude Code's instruction when it asks the model to
        // summarize the conversation for a compaction (2.1.121).
        compactionMarker: "CRITICAL: Respond with TEXT ONLY. Do NOT call any",
      }),
      // OpenCode 1.19.5 on its Anthropic provider.
      defineProfile({
        id: "opencode",
        wires: ["anthropic-messages"],
        toolNames: ["{server}_{tool}"],
        bookkeeping: ["todowrite"],
        injected: [],
        compactionMarker: null,
      }),
      // Copilot CLI 1.0.110 on its own provider (COPILOT_PROVIDER_*): flat
      // names on every wire, Responses included.
      defineProfile({
        id: "copilot-cli",
        wires: ["openai-chat", "openai-responses", "anthropic-messages"],
        toolNames: ["{server}-{tool}"],
        bookkeeping: [],
        injected: [],
        compactionMarker: null,
      }),
      // Codex 0.166.0: the server's tools in one Responses namespace, or
      // flat where its provider takes no namespaces (namespace_tools = false).
      defineProfile({
        id: "codex",
        wires: ["openai-responses"],
        toolNames: [{ namespace: "mcp__{server}", name: "{tool}" }, "mcp__{server}__{tool}"],
        bookkeeping: ["request_user_input"],
        injected: [],
        compactionMarker: null,
      }),
    ].map((p) => [p.id, p]),
  ),
);

/** True when every MCP tool the harness names carries a fixed prefix
 *  (mcp__), so another server's can be told from a built-in by name, which
 *  GAS_UNGOVERNED_TOOLS=strip needs. */
export function namesMcpByPrefix(profile) {
  const prefixOf = (f) => (typeof f === "string" ? f : f.namespace).split("{server}")[0];
  return profile.toolNames.every((f) => prefixOf(f) !== "");
}

/** The profile GAS_HARNESS names (claude-code unless set). One GAS has no
 *  profile for refuses the start. */
export function harnessProfile(env = {}) {
  const id = String(env.GAS_HARNESS ?? "").trim() || DEFAULT_HARNESS;
  if (!Object.hasOwn(HARNESS_PROFILES, id)) {
    throw new Error(`GAS_HARNESS=${id}: GAS has no profile for this harness (it has ${Object.keys(HARNESS_PROFILES).join(", ")})`);
  }
  return HARNESS_PROFILES[id];
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const key = (namespace, name) => `${namespace ?? ""}\u0000${name}`;

function compileForm(form, server) {
  if (typeof form === "string") {
    const [before, after] = form.split("{tool}");
    const head = before.split("{server}").join(server);
    const prefix = before.slice(0, before.indexOf("{server}"));
    const re = new RegExp(`^${escape(head)}(.*)${escape(after)}$`);
    return {
      spell: (tool) => ({ namespace: null, name: `${head}${tool}${after}` }),
      match: (name, namespace) => (namespace === null ? (re.exec(name)?.[1] ?? null) : null),
      mcpLike: (name, namespace) => namespace === null && prefix !== "" && name.startsWith(prefix),
    };
  }
  const namespace = form.namespace.split("{server}").join(server);
  const prefix = form.namespace.slice(0, form.namespace.indexOf("{server}"));
  return {
    spell: (tool) => ({ namespace, name: tool }),
    match: (name, ns) => (ns === namespace ? name : null),
    mcpLike: (_name, ns) => ns !== null && prefix !== "" && ns.startsWith(prefix),
  };
}

/**
 * How one harness names the gateway's tools, for one MCP server name.
 * `own` is the set of names the gateway's /mcp lists; without it, any name in
 * a form of the profile's is the gateway's (a proxy that serves no /mcp).
 *
 *   tool(name, namespace)    the gateway tool it names, as /mcp lists it, or null
 *   served(name, namespace)  the gateway's, or the harness's bookkeeping
 *   mcpLike(name, namespace) in the shape of some MCP server's tool
 *   names(tool)              every plain name the harness may give it
 *   spell(tool)              the name records give it
 */
export function toolNaming({ profile = HARNESS_PROFILES[DEFAULT_HARNESS], server = "axis", own = null } = {}) {
  const forms = profile.toolNames.map((f) => compileForm(f, server));
  const listed = own ? new Map() : null;
  if (listed) {
    for (const t of own) {
      for (const f of forms) {
        const s = f.spell(t);
        listed.set(key(s.namespace, s.name), t);
      }
    }
  }
  const norm = (name, namespace) => [String(name ?? ""), namespace == null ? null : String(namespace)];
  const tool = (name, namespace = null) => {
    const [n, ns] = norm(name, namespace);
    if (listed) return listed.get(key(ns, n)) ?? null;
    for (const f of forms) {
      const t = f.match(n, ns);
      if (t !== null) return t;
    }
    return null;
  };
  const names = (t) =>
    forms
      .map((f) => f.spell(t))
      .filter((s) => s.namespace === null)
      .map((s) => s.name);
  return Object.freeze({
    profile,
    server,
    tool,
    served: (name, namespace = null) => {
      const [n, ns] = norm(name, namespace);
      return (ns === null && profile.bookkeeping.includes(n)) || tool(n, ns) !== null;
    },
    mcpLike: (name, namespace = null) => {
      const [n, ns] = norm(name, namespace);
      return forms.some((f) => f.mcpLike(n, ns));
    },
    names,
    spell: (t) => {
      const plain = names(t);
      if (plain.length) return plain[0];
      const s = forms[0].spell(t);
      return `${s.namespace.replace(/_+$/, "")}__${s.name}`;
    },
  });
}

/** A naming as ingress's functions take it: a toolNaming, or an MCP server
 *  name (Claude Code's forms), with the gateway's tool list. */
export function namingOf(naming = "axis", own = null) {
  return naming && typeof naming === "object" ? naming : toolNaming({ server: naming ?? "axis", own });
}

/** The user's own words in a message: the text with what the harness wrote
 *  into it (the profile's injected patterns) taken out. */
export function userText(text, profile) {
  let out = String(text ?? "");
  for (const source of profile?.injected ?? []) out = out.replace(new RegExp(source, "g"), "");
  return profile?.injected?.length ? out.trim() : out;
}
