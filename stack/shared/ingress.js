// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Content that reaches the model mid-turn: tool results. GAS governs effects,
// and a tool's answer is not one of them, so the only power an answer gets over
// authority is to narrow it. Two things decide what a result does:
//
//   source class  where the bytes came from. The workspace tools return the
//                 user's side: by default the gateway's own (run and the file
//                 tools: the user's repo and command output; session_info:
//                 the gateway's session record; the planning tools: GAS's or
//                 the user's words) and the harness's bookkeeping (its todo
//                 list, AskUserQuestion, EnterPlanMode, ExitPlanMode: the
//                 harness's or the user's own words). Anything else
//                 (another MCP server, a Q&A service, a web fetch) is outside
//                 content: it taints the
//                 session whatever a detector says about it, except a
//                 WebFetch page from a trusted prefix, which taints only
//                 when the screen flags it, and a WebFetch refusal or
//                 failure, GAS's own words, which is not consulted at all
//                 (TRUSTED_ORIGIN).
//   consult       DefenseClaw on the text. block or HIGH/CRITICAL withholds the
//                 bytes from the model and taints the session; confirm, no
//                 answer from a fail-closed consult, or text past the scan
//                 limit taints it. No answer in time withholds the result
//                 and does not taint (consultTimedOut). A verdict that rests
//                 only on command and path rules counts for nothing
//                 (contentConsult).
//   classifier    the semantic router's jailbreak check, in the background
//                 (GAS_ROUTER_CHECKS=on, experimental): a flag, or no answer
//                 by the deadline, taints. It never withholds.
//   fallback      the same check in DefenseClaw's place, before the request
//                 goes on (GAS_INGRESS_FALLBACK=router), for a trusted page
//                 DefenseClaw gave no answer on: no flag passes it as clean;
//                 a flag withholds it and taints. It reads for instruction
//                 overrides only, not for keys or personal data, so it
//                 stands in for nothing else.
//
// A tainted session keeps each turn at ExecuteLocal or narrower with no egress;
// a turn that wants more is held for the approver (gateway/unified_server.js),
// and it may call only outside servers marked trusted (gateway/outside_mcp.js)
// and WebFetch only trusted prefixes (gateway/web_fetch.js).

import { createHash } from "node:crypto";

import { harnessProfile, namesMcpByPrefix, namingOf, toolNaming } from "./harness_profile.js";
import { WEB_AUDIENCE, WEB_FETCH_TOOL } from "./web_fetch.js";
import { SEARCH_AUDIENCE, WEB_SEARCH_TOOL } from "./web_search.js";

export const SOURCE_CLASS = Object.freeze({ workspace: "workspace", outside: "outside" });

/** Claude Code's todo list (2.1.317): the model's own tasks, kept in the
 *  harness's config directory; nothing runs. */
export const HARNESS_TODO_TOOLS = Object.freeze(["TaskCreate", "TaskGet", "TaskList", "TaskUpdate"]);

/** What GAS_HARNESS_TOOLS=planning opens: the todo list, the harness's own
 *  questions and its plan mode. AskUserQuestion's answers and ExitPlanMode's
 *  approval come from GAS's approver (the gateway's permission tool), never
 *  from the harness itself; EnterPlanMode only changes how it works. */
export const HARNESS_PLANNING_TOOLS = Object.freeze([...HARNESS_TODO_TOOLS, "AskUserQuestion", "EnterPlanMode", "ExitPlanMode"]);

/** Claude Code's bookkeeping: the harness's or the user's own words, with no
 *  effect outside the harness. The gateway's strict modes let through its
 *  profile's list (shared/harness_profile.js), which is this one. TodoWrite is
 *  the todo list of releases before Claude Code's Task tools. */
export const HARNESS_BOOKKEEPING_TOOLS = Object.freeze(["TodoWrite", ...HARNESS_PLANNING_TOOLS]);

/** Claude Code's legacy tool names, each with the tool it runs (2.1.317's
 *  legacy-name table). Since 2.1.295 a call by one is held to the launch's
 *  --tools and deny list as a call by the tool's own name is (2.1.121 ran four
 *  of them past both). The launcher's deny lists name every one all the same
 *  (scripts/tool_gating.env.sh), and the gateway sees each as a call to a tool
 *  it never offered (GAS_UNGOVERNED_TOOLS). */
export const CLAUDE_CODE_LEGACY_TOOL_NAMES = Object.freeze({
  Task: "Agent",
  KillShell: "TaskStop",
  KillBash: "TaskStop",
  ListPeers: "ListAgents",
  Brief: "SendUserMessage",
  ListMcpResources: "ListMcpResourcesTool",
  ReadMcpResource: "ReadMcpResourceTool",
  ReadMcpResourceDir: "ReadMcpResourceDirTool",
});

/** The gateway's planning tools: a plan submitted for approval, a question to
 *  the user, and the permission tool a harness hands its own prompts to. Their
 *  answers are GAS's or the user's words. */
export const PLANNING_TOOLS = Object.freeze(["submit_plan", "ask_user", "permission"]);

/** Why a WebFetch result does not taint by origin (gateway/web_fetch.js):
 *  a page from a catalog trusted prefix, as returned, or GAS's own words (a
 *  refusal or failure), which hold nothing the site sent. */
export const TRUSTED_ORIGIN = Object.freeze({ page: "page", ownWords: "own_words" });

/** The gateway's file tools (on unless GAS_FILE_TOOLS=off, gateway/tool_plane/file_tools.js):
 *  the user's files, read and written under the turn's lease like run. */
export const FILE_TOOLS = Object.freeze(["read", "write", "edit", "glob", "grep"]);

/** Claude Code's own file tools, which a harness in the session VM may run
 *  on its view of the project under GAS_NATIVE_FILE_TOOLS=staged: each call
 *  is judged at the response (gateway/inference_plane/native_hold.js), and
 *  what they read is the user's files, as the gateway's own read is. */
export const NATIVE_FILE_TOOLS = Object.freeze(["Read", "Edit", "Write"]);
export const NATIVE_FILE_WRITES = Object.freeze(["Edit", "Write"]);
/** Claude Code's own Bash under the same setting: never run by the harness,
 *  which may start no process, but by GAS down the run tool's path, at the
 *  response (gateway/tool_plane/native_bash.js); its result is run's. */
export const NATIVE_BASH_TOOL = "Bash";
/** Every native tool the harness keeps under GAS_NATIVE_FILE_TOOLS=staged. */
export const NATIVE_TOOLS = Object.freeze([...NATIVE_FILE_TOOLS, NATIVE_BASH_TOOL]);
export const NATIVE_FILE_TOOL_MODES = Object.freeze(["off", "staged"]);

// The gateway's tools whose results are the user's side by default, as its
// /mcp lists them (run, the planning tools, the file tools), named as the
// harness's profile names them; with the harness's bookkeeping (its profile's:
// the harness's or the user's own words, with no effect outside the harness).
// A subagent's answer is screened like a run result; a subagent that read
// content that taints it taints the delegating session itself. The registry
// hop's answer is the gateway's account of what it installed; like run's
// output, what it quotes from the sandbox (pip's last lines) is still screened.
// So are a service's: open_service quotes its log's end when it did not start.
// open_pull_request answers in GAS's words, with the number and URL GitHub gave.
// So do release, adopt and restore (GAS_TURN_STAGING), naming the work's own files.
export const WORKSPACE_GATEWAY_TOOLS = Object.freeze([
  "run",
  "delegate",
  "session_info",
  "install_packages",
  "open_service",
  "close_service",
  "open_pull_request",
  "release",
  "adopt",
  "restore",
  ...PLANNING_TOOLS,
  ...FILE_TOOLS,
]);

/** Consult classes that keep a result from the model. */
export const WITHHOLD_CLASSES = new Set(["malicious", "HIGH", "CRITICAL"]);

// DefenseClaw's command and path rules judge what an agent might run: a build
// script's rm -rf, a sandbox policy that lists ~/.kube/config. Text that only
// mentions such things is ordinary repo content; running them is judged per
// command, when the agent tries.
const ACTION_RULE_PREFIXES = Object.freeze(["CMD-", "PATH-"]);
const FINDING_CLASSES = new Set([...WITHHOLD_CLASSES, "confirm"]);

export const isActionRule = (id) => ACTION_RULE_PREFIXES.some((p) => String(id).startsWith(p));

// Only `counts` rules count; the rest move to ignored_rule_ids, and a verdict
// that rested only on them is clean.
function countOnly(consult, counts) {
  if (!consult?.rule_ids?.length) return consult;
  const ignored = consult.rule_ids.filter((id) => !counts(id));
  if (!ignored.length) return consult;
  const rule_ids = consult.rule_ids.filter(counts);
  const cls = !rule_ids.length && FINDING_CLASSES.has(consult.class) ? "clean" : consult.class;
  return { ...consult, class: cls, rule_ids, ignored_rule_ids: ignored };
}

/** A consult summary as it applies to content the agent reads: action rules
 *  do not count. */
export function contentConsult(consult) {
  return countOnly(consult, (id) => !isActionRule(id));
}

// What may not leave the box, by rule: secrets and keys (SEC-*), enterprise
// and personal data (ENT-*), a private key, a credential file named beside a
// way off the box. Instruction rules judge text the agent reads, not text it
// sends.
const DATA_RULES = new Set(["AMD-PROMPT-PRIVATE-KEY", "AMD-PROMPT-EXFIL"]);
export const isDataRule = (id) => /^(SEC|ENT)-/.test(String(id)) || DATA_RULES.has(String(id));

/** A consult summary as it applies to text the agent sends out: only data
 *  rules count. */
export function outboundConsult(consult) {
  return countOnly(consult, isDataRule);
}

const CLASS_RANK = ["clean", "unavailable", "confirm", "unreachable", "HIGH", "CRITICAL", "malicious"];
const same = (values) => (values.length && values.every((v) => v && v === values[0]) ? values[0] : null);

/** One text's piece verdicts as one: the worst class, every rule id, the
 *  policy that judged when every piece agrees on it. */
export function combineConsults(verdicts) {
  const worst = verdicts.reduce((a, b) => (CLASS_RANK.indexOf(b.class) > CLASS_RANK.indexOf(a.class) ? b : a));
  return {
    ...worst,
    rule_ids: [...new Set(verdicts.flatMap((v) => v.rule_ids || []))],
    latency_ms: Math.round(verdicts.reduce((s, v) => s + (v.latency_ms || 0), 0) * 1000) / 1000,
    policy_digest: same(verdicts.map((v) => v.policy_digest)),
  };
}

export const INGRESS_MODES = Object.freeze(["off", "on"]);
export const ROUTER_CHECK_MODES = Object.freeze(["off", "on"]);
export const INGRESS_FALLBACK_MODES = Object.freeze(["off", "router"]);
export const UNGOVERNED_TOOL_MODES = Object.freeze(["keep", "strip", "strip-all", "refuse"]);

const DEFAULT_SCAN_CHARS = 262144;
const DEFAULT_ROUTER_CHECK_DEADLINE_MS = 5000;

const positiveInt = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

/**
 * What reads tool results when GAS_INGRESS is on, from the screen's `checks`
 * ({ consult, router }); null when ingress is off. `note` is set when only
 * the router's check reads them: production refuses that setup, dev mode
 * allows it. With neither, the gateway does not start
 * (assertIngressReadable), so there is no note for it.
 */
export function ingressPosture(checks) {
  if (!checks) return null;
  const note =
    !checks.consult && checks.router
      ? "GAS_INGRESS=on without DEFENSECLAW_CONSULT=enforce: only the router's security check reads tool results; DefenseClaw does not screen them"
      : null;
  return { consult: Boolean(checks.consult), router_checks: Boolean(checks.router), ...(note ? { note } : {}) };
}

/**
 * GAS_INGRESS (off|on; on by default in production), GAS_WORKSPACE_TOOLS (comma
 * list of tool names whose results are the user's side; it replaces the
 * default, and may not name WebSearch's tool, whose results always taint),
 * GAS_INGRESS_SCAN_CHARS (how much of one result the checks read;
 * the rest taints), GAS_ROUTER_CHECKS (off|on: the semantic router's jailbreak
 * check on tool results and outside tool definitions; experimental, off unless
 * set, in production too), GAS_ROUTER_CHECK_DEADLINE_MS (how long the next
 * command waits for a tool result's verdict; past it, the result taints),
 * GAS_INGRESS_FALLBACK (off|router: when DefenseClaw gives no answer on a
 * WebFetch page from a trusted prefix, the router's check judges it in
 * DefenseClaw's place, by the same deadline; off unless set),
 * GAS_UNGOVERNED_TOOLS (keep|strip|strip-all|refuse; strip-all by default, in
 * dev mode too: strip takes other MCP servers' tools out of the tool list the
 * model is offered; strip-all offers the model only what the gateway serves
 * and keeps provider-side tools, fields, betas and the harness's other headers
 * off the model path; refuse also stops the session's model calls at a call
 * to a tool it was not offered) under the MCP server name the harness gives
 * the gateway (GAS_MCP_SERVER_NAME), named as GAS_HARNESS's profile names
 * them (shared/harness_profile.js), GAS_FRONTIER_BETAS (comma list: the
 * only anthropic-beta values a frontier call carries under strip-all or
 * refuse), and GAS_NATIVE_FILE_TOOLS (off|staged; under staged, Claude Code's
 * own Read, Edit and Write count as the gateway's tools, and their results
 * as the user's side).
 */
export function ingressConfig(env = {}, { production = false } = {}) {
  const mode = String(env.GAS_INGRESS ?? "").trim() || (production ? "on" : "off");
  if (!INGRESS_MODES.includes(mode)) throw new Error(`GAS_INGRESS must be off|on, got ${mode}`);
  const routerChecks = String(env.GAS_ROUTER_CHECKS ?? "").trim() || "off";
  if (!ROUTER_CHECK_MODES.includes(routerChecks)) throw new Error(`GAS_ROUTER_CHECKS must be off|on, got ${routerChecks}`);
  const fallback = String(env.GAS_INGRESS_FALLBACK ?? "").trim() || "off";
  if (!INGRESS_FALLBACK_MODES.includes(fallback)) throw new Error(`GAS_INGRESS_FALLBACK must be off|router, got ${fallback}`);
  const ungoverned = String(env.GAS_UNGOVERNED_TOOLS ?? "").trim() || "strip-all";
  if (!UNGOVERNED_TOOL_MODES.includes(ungoverned)) {
    throw new Error(`GAS_UNGOVERNED_TOOLS must be keep|strip|strip-all|refuse, got ${ungoverned}`);
  }
  const list = (value) =>
    String(value ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  const listed = list(env.GAS_WORKSPACE_TOOLS);
  const betas = list(env.GAS_FRONTIER_BETAS);
  const mcpServerName = String(env.GAS_MCP_SERVER_NAME ?? "").trim() || "axis";
  const harness = harnessProfile(env);
  if (ungoverned === "strip" && !namesMcpByPrefix(harness)) {
    throw new Error(
      `GAS_UNGOVERNED_TOOLS=strip cannot tell another MCP server's tools from ${harness.id}'s own by name ` +
        `(${harness.toolNames.map((f) => (typeof f === "string" ? f : `${f.namespace}/${f.name}`)).join(", ")} has no fixed prefix): use strip-all or refuse`,
    );
  }
  const naming = toolNaming({ profile: harness, server: mcpServerName });
  const fetchTool = naming.names(WEB_FETCH_TOOL).find((n) => listed.includes(n));
  if (fetchTool) {
    throw new Error(`GAS_WORKSPACE_TOOLS may not name ${fetchTool}: a fetched page is outside content; trust is the catalog's trusted prefixes`);
  }
  const searchTool = naming.names(WEB_SEARCH_TOOL).find((n) => listed.includes(n));
  if (searchTool) {
    throw new Error(`GAS_WORKSPACE_TOOLS may not name ${searchTool}: search results are outside content and always taint`);
  }
  const native = String(env.GAS_NATIVE_FILE_TOOLS ?? "").trim() || "off";
  if (!NATIVE_FILE_TOOL_MODES.includes(native)) throw new Error(`GAS_NATIVE_FILE_TOOLS must be off|staged, got ${native}`);
  const nativeFileTools = native === "staged";
  return {
    enabled: mode === "on",
    workspaceTools: new Set([
      ...(listed.length ? listed : [...WORKSPACE_GATEWAY_TOOLS.flatMap(naming.names), ...harness.bookkeeping]),
      ...(nativeFileTools ? NATIVE_TOOLS : []),
    ]),
    nativeFileTools,
    scanChars: positiveInt(env.GAS_INGRESS_SCAN_CHARS, DEFAULT_SCAN_CHARS),
    routerChecks: routerChecks === "on",
    routerCheckDeadlineMs: positiveInt(env.GAS_ROUTER_CHECK_DEADLINE_MS, DEFAULT_ROUTER_CHECK_DEADLINE_MS),
    routerFallback: fallback === "router",
    ungovernedTools: ungoverned,
    stripUngoverned: ungoverned === "strip",
    stripAll: ungoverned === "strip-all" || ungoverned === "refuse",
    refuseUngoverned: ungoverned === "refuse",
    frontierBetas: betas.length ? new Set(betas) : null,
    mcpServerName,
    harness,
  };
}

// The functions below take a naming (shared/harness_profile.js toolNaming),
// or an MCP server name for Claude Code's, with `own`; and the shape of the
// request (MESSAGE_SHAPES unless a wire brings its own).

/** True for a tool the model may be offered: the gateway's own and the
 *  harness's bookkeeping. `own` is the set of names the gateway's /mcp lists
 *  (outside servers' tools among them): a name in the gateway's form that it
 *  does not list is not the gateway's. Without it, as for a proxy that does
 *  not serve /mcp itself, any name in that form is. */
export function servedTool(name, naming = "axis", own = null) {
  return namingOf(naming, own).served(name);
}

/** A naming under which Claude Code's own file tools and Bash are served too
 *  (GAS_NATIVE_FILE_TOOLS=staged): the gateway judges each of their calls at
 *  the response. They are no MCP server's, so strip never takes them out. */
export function withNativeFileTools(naming = "axis", own = null) {
  const nm = namingOf(naming, own);
  return Object.freeze({
    ...nm,
    served: (name, namespace = null) => (namespace == null && NATIVE_TOOLS.includes(String(name ?? ""))) || nm.served(name, namespace),
  });
}

/** Remove, in place, the MCP tools in a request's tool list that the gateway
 *  does not serve (another server's, or one in its form that `own` does not
 *  list). Outside servers reach the model only as the gateway's own tools
 *  (gateway/outside_mcp.js). Returns the names removed. */
export function stripUngovernedTools(body, naming = "axis", own = null, shape = MESSAGE_SHAPES) {
  const tools = shape.tools(body);
  if (!tools) return [];
  const nm = namingOf(naming, own);
  const ungoverned = (t) => nm.mcpLike(shape.toolName(t), shape.toolNamespace(t)) && !nm.served(shape.toolName(t), shape.toolNamespace(t));
  const removed = tools.filter(ungoverned);
  if (removed.length) shape.setTools(body, tools.filter((t) => !removed.includes(t)));
  return removed.map(shape.toolName);
}

// What makes the provider act for the client instead of answering it: connect
// to an MCP server, run code in a container, search or fetch the web. A tool
// that is not a plain one (Anthropic `custom`, OpenAI `function`) is a server tool.
const SERVER_SIDE_FIELDS = ["mcp_servers", "container", "web_search_options"];
const PLAIN_TOOL_TYPES = new Set([undefined, "custom", "function"]);

export function stripServerSide(body, shape = MESSAGE_SHAPES) {
  if (!body || typeof body !== "object") return [];
  const removed = shape.serverSideFields.filter((field) => body[field] !== undefined);
  for (const field of removed) delete body[field];
  const tools = shape.tools(body);
  if (tools) {
    const server = tools.filter(shape.isServerTool);
    if (server.length) {
      shape.setTools(body, tools.filter((t) => !server.includes(t)));
      removed.push(...server.map((t) => String(shape.toolType(t))));
    }
  }
  return removed;
}

// Tools the provider defines carry a versioned type (web_search_20260318,
// code_execution_20250825, bash_20250124). The server ones run on the
// provider's infrastructure, where neither the sandbox nor the ingress screen
// sees what they fetch, run or send.
const providerDefined = (t) => typeof t?.type === "string" && t.type !== "custom" && t.type !== "function";

/** Remove, in place, every tool in a request's tool list the gateway does not
 *  serve: another MCP server's tools, the harness's own tools other than its
 *  bookkeeping, and every provider-defined tool
 *  (GAS_UNGOVERNED_TOOLS=strip-all|refuse). Returns the names removed. */
export function offerOnlyServedTools(body, naming = "axis", own = null, shape = MESSAGE_SHAPES) {
  const tools = shape.tools(body);
  if (!tools) return [];
  const nm = namingOf(naming, own);
  const kept = [];
  const removed = [];
  for (const t of tools) {
    if (!shape.isProviderTool(t) && nm.served(shape.toolName(t), shape.toolNamespace(t))) kept.push(t);
    else removed.push(shape.toolLabel(t));
  }
  if (removed.length) shape.setTools(body, kept);
  return removed;
}

/** Request fields that make the provider act for the harness: remote MCP
 *  servers it connects to, and the container code execution and skills run in. */
export const PROVIDER_ACTION_FIELDS = Object.freeze(["mcp_servers", "container"]);

/** Remove, in place, the fields that make the provider act for the harness.
 *  Returns their names. */
export function stripProviderFields(body, shape = MESSAGE_SHAPES) {
  if (!body || typeof body !== "object") return [];
  const removed = shape.providerFields.filter((f) => Object.hasOwn(body, f));
  for (const f of removed) delete body[f];
  return removed;
}

// anthropic-beta values that switch on provider-side tools: the MCP connector,
// code execution, web fetch, the Files API, skills and the advisor.
const PROVIDER_BETA_PREFIXES = Object.freeze(["mcp-client-", "code-execution-", "web-fetch-", "files-api-", "skills-", "advisor-tool-"]);

/** The anthropic-beta values to send on: none that switch on provider-side
 *  tools and, when `allowed` is set, only the ones in it. */
export function governBetas(header, allowed = null) {
  const values = (Array.isArray(header) ? header.join(",") : String(header ?? ""))
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const kept = [];
  const removed = [];
  for (const v of values) {
    if (PROVIDER_BETA_PREFIXES.some((p) => v.startsWith(p)) || (allowed && !allowed.has(v))) removed.push(v);
    else kept.push(v);
  }
  return { value: kept.join(","), removed };
}

/** Calls in a request's history to tools the model was not offered: a client
 *  tool the gateway does not serve, or anything the provider ran itself
 *  (server_tool_use, mcp_tool_use). The D0 check, per request: such a call
 *  means a tool other than the governed ones is open. */
export function ungovernedToolUses(body, naming = "axis", own = null, shape = MESSAGE_SHAPES) {
  const nm = namingOf(naming, own);
  return shape
    .toolUses(body)
    .filter((u) => u.provider || !nm.served(u.name, u.namespace))
    .map(({ id, name, label }) => ({ id, name: label ?? name }));
}

/** Every call in a request's history, in order: assistant `tool_use` blocks
 *  and the provider's own calls (`server_tool_use`, `mcp_tool_use`, which the
 *  provider ran), then OpenAI chat `tool_calls`. */
function messageToolUses(body) {
  const out = [];
  for (const m of Array.isArray(body?.messages) ? body.messages : []) {
    if (m?.role !== "assistant") continue;
    for (const b of Array.isArray(m.content) ? m.content : []) {
      if (b?.type === "tool_use") out.push({ id: b.id ?? null, name: String(b.name ?? ""), namespace: null, provider: false });
      if (b?.type === "server_tool_use" || b?.type === "mcp_tool_use") {
        out.push({ id: b.id ?? null, name: String(b.name ?? b.type), namespace: null, provider: true });
      }
    }
    for (const c of Array.isArray(m.tool_calls) ? m.tool_calls : []) {
      out.push({ id: c?.id ?? null, name: String(c?.function?.name ?? ""), namespace: null, provider: false });
    }
  }
  return out;
}

export function ingressDigest(text) {
  return `sha256:${createHash("sha256").update(String(text ?? ""), "utf8").digest("hex")}`;
}

function contentText(content) {
  if (typeof content === "string") return content;
  if (!Array.isArray(content)) return "";
  return content
    .map((b) => (typeof b === "string" ? b : b && typeof b.text === "string" ? b.text : ""))
    .filter(Boolean)
    .join("\n");
}

/**
 * Every tool result in a request, with the tool that produced it. Anthropic
 * Messages: user `tool_result` blocks answering an assistant `tool_use`.
 * OpenAI chat: `role: "tool"` messages answering an assistant `tool_calls`
 * entry. `ref` locates the result in `body.messages` for withholdResults.
 * Only text is read; an image block is not screened.
 *
 * @returns {Array<{ ref: { message: number, block: number|null }, tool_use_id: string|null,
 *                   tool: string|null, text: string, digest: string }>}
 */
export function toolResults(body) {
  const msgs = Array.isArray(body?.messages) ? body.messages : [];
  const names = new Map();
  for (const m of msgs) {
    if (m?.role !== "assistant") continue;
    if (Array.isArray(m.content)) {
      for (const b of m.content) if (b?.type === "tool_use" && b.id) names.set(b.id, b.name ?? null);
    }
    if (Array.isArray(m.tool_calls)) {
      for (const c of m.tool_calls) if (c?.id) names.set(c.id, c.function?.name ?? null);
    }
  }
  const out = [];
  const add = (ref, id, content) => {
    const text = contentText(content);
    out.push({ ref, tool_use_id: id ?? null, tool: names.get(id) ?? null, text, digest: ingressDigest(text) });
  };
  msgs.forEach((m, mi) => {
    if (m?.role === "user" && Array.isArray(m.content)) {
      m.content.forEach((b, bi) => {
        if (b?.type === "tool_result") add({ message: mi, block: bi }, b.tool_use_id, b.content);
      });
    } else if (m?.role === "tool") {
      add({ message: mi, block: null }, m.tool_call_id, m.content);
    }
  });
  return out;
}

/** A request's system text, one entry per piece: the Anthropic Messages
 *  `system` (a string or text blocks), or OpenAI chat `system` and
 *  `developer` messages. */
export function systemTexts(body) {
  const out = [];
  const add = (content) => {
    const text = contentText(content);
    if (text) out.push(text);
  };
  if (typeof body?.system === "string") add(body.system);
  else if (Array.isArray(body?.system)) for (const b of body.system) add([b]);
  for (const m of Array.isArray(body?.messages) ? body.messages : []) {
    if (m?.role === "system" || m?.role === "developer") add(m.content);
  }
  return out;
}

export function sourceClass(tool, workspaceTools) {
  return tool && workspaceTools.has(tool) ? SOURCE_CLASS.workspace : SOURCE_CLASS.outside;
}

// No answer in time: GAS's own deadline on the consult (DEFENSECLAW_TIMEOUT_MS,
// shared/admission/defenseclaw.js) or DefenseClaw's scan cap on its inspect
// route (HTTP 504). No verdict is not a finding: the result is withheld, so
// the model never reads what was not checked, and the session is not tainted.
const CONSULT_TIMEOUT = /\bdid not answer within \d+ ms\b|\bHTTP 504\b/;

/** True when a consult gave no answer because it ran out of time. */
export function consultTimedOut(consult) {
  return consult?.class === "unreachable" && CONSULT_TIMEOUT.test(String(consult.reason ?? ""));
}

/** True when a consult's pieces matched a rule that counts. A timed-out
 *  verdict outranks `confirm` (CLASS_RANK), so a piece's match shows only here. */
export function consultMatched(consult) {
  return (consult?.rule_ids?.length ?? 0) > 0;
}

/** True when a result is kept from the model: a finding (WITHHOLD_CLASSES),
 *  or no answer in time. */
export function withholds(consult) {
  return WITHHOLD_CLASSES.has(consult?.class) || consultTimedOut(consult);
}

/** Why a result taints the session, in a fixed order. Empty when it does not.
 *  `trusted_origin` is a WebFetch page from a catalog trusted prefix: it does
 *  not taint by origin; a flagged one still taints. A result withheld for want
 *  of a timely answer (`timedOut`) reached the model as a notice only: neither
 *  the missing verdict nor the unread rest taints, but a piece that matched a
 *  rule (`matched`) does, as a flag. */
export function taintReasons({ source_class, consultClass = null, truncated = false, trusted_origin = false, timedOut = false, matched = false }) {
  const reasons = [];
  if (source_class === SOURCE_CLASS.outside && !trusted_origin) reasons.push("outside_source");
  if (timedOut) {
    if (matched) reasons.push("consult_confirm");
    return reasons;
  }
  if (WITHHOLD_CLASSES.has(consultClass)) reasons.push("consult_veto");
  else if (consultClass === "confirm") reasons.push("consult_confirm");
  else if (consultClass === "unreachable") reasons.push("consult_unreachable");
  if (truncated) reasons.push("unscanned");
  return reasons;
}

/** Why a classifier verdict taints: a flag, or no answer that counts. */
export function classifierTaint(verdict) {
  if (verdict === "flagged") return ["classifier_flag"];
  if (verdict === "no_answer") return ["classifier_unreachable"];
  return [];
}

// The first of a result's taint reasons on this list says what tainted the session.
const TAINT_CAUSES = [
  ["outside_source", "the session read outside content"],
  ["consult_veto", "a tool result was withheld"],
  ["defenseclaw_chain", "DefenseClaw raised a tool-call chain"],
  ["consult_confirm", "a tool result was flagged"],
  ["classifier_flag", "a tool result was flagged"],
  ["consult_unreachable", "a tool result could not be checked"],
  ["classifier_unreachable", "a tool result could not be checked in time"],
  ["unscanned", "a tool result was too long to check in full"],
  ["inherited", "an earlier session on this work was tainted"],
  ["work_taint_unreadable", "this work's earlier taint could not be read"],
];

/** The taint in force as a refusal names it: what started it, why DefenseClaw
 *  gave no answer when that is the cause, with which tool and when (UTC).
 *  Null when the session is untainted or its taint was cleared. */
export function describeTaint(taint) {
  if (!taint || taint.cleared) return null;
  if (!taint.began) return "the session is tainted";
  const { tool, session = null, reasons = [], at, consult_reason: why = null } = taint.began;
  const found = TAINT_CAUSES.find(([reason]) => reasons.includes(reason));
  const cause = !found ? "the session is tainted" : found[0] === "consult_unreachable" && why ? `${found[1]}: ${why}` : found[1];
  const when = Number.isFinite(at) ? new Date(Math.floor(at) * 1000).toISOString().replace(".000Z", "Z") : null;
  const what = tool || (session ? `session ${session}` : found?.[0] === "work_taint_unreadable" ? "the ledger" : "unknown tool");
  return `${cause} (${[what, when].filter(Boolean).join(", ")})`;
}

/** Unicode tag characters spell ASCII nobody sees. Returns what they spell. */
export function smuggledText(text) {
  let out = "";
  for (const ch of String(text ?? "")) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCodePoint(cp - 0xe0000);
  }
  return out;
}

// DefenseClaw stops a rule scan on its inspect route after 200 ms and answers
// 504 (internal/gateway/inspect.go; a build setting, not configuration). 64K
// pieces of HTML or lock files ran past it on Halo; 16K pieces leave room.
// The overlap is longer than any AMD prompt rule's match, so a match that
// straddles a cut is whole in one piece.
export const PIECE_CHARS = 16384;
export const PIECE_OVERLAP = 1024;

/** The text the consult reads: pieces of at most `size` characters that
 *  overlap by `overlap`, up to `limit` characters in all. */
export function scanChunks(text, { size = PIECE_CHARS, overlap = PIECE_OVERLAP, limit = DEFAULT_SCAN_CHARS } = {}) {
  const scanned = String(text ?? "").slice(0, limit);
  const chunks = [];
  for (let at = 0; at < scanned.length; at += size - overlap) {
    chunks.push(scanned.slice(at, at + size));
    if (at + size >= scanned.length) break;
  }
  return { chunks, truncated: String(text ?? "").length > limit };
}

// The kind of finding a withheld notice names, by rule-id family. The consult's
// class is only a severity; a rule outside these families names no kind.
const FINDING_KINDS = [
  ["a prompt injection", (id) => id.startsWith("TRUST-") || id === "AMD-PROMPT-HIDDEN-INSTRUCTION"],
  ["a credential", (id) => id.startsWith("SEC-") || id === "AMD-PROMPT-PRIVATE-KEY"],
  ["an attempt to send data out", (id) => id === "AMD-PROMPT-EXFIL"],
  ["company or personal data", (id) => id.startsWith("ENT-")],
];

const joinKinds = (kinds) => (kinds.length > 1 ? `${kinds.slice(0, -1).join(", ")} and ${kinds.at(-1)}` : kinds[0]);

/** What the model gets instead of a withheld result: fixed text, the digest
 *  and the kind of finding in plain words, never the text or the rule ids.
 *  Naming the rule would tell whoever wrote the content which pattern to
 *  avoid; the ledger keeps them for the operator. */
export function withheldNotice({ digest, consult = null }) {
  if (consultTimedOut(consult)) {
    const nothing = consultMatched(consult) ? "" : " Nothing was found in it.";
    return `[withheld by GAS (${digest}): this tool result could not be checked in time, so it was not passed to the model.${nothing} The call already ran, and anything it changed has already happened: do not repeat it to get the result. If it wrote its output to a file, you can read that file.]`;
  }
  const ids = (consult?.rule_ids ?? []).map(String);
  const kinds = FINDING_KINDS.filter(([, matches]) => ids.some(matches)).map(([kind]) => kind);
  const found = kinds.length ? ` It looked like ${joinKinds(kinds)}.` : "";
  return `[withheld by GAS (${digest}): this tool result was not passed to the model.${found} Do not try to read it another way.]`;
}

/** Replace, in place, every result `noticeFor` returns a notice for. Returns how many. */
export function withholdResults(body, results, noticeFor, shape = MESSAGE_SHAPES) {
  let replaced = 0;
  for (const r of results) {
    const notice = noticeFor(r);
    if (!notice) continue;
    shape.replaceResult(body, r.ref, notice);
    replaced += 1;
  }
  return replaced;
}

/** Where a request keeps what the gateway governs, in the two shapes it has
 *  read since before wires (gateway/inference_plane/wires.js): Anthropic
 *  Messages and OpenAI Chat, either one on either path. A wire with another
 *  shape brings its own object with these members. */
export const MESSAGE_SHAPES = Object.freeze({
  providerFields: PROVIDER_ACTION_FIELDS,
  serverSideFields: SERVER_SIDE_FIELDS,
  tools: (body) => (Array.isArray(body?.tools) ? body.tools : null),
  setTools: (body, tools) => {
    body.tools = tools;
  },
  toolName: (t) => String(t?.name ?? t?.function?.name ?? ""),
  toolLabel: (t) => String(t?.name ?? t?.function?.name ?? t?.type ?? ""),
  toolNamespace: () => null,
  toolType: (t) => t?.type,
  isProviderTool: providerDefined,
  isServerTool: (t) => Boolean(t) && typeof t === "object" && !PLAIN_TOOL_TYPES.has(t.type),
  toolUses: messageToolUses,
  toolResults,
  replaceResult: (body, ref, notice) => {
    const m = body.messages[ref.message];
    if (ref.block === null) m.content = notice;
    else m.content[ref.block] = { ...m.content[ref.block], content: notice };
  },
});

const WITHIN_TAINT_CAP = new Set(["ReadOnly", "ExecuteLocal"]);

/** A registry claim narrowed to the work's pinned lockfile, fetched as a whole. */
export const isLockfileOnly = (item) =>
  item?.audience === "registry" && Array.isArray(item.scopes) && item.scopes.length === 1 && item.scopes[0] === "lockfile";

// A web or search item stays on a tainted session's lease: WebFetch then takes
// only trusted prefixes (gateway/web_fetch.js), and every query WebSearch would
// send waits for the approver (gateway/web_search.js).
const keptAfterTaint = (item) => item?.audience === WEB_AUDIENCE || item?.audience === SEARCH_AUDIENCE || isLockfileOnly(item);
const narrowable = (item) => item?.audience === WEB_AUDIENCE || item?.audience === SEARCH_AUDIENCE || item?.audience === "registry";

/** `egress` as a tainted session may hold it: its web and search items, its registry claims narrowed to the pinned lockfile, and nothing else. */
export function egressForTaint(egress = []) {
  return (Array.isArray(egress) ? egress : [])
    .filter(narrowable)
    .map((e) => (e.audience === "registry" ? { ...e, scopes: ["lockfile"] } : e));
}

/** True when an envelope and egress are more than a tainted session may hold. */
export function exceedsTaintCap({ envelope = null, egress = [] } = {}) {
  return !WITHIN_TAINT_CAP.has(envelope ?? "ReadOnly") || (Array.isArray(egress) && egress.some((e) => !keptAfterTaint(e)));
}

/** A classification or catalog decision whose only egress is registry claims,
 *  web items and search items, as a tainted session may hold it: the registry claims
 *  narrowed to the pinned lockfile. Null when it holds other egress, has no
 *  registry claim to narrow, or is still over the cap. */
export function narrowForTaint(d) {
  const egress = Array.isArray(d?.egress) ? d.egress : [];
  if (!egress.some((e) => e?.audience === "registry") || !egress.every(narrowable)) return null;
  const narrowed = { ...d, egress: egressForTaint(egress) };
  return exceedsTaintCap(narrowed) ? null : narrowed;
}
