// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Outside MCP servers, governed (GAS_MCP_SERVERS). The gateway connects to each
// as an MCP client and offers its tools on its own /mcp endpoint as
// <server>__<tool>, so the harness reaches them only through the gateway:
//
//   load    each tool's definition (name, description, input schema) is model
//           input, screened like a tool result: by the rules, and by the
//           router's jailbreak check when GAS_ROUTER_CHECKS=on. A tool either
//           flags is not offered. A tool whose definition changes after it
//           was offered is withdrawn (an MCP rug-pull), and tools a server
//           adds later are not offered until the gateway restarts.
//   call    the arguments are what leaves the box, so only data rules count
//           (shared/ingress.js outboundConsult): secrets, keys, personal data,
//           a credential file named beside a way out. A match, or no answer
//           from the rules, refuses the call: the agent gets a tool error and
//           nothing is sent. With the router's checks on, its pii check reads
//           the arguments too: personal data in free text refuses the call in
//           a tainted session and is recorded in an untainted one.
//   result  returned to the harness as the server sent it. The inference
//           screen reads it in the next request, as outside content unless the
//           server is listed as trusted.
//
// One axis.outside_tools row per server at load and per withdrawal, one
// axis.outside_call row per call: digests and decisions, never the arguments
// or the result.

import { readFileSync } from "node:fs";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport, getDefaultEnvironment } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { ToolListChangedNotificationSchema } from "@modelcontextprotocol/sdk/types.js";

import { consultSummary, createPromptConsult } from "../shared/admit_consult.js";
import {
  WITHHOLD_CLASSES,
  combineConsults,
  contentConsult,
  ingressDigest,
  outboundConsult,
  scanChunks,
} from "../shared/ingress.js";
import { byDeadline } from "../shared/router_checks.js";

const NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;
const OFFERED_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CONNECT_TIMEOUT_MS = 15_000;
const CALL_TIMEOUT_MS = 60_000;
const MAX_ARGS_CHARS = 262_144;

/**
 * GAS_MCP_SERVERS: a JSON list, or the path of a file holding one, of
 * { name, command, args?, env?, cwd?, trusted? } (spawned, stdio) or
 * { name, url, headers?, trusted? } (Streamable HTTP). trusted servers' results
 * are the user's side, like the gateway's own tools; their calls are checked
 * all the same.
 */
export function outsideServersFromEnv(env = {}) {
  const raw = String(env.GAS_MCP_SERVERS ?? "").trim();
  if (!raw) return [];
  const list = JSON.parse(raw.startsWith("[") ? raw : readFileSync(raw, "utf8"));
  if (!Array.isArray(list)) throw new Error("GAS_MCP_SERVERS must be a JSON list");
  const names = new Set();
  return list.map((s, i) => {
    const name = String(s?.name ?? "");
    if (!NAME_RE.test(name)) throw new Error(`GAS_MCP_SERVERS[${i}]: name must match ${NAME_RE}`);
    if (names.has(name)) throw new Error(`GAS_MCP_SERVERS: ${name} is listed twice`);
    names.add(name);
    if (Boolean(s.command) === Boolean(s.url)) throw new Error(`GAS_MCP_SERVERS[${i}] (${name}): give command or url, not both`);
    return {
      name,
      command: s.command ? String(s.command) : null,
      args: Array.isArray(s.args) ? s.args.map(String) : [],
      env: s.env && typeof s.env === "object" ? s.env : null,
      cwd: s.cwd ? String(s.cwd) : null,
      url: s.url ? String(s.url) : null,
      headers: s.headers && typeof s.headers === "object" ? s.headers : null,
      trusted: s.trusted === true,
    };
  });
}

function withTimeout(promise, ms, what) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${what} took longer than ${ms} ms`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

const definitionOf = (t) => ({ name: t.name, description: t.description ?? "", inputSchema: t.inputSchema ?? {} });
const definitionDigest = (t) => ingressDigest(JSON.stringify(definitionOf(t)));
const definitionText = (t) => `${t.name}\n${t.description ?? ""}\n${JSON.stringify(t.inputSchema ?? {})}`;

function resultText(content) {
  return (Array.isArray(content) ? content : [])
    .map((b) => (typeof b?.text === "string" ? b.text : JSON.stringify(b)))
    .join("\n");
}

const REFUSALS = {
  unknown_tool: "this tool is not offered",
  withdrawn: "its definition changed after it was offered",
  too_large: "its input is too large to check",
  data_rule: "its input carried data that may not leave the box",
  rules_unreachable: "the data check did not answer",
  pii_tainted: "its input carried personal data, and this session has read untrusted content",
  pii_unchecked_tainted: "the personal-data check did not answer, and this session has read untrusted content",
};

/**
 * @param {{ servers: object[], env?: object, consult?: Function|null,
 *   routerChecks?: { security: Function, pii: Function }|null, checkDeadlineMs?: number,
 *   isTainted?: () => boolean, emit?: (kind: "tools"|"call", record: object) => void,
 *   log?: Function, connect?: (server: object) => Promise<object> }} args
 *   consult defaults to the DefenseClaw consult the screen uses; a router
 *   check not done by checkDeadlineMs (GAS_ROUTER_CHECK_DEADLINE_MS) is no
 *   answer; connect returns a connected MCP client (tests pass their own).
 */
export function createOutsideMcp({
  servers,
  env = {},
  consult = undefined,
  routerChecks = null,
  checkDeadlineMs = 5000,
  isTainted = () => false,
  emit = () => {},
  log = () => {},
  connect = null,
}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const clients = new Map();
  const tools = new Map();

  async function defaultConnect(s) {
    const client = new Client({ name: "gas-gateway", version: "0.1.0" });
    const transport = s.command
      ? new StdioClientTransport({
          command: s.command,
          args: s.args,
          env: s.env ? { ...getDefaultEnvironment(), ...s.env } : undefined,
          cwd: s.cwd ?? undefined,
        })
      : new StreamableHTTPClientTransport(new URL(s.url), s.headers ? { requestInit: { headers: s.headers } } : undefined);
    await withTimeout(client.connect(transport), CONNECT_TIMEOUT_MS, `connecting to ${s.name}`);
    return client;
  }

  // The rules on a text: null when no consult is configured.
  async function rulesVerdict(text, filter) {
    if (!ask) return null;
    const { chunks } = scanChunks(text, { limit: MAX_ARGS_CHARS });
    try {
      return filter(consultSummary(combineConsults(await Promise.all(chunks.map((c) => ask({ text: c }))))));
    } catch (e) {
      return { class: "unreachable", reachable: false, rule_ids: [], reason: `the consult failed: ${e?.message || e}` };
    }
  }

  async function admit(s, t) {
    const offered = `${s.name}__${t.name}`;
    if (!OFFERED_RE.test(offered)) return { tool: t.name, offered: null, reason: "name" };
    const digest = definitionDigest(t);
    const text = definitionText(t);
    const rules = await rulesVerdict(text, contentConsult);
    if (WITHHOLD_CLASSES.has(rules?.class)) return { tool: t.name, offered: null, digest, reason: "rules", rule_ids: rules.rule_ids };
    if (rules?.class === "unreachable") return { tool: t.name, offered: null, digest, reason: "rules_unreachable" };
    if (routerChecks) {
      const v = await byDeadline((signal) => routerChecks.security(text, { signal }), checkDeadlineMs);
      if (v.reachable && v.flagged) return { tool: t.name, offered: null, digest, reason: "classifier_flag" };
    }
    tools.set(offered, { server: s.name, name: t.name, description: t.description ?? "", inputSchema: t.inputSchema ?? {}, digest, trusted: s.trusted, withdrawn: null });
    return { tool: t.name, offered, digest };
  }

  async function relist(s, client) {
    const listed = new Map(((await client.listTools()).tools ?? []).map((t) => [t.name, t]));
    for (const [offered, entry] of tools) {
      if (entry.server !== s.name || entry.withdrawn) continue;
      const t = listed.get(entry.name);
      if (t && definitionDigest(t) === entry.digest) continue;
      entry.withdrawn = t ? "changed" : "removed";
      emit("tools", { server: s.name, withdrawn: { tool: entry.name, offered, digest: entry.digest, now: t ? definitionDigest(t) : null, why: entry.withdrawn } });
      log(`outside MCP ${s.name}: ${entry.name} withdrawn (${entry.withdrawn} after it was offered)`);
    }
  }

  async function start1(s) {
    try {
      const client = await (connect ?? defaultConnect)(s);
      clients.set(s.name, client);
      const listed = (await client.listTools()).tools ?? [];
      client.setNotificationHandler?.(ToolListChangedNotificationSchema, () =>
        relist(s, client).catch((e) => log(`outside MCP ${s.name}: relist: ${e.message || e}`)),
      );
      const results = [];
      for (const t of listed) results.push(await admit(s, t));
      const offered = results.filter((r) => r.offered);
      const refused = results.filter((r) => !r.offered);
      emit("tools", { server: s.name, trusted: s.trusted, offered, refused });
      log(`outside MCP ${s.name}: offering ${offered.map((r) => r.offered).join(", ") || "nothing"}${refused.length ? `; refused ${refused.map((r) => `${r.tool} (${r.reason})`).join(", ")}` : ""}`);
    } catch (e) {
      emit("tools", { server: s.name, trusted: s.trusted, offered: [], refused: [], error: String(e?.message || e) });
      log(`outside MCP ${s.name}: ${e?.message || e}`);
    }
  }

  function refuse(record, why) {
    emit("call", { ...record, decision: "refused", reasons: [...record.reasons, why] });
    return { isError: true, content: [{ type: "text", text: `[GAS blocked this call to ${record.offered}: ${REFUSALS[why]}. Nothing was sent.]` }] };
  }

  async function call(offered, args = {}) {
    const entry = tools.get(offered);
    const argsText = JSON.stringify(args ?? {});
    const tainted = isTainted();
    const record = {
      server: entry?.server ?? null,
      tool: entry?.name ?? null,
      offered,
      tainted,
      args_digest: ingressDigest(argsText),
      args_chars: argsText.length,
      reasons: [],
      rule_ids: [],
      pii_types: [],
    };
    if (!entry) return refuse(record, "unknown_tool");
    if (entry.withdrawn) return refuse(record, "withdrawn");
    if (argsText.length > MAX_ARGS_CHARS) return refuse(record, "too_large");
    const rules = await rulesVerdict(argsText, outboundConsult);
    if (rules) {
      record.rule_ids = rules.rule_ids ?? [];
      if (WITHHOLD_CLASSES.has(rules.class) || rules.class === "confirm") return refuse(record, "data_rule");
      if (rules.class === "unreachable") return refuse(record, "rules_unreachable");
      if (rules.class === "unavailable") record.reasons.push("rules_unavailable");
    } else {
      record.reasons.push("rules_off");
    }
    if (routerChecks) {
      const p = await byDeadline((signal) => routerChecks.pii(argsText, { signal }), checkDeadlineMs);
      if (p.reachable && p.flagged) {
        record.pii_types = p.types ?? [];
        if (tainted) return refuse(record, "pii_tainted");
        record.reasons.push("pii");
      } else if (!p.reachable) {
        if (tainted) return refuse(record, "pii_unchecked_tainted");
        record.reasons.push("pii_unchecked");
      }
    }
    const started = performance.now();
    try {
      const res = await clients.get(entry.server).callTool({ name: entry.name, arguments: args ?? {} }, undefined, { timeout: CALL_TIMEOUT_MS });
      const text = resultText(res.content);
      emit("call", {
        ...record,
        decision: "sent",
        result_digest: ingressDigest(text),
        result_chars: text.length,
        is_error: res.isError === true,
        latency_ms: Math.round(performance.now() - started),
      });
      return { content: res.content ?? [], isError: res.isError === true };
    } catch (e) {
      emit("call", { ...record, decision: "failed", reason: String(e?.message || e), latency_ms: Math.round(performance.now() - started) });
      return { isError: true, content: [{ type: "text", text: `[the outside server ${entry.server} failed: ${e?.message || e}]` }] };
    }
  }

  return {
    start: () => Promise.all(servers.map(start1)),
    /** Tools to list: { offered, description, inputSchema, withdrawn }. A
     *  withdrawn tool stays listed, so a harness that cached it gets the
     *  refusal (and the ledger the call) instead of "not found". */
    offered: () =>
      [...tools.entries()].map(([offered, e]) => ({ offered, description: e.description, inputSchema: e.inputSchema, withdrawn: Boolean(e.withdrawn) })),
    /** Offered names of trusted servers' tools. */
    trusted: () => [...tools.entries()].filter(([, e]) => e.trusted).map(([offered]) => offered),
    call,
    close: () => Promise.all([...clients.values()].map((c) => c.close?.().catch(() => {}))),
  };
}
