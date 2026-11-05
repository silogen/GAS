// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Outside MCP servers, governed (GAS_MCP_SERVERS). The gateway connects to each
// as an MCP client and offers its tools on its own /mcp endpoint as
// <server>__<tool>, so the harness reaches them only through the gateway:
//
//   load    each tool's definition (name, description, input schema) is model
//           input, screened like a tool result: by the rules, and by the
//           router's jailbreak check when GAS_ROUTER_CHECKS=on (experimental).
//           A tool either flags is not offered. A tool whose definition
//           changes after it was offered is withdrawn (an MCP rug-pull), and
//           tools a server adds later are not offered until the gateway
//           restarts.
//   call    a tainted session may not call a server that is not listed as
//           trusted: what it read may be steering it, and a query is a way
//           out that no content check can vet for the user's code or names.
//           Otherwise the arguments are what leaves the box, so only data
//           rules count (shared/ingress.js outboundConsult): secrets, keys,
//           personal data, a credential file named beside a way out. A match,
//           or no answer from the rules, refuses the call. A refused call is
//           a tool error for the agent, and nothing is sent.
//   result  returned to the harness as the server sent it, up to
//           MAX_RESULT_CHARS. The inference screen reads it in the next
//           request, as outside content unless the server is listed as trusted.
//   process a stdio server runs contained (shared/outside_containment.js):
//           the launcher (mcp_launcher/launcherd.mjs, root) starts it as its
//           own account under its own AXIS policy, in its own cgroup with its
//           limits, with no network unless the entry names hosts (then only
//           through AXIS's proxy, each decision recorded), and kills that
//           cgroup when the gateway stops it or loses its connection. An entry
//           that cannot be contained is not started unless it says
//           "contain": false, which production refuses (shared/gas_profile.js).
//           An HTTP server's code runs elsewhere; its client follows no
//           redirect, uses https except to this machine, and reads at most
//           MAX_HTTP_RESPONSE_BYTES per response.
//
// One axis.outside_tools row per server at load (with how it runs) and per
// withdrawal, one axis.outside_call row per call, one axis.outside_stop when a
// contained server stops and one axis.outside_egress per decision of its
// proxy: digests and decisions, never the arguments or the result.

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
import { containmentFields, readServerList, stdioContainment, stdioEntryOf } from "../shared/outside_containment.js";
import { byDeadline } from "../shared/router_checks.js";
import { LauncherTransport } from "./outside_launcher.js";

const NAME_RE = /^[a-z][a-z0-9-]{0,31}$/;
const OFFERED_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CONNECT_TIMEOUT_MS = 15_000;
const CALL_TIMEOUT_MS = 60_000;
const MAX_ARGS_CHARS = 262_144;
export const MAX_RESULT_CHARS = 1_048_576;
export const MAX_HTTP_RESPONSE_BYTES = 8 * 1024 * 1024;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

/**
 * GAS_MCP_SERVERS: a JSON list, or the path of a file holding one, of
 * { name, command, args?, env?, read?, hosts?, limits?, contain?, trusted? }
 * (stdio, contained: shared/outside_containment.js) or
 * { name, url, headers?, trusted? } (Streamable HTTP, https except to this
 * machine, no credentials in the URL). trusted servers' results are the
 * user's side, like the gateway's own tools, and a tainted session may still
 * call them; their calls are checked all the same.
 */
export function outsideServersFromEnv(env = {}) {
  const list = readServerList(env);
  const names = new Set();
  return list.map((s, i) => {
    const name = String(s?.name ?? "");
    if (!NAME_RE.test(name)) throw new Error(`GAS_MCP_SERVERS[${i}]: name must match ${NAME_RE}`);
    if (names.has(name)) throw new Error(`GAS_MCP_SERVERS: ${name} is listed twice`);
    names.add(name);
    if (Boolean(s.command) === Boolean(s.url)) throw new Error(`GAS_MCP_SERVERS[${i}] (${name}): give command or url, not both`);
    if (s.url) {
      containmentFields(s, i, name);
      checkServerUrl(String(s.url), `GAS_MCP_SERVERS[${i}] (${name})`);
      return {
        name,
        url: String(s.url),
        headers: s.headers && typeof s.headers === "object" ? s.headers : null,
        trusted: s.trusted === true,
        command: null,
        args: [],
        env: null,
        cwd: null,
        contain: null,
        read: [],
        hosts: [],
        limits: null,
      };
    }
    return { ...stdioEntryOf(s, i), url: null, headers: null, trusted: s.trusted === true };
  });
}

function checkServerUrl(raw, where) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`${where}: url is not a URL`);
  }
  if (u.username || u.password) throw new Error(`${where}: url carries credentials; put them in headers`);
  if (u.protocol !== "https:" && !(u.protocol === "http:" && LOOPBACK_HOSTS.has(u.hostname))) {
    throw new Error(`${where}: url must be https (plain http only to this machine)`);
  }
}

/**
 * fetch for an HTTP server's client: a redirect is an error, since it would
 * take the entry's headers and the call's body wherever it points, and a
 * response body past `maxBytes` fails instead of filling the gateway's memory.
 */
export function guardedFetch({ maxBytes = MAX_HTTP_RESPONSE_BYTES, fetchImpl = fetch } = {}) {
  return async (url, init = {}) => {
    const res = await fetchImpl(url, { ...init, redirect: "error" });
    if (!res.body || [101, 204, 205, 304].includes(res.status)) return res;
    let seen = 0;
    const body = res.body.pipeThrough(
      new TransformStream({
        transform(chunk, controller) {
          seen += chunk.byteLength;
          if (seen > maxBytes) controller.error(new Error(`the server's response passed ${maxBytes} bytes`));
          else controller.enqueue(chunk);
        },
      }),
    );
    return new Response(body, { status: res.status, statusText: res.statusText, headers: res.headers });
  };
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
  tainted: "this session has read untrusted content, so it may not call servers that are not trusted",
  too_large: "its input is too large to check",
  data_rule: "its input carried data that may not leave the box",
  rules_unreachable: "the data check did not answer",
};

/**
 * @param {{ servers: object[], env?: object, consult?: Function|null,
 *   routerChecks?: { security: Function }|null, checkDeadlineMs?: number,
 *   isTainted?: () => boolean,
 *   emit?: (kind: "tools"|"call"|"stop"|"egress", record: object) => void,
 *   log?: Function, connect?: (server: object, how: object) => Promise<object>,
 *   platform?: string }} args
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
  platform = process.platform,
}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const clients = new Map();
  const tools = new Map();
  const held = new Map();

  /** How `s` runs here: remote (HTTP), launcher (contained), none (contain: false) or refused. */
  function containmentOf(s) {
    if (s.url) return { mode: "remote", origin: new URL(s.url).origin };
    return stdioContainment(s, env, { platform });
  }

  async function defaultConnect(s, how) {
    const client = new Client({ name: "gas-gateway", version: "0.1.0" });
    let transport;
    if (how.mode === "remote") {
      transport = new StreamableHTTPClientTransport(new URL(s.url), {
        ...(s.headers ? { requestInit: { headers: s.headers } } : {}),
        fetch: guardedFetch(),
      });
    } else if (how.mode === "launcher") {
      transport = new LauncherTransport({
        socketPath: String(env.GAS_MCP_LAUNCHER_SOCKET).trim(),
        name: s.name,
        token: readFileSync(String(env.GAS_MCP_LAUNCHER_TOKEN_FILE).trim(), "utf8").trim(),
        entryDigest: how.digest,
        onEvent: (kind, record) => {
          const instance = transport.started?.instance ?? null;
          if (kind === "egress") {
            emit("egress", { server: s.name, instance, ...record });
          } else {
            emit("stop", { server: s.name, instance, ...record });
            log(`outside MCP ${s.name}: stopped (${record.by}), AXIS ${record.axis_end}; ${record.killed} process(es) left in its cgroup, killed`);
          }
        },
      });
    } else {
      transport = new StdioClientTransport({
        command: s.command,
        args: s.args,
        env: s.env ? { ...getDefaultEnvironment(), ...s.env } : undefined,
        cwd: s.cwd ?? undefined,
      });
    }
    await withTimeout(client.connect(transport), CONNECT_TIMEOUT_MS, `connecting to ${s.name}`);
    if (how.mode === "launcher") {
      const st = transport.started;
      held.set(s.name, {
        mode: "launcher",
        instance: st.instance,
        account: st.account,
        uid: st.uid,
        policy_digest: st.policy_digest,
        entry_digest: st.entry_digest,
        state: st.state,
        network: st.network,
        hosts: st.hosts,
        limits: st.limits,
        env: st.env,
      });
    }
    return client;
  }

  // The rules on a text: null when no consult is configured.
  async function rulesVerdict(text, filter, trace = null) {
    if (!ask) return null;
    const { chunks } = scanChunks(text, { limit: MAX_ARGS_CHARS });
    try {
      return filter(consultSummary(combineConsults(await Promise.all(chunks.map((c) => ask({ text: c, trace }))))));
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
    const how = containmentOf(s);
    if (how.mode === "refused") {
      const containment = { mode: "refused", problems: how.problems };
      emit("tools", { server: s.name, trusted: s.trusted, offered: [], refused: [], containment, error: `not contained: ${how.problems.join("; ")}` });
      log(`outside MCP ${s.name}: not started, it cannot be contained here: ${how.problems.join("; ")} ("contain": false runs it beside the gateway, outside production)`);
      return;
    }
    if (how.mode === "none") log(`outside MCP ${s.name}: not contained ("contain": false): it runs as this gateway's user, beside it`);
    try {
      const client = await (connect ?? defaultConnect)(s, how);
      clients.set(s.name, client);
      const containment = held.get(s.name) ?? (how.mode === "remote" ? { mode: "remote", origin: how.origin } : { mode: how.mode });
      const listed = (await client.listTools()).tools ?? [];
      client.setNotificationHandler?.(ToolListChangedNotificationSchema, () =>
        relist(s, client).catch((e) => log(`outside MCP ${s.name}: relist: ${e.message || e}`)),
      );
      const results = [];
      for (const t of listed) results.push(await admit(s, t));
      const offered = results.filter((r) => r.offered);
      const refused = results.filter((r) => !r.offered);
      emit("tools", { server: s.name, trusted: s.trusted, offered, refused, containment });
      const as = containment.mode === "launcher" ? ` as ${containment.account}, network ${containment.network}` : "";
      log(`outside MCP ${s.name}${as}: offering ${offered.map((r) => r.offered).join(", ") || "nothing"}${refused.length ? `; refused ${refused.map((r) => `${r.tool} (${r.reason})`).join(", ")}` : ""}`);
    } catch (e) {
      const containment = e?.refused ? { mode: "refused", problems: [`the launcher refused it: ${e.refused}`] } : { mode: how.mode };
      emit("tools", { server: s.name, trusted: s.trusted, offered: [], refused: [], containment, error: String(e?.message || e) });
      log(`outside MCP ${s.name}: ${e?.message || e}`);
    }
  }

  function refuse(record, why) {
    emit("call", { ...record, decision: "refused", reasons: [...record.reasons, why] });
    return { isError: true, content: [{ type: "text", text: `[GAS blocked this call to ${record.offered}: ${REFUSALS[why]}. Nothing was sent.]` }] };
  }

  /** `toolUseId` is the harness's id for the call, the key its result is
   *  recorded under on the inference path (llm.ingress); `trace` its turn's. */
  async function call(offered, args = {}, { toolUseId = null, trace = null } = {}) {
    const entry = tools.get(offered);
    const argsText = JSON.stringify(args ?? {});
    const tainted = isTainted();
    const record = {
      server: entry?.server ?? null,
      tool: entry?.name ?? null,
      offered,
      tool_use_id: typeof toolUseId === "string" && toolUseId ? toolUseId.slice(0, 256) : null,
      tainted,
      args_digest: ingressDigest(argsText),
      args_chars: argsText.length,
      reasons: [],
      rule_ids: [],
    };
    if (!entry) return refuse(record, "unknown_tool");
    if (entry.withdrawn) return refuse(record, "withdrawn");
    if (tainted && !entry.trusted) return refuse(record, "tainted");
    if (argsText.length > MAX_ARGS_CHARS) return refuse(record, "too_large");
    const rules = await rulesVerdict(argsText, outboundConsult, trace);
    if (rules) {
      record.rule_ids = rules.rule_ids ?? [];
      if (WITHHOLD_CLASSES.has(rules.class) || rules.class === "confirm") return refuse(record, "data_rule");
      if (rules.class === "unreachable") return refuse(record, "rules_unreachable");
      if (rules.class === "unavailable") record.reasons.push("rules_unavailable");
    } else {
      record.reasons.push("rules_off");
    }
    const started = performance.now();
    try {
      const res = await clients.get(entry.server).callTool({ name: entry.name, arguments: args ?? {} }, undefined, { timeout: CALL_TIMEOUT_MS });
      const text = resultText(res.content);
      const tooLarge = text.length > MAX_RESULT_CHARS;
      emit("call", {
        ...record,
        decision: "sent",
        ...(tooLarge ? { reasons: [...record.reasons, "result_too_large"] } : {}),
        result_digest: ingressDigest(text),
        result_chars: text.length,
        is_error: tooLarge || res.isError === true,
        latency_ms: Math.round(performance.now() - started),
      });
      if (tooLarge) {
        return { isError: true, content: [{ type: "text", text: `[GAS did not pass on ${entry.server}'s result: it was longer than ${MAX_RESULT_CHARS} characters.]` }] };
      }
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
