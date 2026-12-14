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
//           restarts. A desk user's own https server is the exception: add()
//           connects it on the running gateway (gateway/desk_mcp.js), and the
//           next tool list offers it. A mid-session add is strict: a tool
//           the rules gave no answer for is not offered, and the add's gate
//           is asked again before any is. A command stays on the
//           operator's list.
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
//   person  an HTTP server with "auth": "person" is reached with the token of
//           whoever started the session (shared/person_auth.js). It is not
//           connected when the gateway starts, but once the session door has
//           named the session's user and the session has its work-root
//           (startPerson). Each request asks the credential proxy for that
//           person's token (shared/person_signin.js), which answers only while
//           the broker says the root is live and that person's; the token is
//           held for that request only, and never reaches the harness. A 401
//           asks once more, for a refreshed token. Without a sign-in the
//           server's tools are not offered, and its row says signin_required.
//           The checks above apply as to any server.
//
// One axis.outside_tools row per server at load (with how it runs) and per
// withdrawal, one axis.outside_call row per call, one axis.outside_stop when a
// contained server stops and one axis.outside_egress per decision of its
// proxy: digests and decisions, never the arguments or the result. A person
// server's rows name auth "person" and the uid, never a token.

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
import { SERVER_NAME_RE as NAME_RE, personAuthOf } from "../shared/person_auth.js";
import { byDeadline } from "../shared/router_checks.js";
import { LauncherTransport } from "./outside_launcher.js";
import { DeskSecretRefused, deskFetch, pinnedFetch } from "./desk_mcp.js";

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
 * { name, url, headers?, trusted?, auth?, oauth? } (Streamable HTTP, https
 * except to this machine, no credentials in the URL). trusted servers' results
 * are the user's side, like the gateway's own tools, and a tainted session may
 * still call them; their calls are checked all the same. "auth": "person"
 * calls the server with the token of whoever started the session, held by the
 * credential proxy (shared/person_auth.js).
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
      const oauth = personAuthOf(s, `GAS_MCP_SERVERS[${i}] (${name})`);
      return {
        name,
        url: String(s.url),
        headers: s.headers && typeof s.headers === "object" ? s.headers : null,
        trusted: s.trusted === true,
        auth: oauth ? "person" : null,
        oauth,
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
    return { ...stdioEntryOf(s, i), url: null, headers: null, trusted: s.trusted === true, auth: null, oauth: null };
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

/** A request to a person server that went without the person's token: `reason` is the proxy's, or signin_required. */
export class PersonTokenRefused extends Error {
  constructor(server, reason) {
    super(`${server}: no token of the session's user (${reason})`);
    this.server = server;
    this.reason = reason;
  }
}

/**
 * fetch for a person server: each request carries the token the credential
 * proxy gives for it (`personToken({ server, url, staleGeneration })`), set
 * last, so no configured header can stand in for it. A 401 asks once more,
 * naming the token it refused, and resends; a second 401 is signin_required.
 * The token is held for the request only.
 */
export function personFetch(s, personToken, { base = guardedFetch() } = {}) {
  const send = (url, init, token) => {
    const headers = new Headers(init.headers);
    headers.set("authorization", `Bearer ${token}`);
    return base(url, { ...init, headers });
  };
  return async (url, init = {}) => {
    if (init.body != null && typeof init.body !== "string") throw new Error(`${s.name}: a request body that cannot be resent`);
    let issued = await personToken({ server: s.name, url: s.url, staleGeneration: null });
    if (!issued?.ok) throw new PersonTokenRefused(s.name, issued?.reason || "no_token");
    let res = await send(url, init, issued.access_token);
    if (res.status !== 401) return res;
    await res.body?.cancel().catch(() => {});
    issued = await personToken({ server: s.name, url: s.url, staleGeneration: issued.generation ?? null });
    if (!issued?.ok) throw new PersonTokenRefused(s.name, issued?.reason || "no_token");
    res = await send(url, init, issued.access_token);
    if (res.status !== 401) return res;
    await res.body?.cancel().catch(() => {});
    throw new PersonTokenRefused(s.name, "signin_required");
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
  not_granted: "it was offered after this turn's authority was granted, and the turn could not be admitted again with it",
  tainted: "this session has read untrusted content, so it may not call servers that are not trusted",
  too_large: "its input is too large to check",
  data_rule: "its input carried data that may not leave the box",
  rules_unreachable: "the data check did not answer",
  not_in_row: "no row this turn holds names this tool, and no approver added one that does",
  destination_held: "a recipient, address or other destination in it did not come from the user's request, the row's pinned values or the user's own records, and no approver allowed it",
};

/**
 * @param {{ servers: object[], env?: object, consult?: Function|null,
 *   routerChecks?: { security: Function }|null, checkDeadlineMs?: number,
 *   isTainted?: () => boolean,
 *   granted?: (offered: string, tool: { description: string, inputSchema: object }) => boolean,
 *   emit?: (kind: "tools"|"call"|"stop"|"egress", record: object) => void,
 *   log?: Function, connect?: (server: object, how: object) => Promise<object>,
 *   platform?: string,
 *   personToken?: ((ask: { server: string, url: string, staleGeneration: string|null }) => Promise<object>)|null,
 *   signinCommand?: (server: string) => string }} args
 *   consult defaults to the DefenseClaw consult the screen uses; a router
 *   check not done by checkDeadlineMs (GAS_ROUTER_CHECK_DEADLINE_MS) is no
 *   answer; connect returns a connected MCP client (tests pass their own).
 *   personToken asks the credential proxy for one request's token of the
 *   session's user; signinCommand is what that person runs to sign in.
 *   granted says whether the session's current authority covers the tool.
 *   admitCall, when given, decides instead of granted, after the taint check:
 *   async (offered, tool, args, channelLeaseId) => { ok, why?, fields?,
 *   recheck, observe? }. recheck is synchronous, immediately before send;
 *   observe(text) belongs to that admission, not the latest turn.
 *   A desk server (gateway/desk_mcp.js) connects with deskTransport(s), a
 *   fetch that checks every address it connects to, and deskHeaders asks the
 *   credential proxy for its header values, one request at a time.
 */
export function createOutsideMcp({
  servers,
  env = {},
  consult = undefined,
  routerChecks = null,
  checkDeadlineMs = 5000,
  isTainted = () => false,
  granted = () => true,
  admitCall = null,
  emit = () => {},
  log = () => {},
  connect = null,
  platform = process.platform,
  personToken = null,
  signinCommand = (server) => `node scripts/gas_signin.mjs ${server}`,
  deskTransport = (s) => pinnedFetch({ allowPrivate: s.allowPrivate === true }),
  deskHeaders = null,
}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  const clients = new Map();
  const tools = new Map();
  const held = new Map();
  const personServers = servers.filter((s) => s.auth === "person");
  const signin = new Set(); // person servers whose user has not signed in
  let personStarted = false;
  // Desk servers (gateway/desk_mcp.js): queued until start(), then connected
  // with the operator's. After start(), add() connects that one server.
  const deskServers = [];
  const launched = new Set();
  let startGate = null;

  function liveNames(server) {
    return [...tools.entries()].filter(([, e]) => e.server === server && !e.withdrawn).map(([offered]) => offered);
  }

  function namedError(code, message, status) {
    const err = new Error(message);
    err.code = code;
    err.status = status;
    return err;
  }

  async function launch(s, opts = {}) {
    if (launched.has(s.name)) return { offered: liveNames(s.name), error: null };
    launched.add(s.name);
    const out = await start1(s, null, opts);
    if (out?.refused && out.refused !== "removed") launched.delete(s.name);
    return out;
  }

  /** How `s` runs here: remote (HTTP), launcher (contained), none (contain: false) or refused. */
  function containmentOf(s) {
    if (s.url) return { mode: "remote", origin: new URL(s.url).origin };
    return stdioContainment(s, env, { platform });
  }

  async function defaultConnect(s, how) {
    const client = new Client({ name: "gas-gateway", version: "0.1.0" });
    let transport;
    if (how.mode === "remote") {
      const fetchFor = s.desk
        ? deskFetch(s, deskHeaders, guardedFetch({ fetchImpl: deskTransport(s) }))
        : s.auth === "person"
          ? personFetch(s, personToken)
          : guardedFetch();
      transport = new StreamableHTTPClientTransport(new URL(s.url), {
        ...(s.headers ? { requestInit: { headers: s.headers } } : {}),
        fetch: fetchFor,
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

  // `strict` (a mid-session desk add): no answer from the rules, a fail-open
  // "unavailable", or no consult at all refuses the tool. The tool is not
  // offered yet: start1 offers what was admitted, once its gate holds.
  async function admit(s, t, person = null, { strict = false } = {}) {
    const offered = `${s.name}__${t.name}`;
    if (!OFFERED_RE.test(offered)) return { tool: t.name, offered: null, reason: "name" };
    const digest = definitionDigest(t);
    const text = definitionText(t);
    const rules = await rulesVerdict(text, contentConsult);
    if (WITHHOLD_CLASSES.has(rules?.class)) return { tool: t.name, offered: null, digest, reason: "rules", rule_ids: rules.rule_ids };
    if (rules?.class === "unreachable") return { tool: t.name, offered: null, digest, reason: "rules_unreachable" };
    if (strict && (!rules || rules.class === "unavailable")) return { tool: t.name, offered: null, digest, reason: "rules_no_answer" };
    if (routerChecks) {
      const v = await byDeadline((signal) => routerChecks.security(text, { signal }), checkDeadlineMs);
      if (v.reachable && v.flagged) return { tool: t.name, offered: null, digest, reason: "classifier_flag" };
    }
    const entry = {
      server: s.name,
      name: t.name,
      description: t.description ?? "",
      inputSchema: t.inputSchema ?? {},
      digest,
      trusted: s.trusted,
      withdrawn: null,
      ...(person ? { person } : {}),
    };
    return { tool: t.name, offered, digest, entry };
  }

  // What a person server's rows say about whose token it is.
  const personFields = (person) => (person ? { auth: "person", uid: person.uid } : {});

  /** The call's notice when the person's token was not there: it names the server and, when signing in would help, the command. */
  function personNotice(server, reason) {
    if (reason === "signin_required") {
      return `[GAS did not complete this call to ${server}: the session's user is not signed in to it, or the sign-in expired. They sign in on the host with: ${signinCommand(server)}]`;
    }
    return `[GAS did not complete this call to ${server}: the session's user's token is not available to this session (${reason}).]`;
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

  /** `person` ({ uid }) is the session's user, for a person server. `strict`
   *  and `gate` are a mid-session desk add's (gateway/desk_mcp.js): the gate
   *  is asked again once the tools are screened, before any is offered, and a
   *  reason from it refuses the server: { refused }. `live` is false once a
   *  remove() took the server back while it was connecting: nothing of it is
   *  kept, { refused: "removed" }. */
  async function start1(s, person = null, { strict = false, gate = null, live = null } = {}) {
    const how = containmentOf(s);
    const who = personFields(person);
    if (how.mode === "refused") {
      const containment = { mode: "refused", problems: how.problems };
      emit("tools", { server: s.name, trusted: s.trusted, offered: [], refused: [], containment, error: `not contained: ${how.problems.join("; ")}` });
      log(`outside MCP ${s.name}: not started, it cannot be contained here: ${how.problems.join("; ")} ("contain": false runs it beside the gateway, outside production)`);
      return { offered: [], error: `not contained: ${how.problems.join("; ")}` };
    }
    if (how.mode === "none") {
      const trust = s.trusted ? ", and it is trusted: it can read any site, and what it returns is taken as the user's side" : "";
      log(`outside MCP ${s.name}: not contained ("contain": false): it runs as this gateway's user, beside it${trust}`);
    }
    const removed = () => typeof live === "function" && !live();
    let client = null;
    try {
      client = await (connect ?? defaultConnect)(s, how);
      if (removed()) {
        await client.close?.().catch(() => {});
        log(`outside MCP ${s.name}: removed while it was connecting; not offered`);
        return { offered: [], refused: "removed" };
      }
      clients.set(s.name, client);
      const containment = held.get(s.name) ?? (how.mode === "remote" ? { mode: "remote", origin: how.origin } : { mode: how.mode });
      const listed = (await client.listTools()).tools ?? [];
      client.setNotificationHandler?.(ToolListChangedNotificationSchema, () =>
        relist(s, client).catch((e) => log(`outside MCP ${s.name}: relist: ${e.message || e}`)),
      );
      const results = [];
      for (const t of listed) results.push(await admit(s, t, person, { strict }));
      const shut = removed() ? "removed" : typeof gate === "function" ? gate() : null;
      if (shut) {
        if (clients.get(s.name) === client) clients.delete(s.name);
        await client.close?.().catch(() => {});
        emit("tools", { server: s.name, trusted: s.trusted, ...who, desk: true, offered: [], refused: [], containment, error: `refused: ${shut}` });
        log(`outside MCP ${s.name}: not offered, ${shut} while its tools were checked`);
        return { offered: [], refused: shut };
      }
      for (const r of results) if (r.entry) tools.set(r.offered, r.entry);
      const offered = results.filter((r) => r.offered).map(({ entry: _e, ...r }) => r);
      const refused = results.filter((r) => !r.offered);
      emit("tools", { server: s.name, trusted: s.trusted, ...who, ...(s.desk ? { desk: true } : {}), offered, refused, containment });
      const as = containment.mode === "launcher" ? ` as ${containment.account}, network ${containment.network}` : person ? ` as uid ${person.uid}` : "";
      log(`outside MCP ${s.name}${as}: offering ${offered.map((r) => r.offered).join(", ") || "nothing"}${refused.length ? `; refused ${refused.map((r) => `${r.tool} (${r.reason})`).join(", ")}` : ""}`);
      return { offered: offered.map((r) => r.offered), refusedTools: refused.map((r) => ({ tool: r.tool, reason: r.reason })), error: null };
    } catch (e) {
      if (e instanceof PersonTokenRefused) {
        const required = e.reason === "signin_required";
        if (required) signin.add(s.name);
        emit("tools", { server: s.name, trusted: s.trusted, ...who, offered: [], refused: [], containment: { mode: how.mode, origin: how.origin }, ...(required ? { signin_required: true } : {}), error: e.reason });
        log(`outside MCP ${s.name}: not offered, ${required ? `uid ${person?.uid} has not signed in to it (${signinCommand(s.name)})` : `no token for uid ${person?.uid}: ${e.reason}`}`);
        return { offered: [], error: e.reason };
      }
      if (client && clients.get(s.name) === client) clients.delete(s.name);
      const desk = s.desk ? { desk: true } : {};
      if (e instanceof DeskSecretRefused) {
        emit("tools", { server: s.name, trusted: s.trusted, ...desk, offered: [], refused: [], containment: { mode: how.mode, origin: how.origin }, error: e.reason });
        log(`outside MCP ${s.name}: not offered, ${e.message}`);
        return { offered: [], error: e.reason };
      }
      const containment = e?.refused ? { mode: "refused", problems: [`the launcher refused it: ${e.refused}`] } : { mode: how.mode };
      emit("tools", { server: s.name, trusted: s.trusted, ...who, ...desk, offered: [], refused: [], containment, error: String(e?.message || e) });
      log(`outside MCP ${s.name}: ${e?.message || e}`);
      return { offered: [], error: String(e?.message || e) };
    }
  }

  /** The person servers will not connect in this gateway: one row each, with why. */
  function personUnavailable(reason) {
    if (personStarted) return;
    personStarted = true;
    for (const s of personServers) {
      emit("tools", { server: s.name, trusted: s.trusted, auth: "person", uid: null, offered: [], refused: [], containment: { mode: "remote", origin: new URL(s.url).origin }, error: reason });
      log(`outside MCP ${s.name}: not started, ${reason}`);
    }
  }

  function refuse(record, why) {
    emit("call", { ...record, decision: "refused", reasons: [...record.reasons, why] });
    return { isError: true, content: [{ type: "text", text: `[GAS blocked this call to ${record.offered}: ${REFUSALS[why]}. Nothing was sent.]` }] };
  }

  /** `toolUseId` is the harness's id for the call, the key its result is
   *  recorded under on the inference path (llm.ingress); `trace` its turn's. */
  async function call(offered, args = {}, { toolUseId = null, trace = null, channelLeaseId = null } = {}) {
    const entry = tools.get(offered);
    const argsText = JSON.stringify(args ?? {});
    const tainted = isTainted();
    const record = {
      server: entry?.server ?? null,
      tool: entry?.name ?? null,
      offered,
      tool_use_id: typeof toolUseId === "string" && toolUseId ? toolUseId.slice(0, 256) : null,
      tainted,
      ...personFields(entry?.person),
      args_digest: ingressDigest(argsText),
      args_chars: argsText.length,
      reasons: [],
      rule_ids: [],
    };
    if (!entry) return refuse(record, "unknown_tool");
    if (entry.withdrawn) return refuse(record, "withdrawn");
    let admission;
    if (admitCall) {
      if (tainted && !entry.trusted) return refuse(record, "tainted");
      if (argsText.length > MAX_ARGS_CHARS) return refuse(record, "too_large");
      try {
        // Send the same JSON value that is checked, even if the caller
        // changes its object while an approval or consult is outstanding.
        args = JSON.parse(argsText);
        admission = await admitCall(offered, entry, args, channelLeaseId);
      } catch {
        log(`outside MCP ${offered}: admission failed`);
        return refuse(record, "not_granted");
      }
      Object.assign(record, admission?.fields ?? {});
      if (!admission?.ok) return refuse(record, REFUSALS[admission?.why] ? admission.why : "not_granted");
    } else {
      if (!granted(offered, entry)) return refuse(record, "not_granted");
      if (tainted && !entry.trusted) return refuse(record, "tainted");
    }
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
    if (entry.withdrawn || tools.get(offered) !== entry) return refuse(record, "withdrawn");
    if (isTainted() && !entry.trusted) return refuse(record, "tainted");
    if (admission) {
      try {
        if (JSON.stringify(args) !== argsText || admission.recheck() !== true) return refuse(record, "not_granted");
      } catch {
        return refuse(record, "not_granted");
      }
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
      // The audit rendering joins blocks and stringifies non-text results.
      // Only one complete text document can supply own-record evidence.
      if (admission?.observe && res.isError !== true && Array.isArray(res.content) && res.content.length === 1 &&
          res.content[0]?.type === "text" && typeof res.content[0].text === "string") {
        try {
          admission.observe(res.content[0].text);
        } catch {
          log(`outside MCP ${offered}: result observer failed`);
        }
      }
      return { content: res.content ?? [], isError: res.isError === true };
    } catch (e) {
      if (e instanceof PersonTokenRefused) {
        emit("call", { ...record, decision: "failed", reason: e.reason, latency_ms: Math.round(performance.now() - started) });
        return { isError: true, content: [{ type: "text", text: personNotice(entry.server, e.reason) }] };
      }
      emit("call", { ...record, decision: "failed", reason: String(e?.message || e), latency_ms: Math.round(performance.now() - started) });
      return { isError: true, content: [{ type: "text", text: `[the outside server ${entry.server} failed: ${e?.message || e}]` }] };
    }
  }

  return {
    /** Connects every server but the person servers, which wait for startPerson. Desk servers queued by add() connect here too. */
    start: () => {
      if (startGate) return startGate;
      for (const s of personServers) log(`outside MCP ${s.name}: signs in per person; connects once the session's user is known`);
      const wave = [...servers.filter((s) => s.auth !== "person"), ...deskServers];
      startGate = Promise.all(wave.map((s) => launch(s))).then(() => {});
      return startGate;
    },
    /**
     * A desk server (gateway/desk_mcp.js). Before start(), it waits with the
     * others. Once start() has run, this server is connected now, and the next
     * tool list offers it. The gateway is not restarted.
     */
    add: async (s, { strict = false, gate = null } = {}) => {
      if (servers.some((x) => x.name === s.name)) throw namedError("operator_server", `${s.name} is an operator server`, 403);
      if (deskServers.some((x) => x.name === s.name)) throw namedError("already_listed", `${s.name} is already listed`, 409);
      deskServers.push(s);
      if (!startGate) return { pending: true, offered: [] };
      const result = await launch(s, { strict, gate, live: () => deskServers.includes(s) });
      if (result?.refused) {
        const at = deskServers.indexOf(s);
        if (at >= 0) deskServers.splice(at, 1);
        return { pending: false, offered: [], refused: result.refused };
      }
      return {
        pending: false,
        offered: result?.offered ?? [],
        refusedTools: result?.refusedTools ?? [],
        ...(result?.error ? { error: result.error } : {}),
      };
    },
    /** The rules on a desk entry's text (gateway/desk_mcp.js deskEntryText): null without a consult. */
    screen: (text) => rulesVerdict(text, contentConsult),
    /** Drops a desk server and withdraws the tools it offered. An operator server is refused. An add still connecting keeps nothing. */
    remove: async (name) => {
      if (servers.some((s) => s.name === name)) throw namedError("operator_server", `${name} is an operator server`, 403);
      const at = deskServers.findIndex((s) => s.name === name);
      if (at >= 0) deskServers.splice(at, 1);
      launched.delete(name);
      const client = clients.get(name);
      if (client) {
        clients.delete(name);
        await client.close?.().catch(() => {});
      }
      for (const [offered, entry] of tools) {
        if (entry.server !== name || entry.withdrawn) continue;
        entry.withdrawn = "removed";
        emit("tools", { server: name, withdrawn: { tool: entry.name, offered, digest: entry.digest, now: null, why: "removed" } });
        log(`outside MCP ${name}: ${entry.name} withdrawn (removed)`);
      }
    },
    /** Connects the person servers as `uid`, the session's user the kernel named, once. Resolves { signin_required }. */
    startPerson: async ({ uid }) => {
      if (!personToken) {
        personUnavailable("no_credential_proxy");
      } else if (!personStarted) {
        personStarted = true;
        await Promise.all(personServers.map((s) => start1(s, { uid })));
      }
      return { signin_required: [...signin] };
    },
    personUnavailable,
    /** Person servers not offered because the session's user has not signed in to them. */
    signinRequired: () => [...signin],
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
