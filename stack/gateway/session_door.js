// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The session door: who started this gateway's session, as the kernel says.
//
// GATEWAY_SESSION_DOOR names a unix socket. With it set, the session does not
// start until someone asks for it there. The gateway reads that caller's uid
// from the kernel (SO_PEERCRED, shared/peercred.js: the mail applier reads its
// confirm socket's caller the same way, and the sandbox helper its control
// socket's), looks the uid up in the user database and binds the session to
// that account: identity.user_source "kernel", identity.uid, and the root
// lease's principal_uid. Nothing in the session runs before that: model calls
// and /mcp are refused with session_not_started, and the session microVM's
// harness starts only after it.
//
// One gateway is one session, so the first caller owns it. The same uid asking
// again gets the same session; any other is refused, and the refusal is
// recorded (axis.session_door). AXIS_USER, when set, names the one account
// that may start it (the installed services set the desk user). Root never
// may, and in the system layout neither may the gateway's own account: neither
// is a person.
//
//   POST /session/start   start the session, or get it again: 200 with
//                         { session, user, uid, user_source, lease_id, campaign_id },
//                         and `unbound` { code, candidates } while it has no
//                         work-root: beside live work of the user's, a start binds
//                         none (resume_unresolved) and names that work. The body
//                         is empty or {"new_work": true}: AXIS_NEW_WORK for this
//                         start, which the gateway's configuration cannot carry,
//                         so a new work-root beside the live ones. A start that
//                         bound none may be asked again with it; a session that
//                         has its work answers 409 session_has_work. Which root
//                         to resume is still the configuration's (AXIS_LEASE_ID).
//   GET  /session         the session's state, and `you`: the uid the kernel
//                         names for the caller and its account. Changes nothing.
//
// The socket is 0600, or 0660 under GATEWAY_SESSION_DOOR_GID: the group is who
// may reach the door; the kernel's uid is who they are.

import { createServer, request } from "node:http";
import { chmodSync, chownSync, mkdtempSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LAYOUT, layoutMode } from "../shared/gas_layout.js";
import { accountForUid } from "../shared/identity_utils.js";
import { peercredHelper, readPeerCred } from "../shared/peercred.js";

const MAX_BODY = 1024;

export const DOOR_REFUSALS = Object.freeze([
  "peer_unreadable",
  "peer_is_root",
  "peer_is_the_gateway",
  "peer_has_no_account",
  "user_mismatch",
  "session_belongs_to_another_user",
]);

/**
 * Asks a session door, as this process: POST /session/start (start: true, and
 * newWork for new work) or GET /session. Resolves { status, body }; rejects
 * when the door cannot be reached or does not answer within timeoutMs (a start
 * waits for the session to start, the session microVM's boot included).
 */
export function askSessionDoor(path, { start = false, newWork = false, timeoutMs = 120_000 } = {}) {
  const ask = start && newWork ? JSON.stringify({ new_work: true }) : "";
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: path,
        // One connection per ask: a pooled one outlives a gateway restarted at the same path.
        agent: false,
        method: start ? "POST" : "GET",
        path: start ? "/session/start" : "/session",
        ...(ask ? { headers: { "content-type": "application/json", "content-length": Buffer.byteLength(ask) } } : {}),
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let body = null;
          try {
            body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {
            /* not JSON */
          }
          resolve({ status: res.statusCode, body });
        });
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`the session door did not answer within ${timeoutMs} ms`)));
    req.on("error", reject);
    if (ask) req.end(ask);
    else req.end();
  });
}

/** A start's body: empty, {} or { new_work: boolean }. */
function startAsk(body) {
  if (body === "") return { newWork: false };
  let ask;
  try {
    ask = JSON.parse(body);
  } catch {
    return { error: "bad_body" };
  }
  if (!ask || typeof ask !== "object" || Array.isArray(ask)) return { error: "bad_body" };
  if (Object.keys(ask).some((k) => k !== "new_work")) return { error: "unknown_field" };
  if (ask.new_work !== undefined && typeof ask.new_work !== "boolean") return { error: "bad_body" };
  return { newWork: ask.new_work === true };
}

/** The door's settings, or null without GATEWAY_SESSION_DOOR. Throws on a gid that is not one. */
export function sessionDoorFromEnv(env = process.env) {
  const path = String(env.GATEWAY_SESSION_DOOR || "").trim();
  if (!path) return null;
  const rawGid = String(env.GATEWAY_SESSION_DOOR_GID || "").trim();
  const gid = rawGid === "" ? null : Number(rawGid);
  if (gid !== null && (!Number.isInteger(gid) || gid < 0)) {
    throw new Error(`GATEWAY_SESSION_DOOR_GID ${rawGid} is not a gid`);
  }
  return {
    path,
    gid,
    deskUser: String(env.AXIS_USER || "").trim() || null,
    refuseOwnUid: layoutMode(env) !== LAYOUT.user,
  };
}

/**
 * @param {{
 *   config: ReturnType<typeof sessionDoorFromEnv>,
 *   identity: import("./tool_plane/identity.js").SessionIdentity,
 *   // The session's start (ensureSession), asked again on a later start; resolves
 *   // with its work-root's answer (commitLineageStart), or null without a ledger.
 *   start: (ask: { newWork: boolean, first: boolean }) => Promise<{ ok: boolean, code?: string, candidates?: { lease_id: string }[] }|null|void>,
 *   onBound?: (who: { uid: number, user: string, pid: number|null }) => void,
 *   record?: (refused: object) => void, // a refused start, for the ledger
 *   log?: (...args: unknown[]) => void,
 *   readPeer?: ((socket: unknown) => { uid: number, gid?: number, pid?: number }|null)|null,
 *   lookupAccount?: (uid: number) => { name: string }|null,
 *   ownUid?: number|null,
 *   env?: Record<string, string|undefined>,
 * }} opts  readPeer and lookupAccount replace the kernel and the user database in tests.
 */
export function createSessionDoor({
  config,
  identity,
  start,
  onBound = () => {},
  record = () => {},
  log = () => {},
  readPeer = null,
  lookupAccount = accountForUid,
  ownUid = typeof process.getuid === "function" ? process.getuid() : null,
  env = process.env,
}) {
  let release;
  const bound = new Promise((resolve) => {
    release = resolve;
  });
  let startedBy = null;
  let askedNewWork = false;
  let unbound = null; // why the last start bound no work-root
  let server = null;
  let helperDir = null;
  let bin = null;

  function peerOf(socket) {
    if (readPeer) return readPeer(socket);
    const peer = readPeerCred(socket, bin);
    return peer && !peer.skipped ? peer : null;
  }

  function sessionView() {
    return {
      session: identity.session,
      user: identity.user,
      uid: identity.uid,
      user_source: identity.userSource,
      lease_id: identity.lineageBound ? identity.lineage.lease_id : null,
      campaign_id: identity.lineageBound ? identity.lineage.campaign_id ?? null : null,
      ...(unbound && !identity.lineageBound ? { unbound } : {}),
    };
  }

  function refusalFor(peer, account) {
    if (!peer || !Number.isInteger(peer.uid) || peer.uid < 0) return "peer_unreadable";
    if (peer.uid === 0) return "peer_is_root";
    if (config.refuseOwnUid && peer.uid === ownUid) return "peer_is_the_gateway";
    if (startedBy && startedBy.uid !== peer.uid) return "session_belongs_to_another_user";
    if (!account) return "peer_has_no_account";
    if (config.deskUser && account.name !== config.deskUser) return "user_mismatch";
    return null;
  }

  async function readBody(req) {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > MAX_BODY) return null;
      chunks.push(c);
    }
    return Buffer.concat(chunks).toString("utf8").trim();
  }

  async function handle(req, res) {
    const reply = (status, body) => {
      const text = JSON.stringify(body);
      res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
      res.end(text);
    };
    const url = (req.url || "").split("?")[0];
    if (url !== "/session" && url !== "/session/start") return reply(404, { error: "not_found" });
    const body = await readBody(req);
    const peer = peerOf(req.socket);
    const account = peer && Number.isInteger(peer.uid) && peer.uid >= 0 ? lookupAccount(peer.uid) : null;
    if (url === "/session") {
      if (req.method !== "GET") return reply(405, { error: "method_not_allowed" });
      const you = { uid: peer?.uid ?? null, user: account?.name ?? null };
      return reply(200, startedBy ? { started: true, ...sessionView(), you } : { started: false, session: identity.session, you });
    }
    if (req.method !== "POST") return reply(405, { error: "method_not_allowed" });
    if (body === null) return reply(413, { error: "body_too_large" });
    const ask = startAsk(body);
    if (ask.error) return reply(400, { error: ask.error });
    const why = refusalFor(peer, account);
    if (why) {
      const refused = { reason: why, peer_uid: peer?.uid ?? null, peer_pid: peer?.pid ?? null, peer_user: account?.name ?? null };
      log(`session door refused uid ${refused.peer_uid ?? "?"} (pid ${refused.peer_pid ?? "?"}): ${why}`);
      try {
        record(refused);
      } catch (e) {
        log("session door record failed:", e.message || e);
      }
      return reply(403, { error: why });
    }
    if (ask.newWork && identity.lineageBound) {
      return reply(409, { error: "session_has_work", lease_id: identity.lineage.lease_id });
    }
    const first = !startedBy;
    if (first) {
      identity.bindKernelUser({ uid: peer.uid, user: account.name });
      startedBy = { uid: peer.uid, user: account.name, pid: Number.isInteger(peer.pid) ? peer.pid : null };
      askedNewWork = ask.newWork;
      log(`session ${identity.session} started by ${account.name} (uid ${peer.uid}, pid ${startedBy.pid ?? "?"})${ask.newWork ? ", for new work" : ""}`);
      onBound(startedBy);
      release(startedBy);
    } else if (ask.newWork) {
      log(`session ${identity.session}: ${account.name} asked for new work`);
    }
    let started;
    try {
      started = await start({ newWork: ask.newWork, first });
    } catch (e) {
      return reply(500, { error: "session_start_failed", detail: String(e?.message || e) });
    }
    unbound =
      started && started.ok === false && !identity.lineageBound
        ? { code: started.code ?? null, candidates: (started.candidates || []).map((c) => c?.lease_id).filter(Boolean) }
        : null;
    if (unbound) log(`session ${identity.session} has no work: ${unbound.code}${unbound.candidates.length ? ` (live: ${unbound.candidates.join(", ")})` : ""}`);
    return reply(200, sessionView());
  }

  return {
    path: config.path,
    /** Resolves with { uid, user, pid } once the session's user is bound. */
    bound,
    isBound: () => startedBy !== null,
    startedBy: () => startedBy,
    /** Whether the start that bound the session asked for new work. */
    askedNewWork: () => askedNewWork,
    async listen() {
      if (!readPeer && process.platform === "linux") {
        if (!String(env.GAS_PEERCRED_BIN || "").trim()) helperDir = mkdtempSync(join(tmpdir(), "gas-peercred-"));
        bin = peercredHelper(env, helperDir);
      }
      try {
        unlinkSync(config.path);
      } catch {
        /* absent */
      }
      server = createServer((req, res) => {
        handle(req, res).catch((e) => {
          if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
          try {
            res.end(JSON.stringify({ error: String(e?.message || e) }));
          } catch {
            /* closed */
          }
        });
      });
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(config.path, resolve);
      });
      if (process.platform !== "win32") {
        if (config.gid !== null) chownSync(config.path, -1, config.gid);
        chmodSync(config.path, config.gid !== null ? 0o660 : 0o600);
      }
      log(`session door ${config.path}${config.gid !== null ? ` (gid ${config.gid})` : ""}`);
    },
    async close() {
      if (server) await new Promise((resolve) => server.close(() => resolve()));
      server = null;
      if (process.platform !== "win32") {
        try {
          unlinkSync(config.path);
        } catch {
          /* absent */
        }
      }
      if (helperDir) rmSync(helperDir, { recursive: true, force: true });
      helperDir = null;
    },
  };
}
