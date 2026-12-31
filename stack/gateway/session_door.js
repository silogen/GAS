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
// harness and the outside MCP servers start only after it.
//
// One gateway is one session, so the first caller owns it. The same uid asking
// again gets the same session; any other is refused, and the refusal is
// recorded (axis.session_door). Who may start it is read on every start:
// GATEWAY_DESK_USERS_FILE (the installed services' desk users, so another desk
// user is accepted without restarting the gateway), or AXIS_USER when that
// file is unset. Root never may, and in the system layout neither may the
// gateway's own account: neither is a person.
//
//   POST /session/start   start the session, or get it again: 200 with
//                         { session, user, uid, user_source, lease_id, campaign_id },
//                         and `unbound` { code, candidates } while it has no
//                         work-root: beside live work of the user's, a start binds
//                         none (resume_unresolved) and names that work. The body
//                         is empty, {"new_work": true} or {"resume": "<lease>"},
//                         either with "ceiling": ["<row>", ...], the rows the
//                         work may reach, as the catalog's session block lets its
//                         starter choose (shared/session_ceiling.js); a resume
//                         must name what the work started with.
//                         new_work is AXIS_NEW_WORK for this start, which the
//                         gateway's configuration cannot carry: a new work-root
//                         beside the live ones. resume presents that lease for
//                         this start, as AXIS_LEASE_ID would, and binds it only if
//                         the work is the caller's (principal_mismatch otherwise,
//                         recorded). A start that bound none may be asked again
//                         with either; a session that has its work answers 409
//                         session_has_work, unless resume names that work, and
//                         session_has_rows (with the work's `ceiling`) when
//                         `ceiling` names other rows than it started with. Once
//                         that work is no longer active (an approver's stop, a
//                         revoke, its expiry or its completion), the answer has
//                         `work_ended` { lease_id, state, stopped? }: the
//                         session takes no other work.
//   GET  /session/start   check whether a start can be attempted, without
//                         binding the session or starting work. Both methods
//                         answer 503 session_ending during shutdown.
//   GET  /session         the session's state, and `you`: the uid the kernel
//                         names for the caller and its account. Once started,
//                         only the uid that started it sees the state; any
//                         other caller gets { started: true, you }. Changes
//                         nothing.
//   GET  /session/work    the caller's own work this session could resume, as
//                         a start would offer it, the last active first:
//                         { you, work: [{ lease_id, started_at, last_active,
//                         expires_at, this_session }] }. Refused as a start
//                         would be, not recorded; 503 work_unavailable without
//                         a ledger. Changes nothing.
//   POST /session/terminal?rows=R&cols=C, Upgrade: gas-terminal
//                         the session's harness's terminal, for the uid that
//                         started the session: the gateway checks the attach
//                         with the broker (gateway/door_terminal.js) and then
//                         switches the connection (101), which carries what the
//                         sandbox helper's attach_terminal carries: one answer
//                         line, then terminal frames. Refused, and recorded,
//                         before the switch.
//   POST /session/project          the developer's checkout, as frames
//                         (shared/project_tree.js), into the work-root's
//                         directory before its first turn (gateway/project_door.js).
//   GET  /session/project/manifest the work head's files that may leave it;
//                         409 while the sandbox has files the host lacks
//                         (head_not_synced, sandbox_lost), or while files a
//                         session changed after outside content tainted it
//                         are not cleared (work_tainted).
//   POST /session/project/files    {"paths": [...], "generation"?: n}: those files,
//                         as frames; of the staged head's generation n, the one
//                         the manifest named (409 generation_gone when it never
//                         had it).
//   GET  /session/project/review/manifest, POST /session/project/review/files
//                         the same, for a review directory, not a checkout
//                         (session_door.mjs project review --into DIR): under a
//                         taint each is checked for the catalog's tainted_exits
//                         review, not pull, and no receipt follows.
//   POST /session/project/landed   what one pull did in the checkout, as the
//                         client reports it (counts and digests), for the ledger,
//                         and the files it kept, for the model.
//   GET  /session/project/staging  with GAS_TURN_STAGING=on, the work's head
//                         generation and its stagings (gateway/staging_plane.js):
//                         { root, generation, diverged: [{ path, reason,
//                         generation }], diverged_count, stagings: [{ id,
//                         session, turn, parked, open_here, base_generation,
//                         files, tainted, release: { approval_id, state, by,
//                         decided_by, decided_role, decided_at } | null }], backups: [{ id,
//                         kind, lease_id, staging_id, turn, files, tainted, at }] }.
//                         diverged: the files a pull kept your version of.
//   POST /session/project/staging/release  {"id": ...}: that staging onto the
//                         head, as the release tool would (outcome, files, text);
//                         a marked one, or any while the session is tainted,
//                         answers awaiting_approval (approval_id) and waits for
//                         an approver.
//                         Under GAS_PROFILE=dev it waits for the session's
//                         developer too, with no approver service as well:
//   POST /session/project/staging/show     {"id": ...}: its held release's
//                         changes and a digest binding them to this request;
//                         with "file" and that "digest": that file's whole
//                         diff (404 no_file, 409 wrong_digest on replacement).
//   POST /session/project/staging/approve  {"id": ..., "digest": ...}: that
//                         release, landing if the staging still holds exactly
//                         those changes (approval_stale otherwise); 409
//                         wrong_digest for any other digest.
//   POST /session/project/staging/deny     {"id": ..., "digest": ...}: that release refused;
//                         the staging is kept. These three answer 403 not_dev
//                         under production, 403 approver_hold while an
//                         approver holds the work's releases, and 409
//                         not_held when no release of that staging waits.
//   POST /session/project/staging/discard  {"id": ...}: that staging set aside.
//   POST /session/project/staging/export   {"id": ...}: that backup's files
//                         ({ path, exec, sha256, content (base64) } or
//                         { path, deleted }); 413 too_large past 32 MiB.
//                         409 staging_off with GAS_TURN_STAGING=off; 404
//                         no_staging, no_backup.
//                         These, for the uid that started the session only;
//                         a refusal is recorded (route "project").
//
// Both answers list `signin_required` [{ server, command }]: the outside MCP
// servers ("auth": "person", gateway/outside_mcp.js) whose tools this session
// does not offer, because its user has not signed in to them, and what they
// run on the host to sign in.
//
// Both answers also carry `held` while the current turn is held for an
// approver, or was approved and is still the current turn: { turn, envelope,
// category, state (pending, approved, denied, expired, no_approver,
// too_many_rows, stale, epoch_changed, mint_failed), approval_id, since, decided_by, decided_at,
// waiting (calls waiting for the decision), note (what the model is told), and
// for a turn held because the classifier's cross-check did not confirm it, why
// ("cross_check"), other (the cross-check's pick) and failed }.
// So the session's user sees the hold without the model; holdLine words it
// (scripts/session_door.mjs status | watch).
//
// Both answers say `ends_with_harness: true` when the session ends once the
// harness on the door's terminal exits (GAS_SESSION_ENDS_WITH_HARNESS): the
// next start then reaches a new gateway, with a new session.
//
// They also carry `services` [{ service_id, url, lease_id, opened_at }]: the
// services open_service opened (gateway/service_tool.js), each with its link,
// which carries the service's token. Only the uid that started the session
// gets it; the model never does. An attached terminal says each link once.
//
// And `not_landed` [{ path, why }]: what the agent changed that no sync-back
// brought out of the session (.envrc, a link, ...; gateway/landing_notes.js),
// which the model is told in its next tool result. An attached terminal says
// each once.
//
// The socket is 0600, or 0660 under GATEWAY_SESSION_DOOR_GID: the group is who
// may open the door; the kernel's uid is who they are; the desk-user list is
// which of them may start the session.
//
// One door per path. listen() refuses a path where a door answers, another
// gateway's session, and a path that holds anything but a socket; a socket no
// one answers on, a door its gateway left behind, it replaces. close() removes
// the path only while it is still this door's socket.

import { createHash, randomBytes } from "node:crypto";
import { createServer, request } from "node:http";
import { connect } from "node:net";
import { chmodSync, chownSync, linkSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { LAYOUT, layoutMode } from "../shared/gas_layout.js";
import { accountForUid } from "../shared/identity_utils.js";
import { peercredHelper, readPeerCred } from "../shared/peercred.js";
import { parseCeiling } from "../shared/session_ceiling.js";
import { safeLeaseId } from "../shared/state_namespace.js";
import { readFrames, writeFrames } from "../shared/project_tree.js";
import { safeTarget } from "../shared/turn_staging.js";

const MAX_BODY = 1024;
const DESK_BODY = 32 * 1024;
const MAX_PATHS_BODY = 64 * 1024 * 1024;
// The counts and digests, and the kept files' names (project_client.js keptPaths).
const MAX_RECEIPT_BODY = 40 * 1024;
/** A staging's id (shared/turn_staging.js). */
const STAGING_ID = /^[0-9a-z][0-9a-z-]{0,63}$/;
export const TERMINAL_UPGRADE = "gas-terminal";
export const FRAMES_TYPE = "application/x-gas-frames";
const STATUS_TEXT = { 400: "Bad Request", 403: "Forbidden", 404: "Not Found", 409: "Conflict" };

export const DOOR_REFUSALS = Object.freeze([
  "peer_unreadable",
  "peer_is_root",
  "peer_is_the_gateway",
  "peer_has_no_account",
  "user_mismatch",
  "session_belongs_to_another_user",
  "desk_users_missing",
  "desk_users_unreadable",
]);

/** A session's `held` in one line, for its user. */
export function holdLine(held) {
  if (!held) return "no turn is held for approval";
  const what = `${held.envelope}${held.category ? ` (${held.category})` : ""}`;
  const by = `${held.decided_by ? ` by ${held.decided_by}` : ""}${held.decided_at ? ` at ${held.decided_at}` : ""}`;
  const unconfirmed =
    held.why === "cross_check"
      ? held.failed
        ? `, as the cross-check of ${held.category ?? held.envelope} failed`
        : `, as the cross-check did not confirm ${held.category ?? held.envelope} (it picked ${held.other ?? "no row"})`
      : "";
  switch (held.state) {
    case "pending": {
      const n = held.waiting || 0;
      const waiting = n ? `; ${n} call${n === 1 ? "" : "s"} waiting for the decision` : "";
      return `turn ${held.turn} asks for ${what}: held for approval${held.since ? ` since ${held.since}` : ""}${unconfirmed}${waiting}`;
    }
    case "approved":
      return `turn ${held.turn}: ${what} approved${by}`;
    case "denied":
      return `turn ${held.turn}: ${what} denied${by}${unconfirmed}: the turn stays ReadOnly`;
    case "no_approver":
      return `turn ${held.turn} asks for ${what}${unconfirmed}, which needs an approver, and no approver service is set: the turn stays ReadOnly`;
    case "too_many_rows":
      return `turn ${held.turn} asks for ${what}, which needs more rows approved than an approver is shown at once: the turn stays ReadOnly; ask for them in separate turns`;
    default:
      return `turn ${held.turn}: ${what} not approved (${held.state})${by}${unconfirmed}: the turn stays ReadOnly`;
  }
}

const DESK_USER_NAME = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;

/** Names in a desk-users file: one account per line, `#` comments and blank
 *  lines ignored, first occurrence kept. `{ error }` when a line is not one
 *  account name, or the text names nobody. */
export function deskUserNames(text) {
  const names = [];
  for (const raw of String(text).split("\n")) {
    const s = raw.trim();
    if (!s || s.startsWith("#")) continue;
    if (!DESK_USER_NAME.test(s)) return { error: "desk_users_unreadable" };
    if (!names.includes(s)) names.push(s);
  }
  if (!names.length) return { error: "desk_users_missing" };
  return { names };
}

/** The accounts that may start a session, from the desk-users file. A missing
 *  file is `desk_users_missing`; anything else it cannot be read as is
 *  `desk_users_unreadable`. */
export function loadDeskUsers(file) {
  let text;
  try {
    text = readFileSync(file, "utf8");
  } catch (e) {
    return { error: e.code === "ENOENT" ? "desk_users_missing" : "desk_users_unreadable" };
  }
  return deskUserNames(text);
}

/** What a terminal's title says of `held` while it waits for a decision; null otherwise. */
export function holdTitle(held) {
  if (held?.state !== "pending") return null;
  const n = held.waiting || 0;
  return `turn ${held.turn} held for approval of ${held.envelope}${n ? `, ${n} waiting` : ""}`;
}

/** One hold's decision, once: a new turn, approval or state is a new one. */
export const holdKey = (held) => (held ? `${held.turn} ${held.approval_id ?? ""} ${held.state}` : null);

/**
 * What an attached terminal says of the session's state `body` that it has
 * not said yet (`seen`, from the last call): why the turn runs ReadOnly when
 * no catalog row made it so, once a turn, and each new decision on the turn's
 * hold; on attach (`first`) only a hold still waiting, not one decided before;
 * each service's link once, while it is open; and each file the agent
 * changed that did not come out of the session, once.
 * @returns {{ notices: string[], seen: { classification: string|null, hold: string|null, services: string[], notLanded: string[] } }}
 */
export function doorNotices(body, seen = null, { first = false } = {}) {
  const classification = body?.classification ?? null;
  const held = body?.held ?? null;
  const hold = holdKey(held);
  const notices = [];
  if (classification && classification !== seen?.classification) notices.push(classification);
  if (held && hold !== seen?.hold && (!first || held.state === "pending")) notices.push(holdLine(held));
  const open = Array.isArray(body?.services) ? body.services.filter((s) => typeof s?.url === "string") : [];
  for (const s of open) {
    if (!seen?.services?.includes(s.url)) notices.push(`service ${s.service_id} is open: ${s.url}`);
  }
  const notLanded = Array.isArray(body?.not_landed) ? body.not_landed.filter((f) => typeof f?.path === "string") : [];
  for (const f of notLanded) {
    if (!seen?.notLanded?.includes(f.path)) notices.push(`not in your checkout: ${f.path} (${f.why})`);
  }
  return { notices, seen: { classification, hold, services: open.map((s) => s.url), notLanded: notLanded.map((f) => f.path) } };
}

/** A pull's conflicts in one line: the developer's files it did not overwrite, and where the rest is. */
export function keptLine(conflicts, log) {
  const first = conflicts.slice(0, 2).map((c) => `${c.path} (${c.reason})`);
  const more = conflicts.length > 2 ? ` and ${conflicts.length - 2} more` : "";
  return `kept yours: ${first.join(", ")}${more}, the agent's edit not written${log ? `; log ${log}` : ""}`;
}

/**
 * Asks a session door, as this process: POST /session/start (start: true, with
 * newWork for new work or resume for a lease to resume), GET /session/start
 * (checkStart: true), GET /session/work (work: true) or GET /session.
 * Resolves { status, body }; rejects when the door cannot be reached or does
 * not answer within timeoutMs (a start waits for the session to start, the
 * session microVM's boot included).
 */
export function askSessionDoor(path, { start = false, checkStart = false, work = false, newWork = false, resume = null, ceiling = null, timeoutMs = 120_000 } = {}) {
  const fields = { ...(newWork ? { new_work: true } : {}), ...(resume ? { resume } : {}), ...(Array.isArray(ceiling) ? { ceiling } : {}) };
  const ask = start && Object.keys(fields).length ? JSON.stringify(fields) : "";
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: path,
        // One connection per ask: a pooled one outlives a gateway restarted at the same path.
        agent: false,
        method: start ? "POST" : "GET",
        path: start || checkStart ? "/session/start" : work ? "/session/work" : "/session",
        ...(ask ? { headers: { "content-type": "application/json", "content-length": Buffer.byteLength(ask) } } : {}),
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("error", reject);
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

/** list, add or remove a desk MCP server (gateway/desk_mcp.js). Same answer shape as askSessionDoor. */
export function askDeskMcp(path, { op, body = null, timeoutMs = 120_000 } = {}) {
  const method = op === "list" ? "GET" : "POST";
  const urlPath = op === "remove" ? "/session/mcp/remove" : "/session/mcp";
  const ask = op === "list" ? "" : JSON.stringify(body ?? {});
  return new Promise((resolve, reject) => {
    const req = request(
      {
        socketPath: path,
        agent: false,
        method,
        path: urlPath,
        ...(ask ? { headers: { "content-type": "application/json", "content-length": Buffer.byteLength(ask) } } : {}),
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let parsed = null;
          try {
            parsed = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {
            /* not JSON */
          }
          resolve({ status: res.statusCode, body: parsed });
        });
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`the session door did not answer within ${timeoutMs} ms`)));
    req.on("error", reject);
    if (ask) req.end(ask);
    else req.end();
  });
}

/** "list", "add", "remove", "method" (the path, wrong verb), or null. */
function deskOp(method, url) {
  if (url !== "/session/mcp" && url !== "/session/mcp/remove") return null;
  if (url === "/session/mcp" && method === "GET") return "list";
  if (url === "/session/mcp" && method === "POST") return "add";
  if (url === "/session/mcp/remove" && method === "POST") return "remove";
  return "method";
}

/** The add or remove body, or { error }. Add's fields are checked by desk_mcp.js. */
function parseDeskBody(op, raw) {
  if (!raw) return { error: "bad_body" };
  let ask;
  try {
    ask = JSON.parse(raw);
  } catch {
    return { error: "bad_body" };
  }
  if (!ask || typeof ask !== "object" || Array.isArray(ask)) return { error: "bad_body" };
  if (op === "remove") {
    if (Object.keys(ask).some((k) => k !== "name") || typeof ask.name !== "string" || !ask.name) return { error: "bad_body" };
    return { body: { name: ask.name } };
  }
  return { body: ask };
}

/**
 * Opens the session's terminal at its door, as this process. Resolves
 * { socket, head } once the gateway switches the connection; what follows is
 * what the sandbox helper's attach_terminal sends (client/terminal.js
 * readAnswer, with `head` as what was read already). Rejects with the door's
 * refusal as the error's code, or when the door cannot be reached.
 */
export function openDoorTerminal(path, { rows, cols, timeoutMs = 120_000 } = {}) {
  return new Promise((resolve, reject) => {
    const req = request({
      socketPath: path,
      agent: false,
      method: "POST",
      path: `/session/terminal?rows=${rows}&cols=${cols}`,
      headers: { connection: "Upgrade", upgrade: TERMINAL_UPGRADE },
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`the session door did not answer within ${timeoutMs} ms`)));
    req.on("upgrade", (_res, socket, head) => {
      req.setTimeout(0);
      socket.setTimeout(0);
      resolve({ socket, head });
    });
    req.on("response", (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        let body = null;
        try {
          body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        } catch {
          /* not JSON */
        }
        const code = body?.error ?? null;
        reject(Object.assign(new Error(code ?? `HTTP ${res.statusCode}`), { status: res.statusCode, code }));
      });
    });
    req.on("error", reject);
    req.end();
  });
}

/** One request to a door's project route. `send(req)` writes the body and
 *  ends it; `onResponse(res)` reads a 200 answer. Rejects with the door's
 *  refusal as the error's code. */
function projectRequest(path, { method, route, type = null, send = (req) => req.end(), onResponse, timeoutMs = 600_000 }) {
  return new Promise((resolve, reject) => {
    const req = request(
      { socketPath: path, agent: false, method, path: route, headers: type ? { "content-type": type } : {} },
      (res) => {
        if (res.statusCode === 200) {
          Promise.resolve(onResponse(res)).then(resolve, reject);
          return;
        }
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          let body = null;
          try {
            body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {
            /* not JSON */
          }
          const code = body?.error ?? `HTTP ${res.statusCode}`;
          reject(Object.assign(new Error(body?.detail ? `${code}: ${body.detail}` : code), { status: res.statusCode, code }));
        });
      },
    );
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`the session door did not answer within ${timeoutMs} ms`)));
    req.on("error", reject);
    Promise.resolve(send(req)).catch((e) => req.destroy(e));
  });
}

const jsonOf = async (res) => {
  const chunks = [];
  for await (const c of res) chunks.push(c);
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
};

/** Sends the files `rels` below `checkout` to the door's work-root, `content`
 *  (rel -> Buffer) in place of those files' bytes. Resolves the gateway's
 *  answer { lease_id, files, bytes, digest, skipped }. */
export function sendProject(path, checkout, rels, { content = null } = {}) {
  return projectRequest(path, {
    method: "POST",
    route: "/session/project",
    type: FRAMES_TYPE,
    send: async (req) => {
      await writeFrames(req, checkout, rels, { content });
      req.end();
    },
    onResponse: jsonOf,
  });
}

/** The work head's files that may leave it: { root, lease_id, files }. With
 *  `review`, for a review directory (project_door.js purpose review). */
export function projectManifest(path, { review = false } = {}) {
  return projectRequest(path, { method: "GET", route: review ? "/session/project/review/manifest" : "/session/project/manifest", onResponse: jsonOf });
}

/** Fetches `paths` from the work head, of `generation` when its manifest
 *  named one; each frame goes to `onFile` / `onGone` (readFrames). */
export function fetchProjectFiles(path, paths, onFile, onGone, { generation, review = false } = {}) {
  const body = JSON.stringify(generation === undefined || generation === null ? { paths } : { paths, generation });
  return projectRequest(path, {
    method: "POST",
    route: review ? "/session/project/review/files" : "/session/project/files",
    type: "application/json",
    send: (req) => req.end(body),
    onResponse: (res) => readFrames(res, { onFile, onGone }),
  });
}

/** Reports what one pull did in the checkout (project_door.js landed). */
export function reportProjectLanded(path, receipt) {
  const body = JSON.stringify(receipt);
  return projectRequest(path, {
    method: "POST",
    route: "/session/project/landed",
    type: "application/json",
    send: (req) => req.end(body),
    onResponse: jsonOf,
  });
}

/** GAS_TURN_STAGING=on: the work's head generation and stagings. */
export function projectStaging(path) {
  return projectRequest(path, { method: "GET", route: "/session/project/staging", onResponse: jsonOf });
}

/** Releases (`action` "release") or discards ("discard") staging `id`,
 *  exports ("export") backup `id`, or shows ("show", one `file`'s whole
 *  diff with it), approves or denies its held release by the `digest`
 *  returned for that request. */
export function projectStagingAction(path, action, id, digest = null, { file = null } = {}) {
  const page = action === "show" && file !== null;
  const body = JSON.stringify({
    id,
    ...(page ? { file } : {}),
    ...(action === "approve" || action === "deny" || page ? { digest } : {}),
  });
  return projectRequest(path, {
    method: "POST",
    route: `/session/project/staging/${["discard", "export", "show", "approve", "deny"].includes(action) ? action : "release"}`,
    type: "application/json",
    send: (req) => req.end(body),
    onResponse: jsonOf,
  });
}

/** Writes an exported backup's files below `into` (created if missing):
 *  each new, never through a link, each checked against its sha256. The
 *  removed ones are not written. Returns the paths written. */
export function writeBackup(into, files) {
  mkdirSync(into, { recursive: true, mode: 0o755 });
  const written = [];
  for (const f of files) {
    if (f.deleted) continue;
    const bytes = Buffer.from(String(f.content ?? ""), "base64");
    if (createHash("sha256").update(bytes).digest("hex") !== f.sha256) throw new Error(`${f.path}: content does not match its sha256`);
    const target = safeTarget(into, f.path);
    writeFileSync(target, bytes, { flag: "wx", mode: f.exec ? 0o755 : 0o644 });
    written.push(f.path);
  }
  return written;
}

function rowLabel(l) {
  try {
    const parsed = typeof l === "string" ? parseCeiling(l) : null;
    return parsed?.length === 1 && parsed[0] === l;
  } catch {
    return false;
  }
}

/** A start's body: empty, {}, { new_work: boolean } or { resume: lease id }, not
 *  both, and optionally { ceiling: [row labels] }, the rows the person asks
 *  the work to have (shared/session_ceiling.js). */
function startAsk(body) {
  if (body === "") return { newWork: false, resume: null };
  let ask;
  try {
    ask = JSON.parse(body);
  } catch {
    return { error: "bad_body" };
  }
  if (!ask || typeof ask !== "object" || Array.isArray(ask)) return { error: "bad_body" };
  if (Object.keys(ask).some((k) => !["new_work", "resume", "ceiling"].includes(k))) return { error: "unknown_field" };
  if (ask.new_work !== undefined && typeof ask.new_work !== "boolean") return { error: "bad_body" };
  const resume = ask.resume === undefined ? null : safeLeaseId(typeof ask.resume === "string" ? ask.resume : "");
  if (ask.resume !== undefined && !resume) return { error: "bad_body" };
  if (ask.new_work === true && resume) return { error: "conflicting_intent" };
  let ceiling = null;
  if (ask.ceiling !== undefined) {
    if (!Array.isArray(ask.ceiling) || ask.ceiling.length > 64 || !ask.ceiling.every(rowLabel)) return { error: "bad_body" };
    ceiling = [...new Set(ask.ceiling)].sort();
  }
  return { newWork: ask.new_work === true, resume, ...(ceiling ? { ceiling } : {}) };
}

/** Whether `path` is still the file `st` was taken of (its device and inode). */
function sameFile(path, st) {
  try {
    const now = lstatSync(path);
    return now.dev === st.dev && now.ino === st.ino;
  } catch {
    return false;
  }
}

/** What answers on the socket at `path`: "live", "stale" (no one listens) or
 *  "gone". Rejects when it cannot tell. */
function knock(path, timeoutMs = 2000) {
  return new Promise((resolve, reject) => {
    const socket = connect({ path });
    const timer = setTimeout(() => settle(resolve, "live"), timeoutMs);
    function settle(fn, value) {
      clearTimeout(timer);
      socket.destroy();
      fn(value);
    }
    socket.once("connect", () => settle(resolve, "live"));
    socket.once("error", (e) => {
      if (e.code === "ECONNREFUSED") settle(resolve, "stale");
      else if (e.code === "ENOENT") settle(resolve, "gone");
      else settle(reject, new Error(`cannot tell whether a session door is live at ${path}: ${e.message}`));
    });
  });
}

/** Clears `path` for a new door: nothing there, or a door left behind, which
 *  is removed. Throws for a live door and for anything that is not a socket. */
async function claimDoorPath(path) {
  let st;
  try {
    st = lstatSync(path);
  } catch (e) {
    if (e.code === "ENOENT") return;
    throw e;
  }
  if (!st.isSocket()) throw new Error(`${path} is not a socket: the session door replaces only a door left behind`);
  const answer = await knock(path);
  if (answer === "live") throw new Error(`a session door is live at ${path}: another gateway has that session`);
  if (answer === "stale" && sameFile(path, st)) unlinkSync(path);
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
    deskUsersFile: String(env.GATEWAY_DESK_USERS_FILE || "").trim() || null,
    refuseOwnUid: layoutMode(env) !== LAYOUT.user,
  };
}

/**
 * @param {{
 *   config: ReturnType<typeof sessionDoorFromEnv>,
 *   identity: import("./tool_plane/identity.js").SessionIdentity,
 *   // The session's start (ensureSession), asked again on a later start; resolves
 *   // with its work-root's answer (commitLineageStart), or null without a ledger.
 *   start: (ask: { newWork: boolean, resume: string|null, ceiling?: string[], first: boolean }) => Promise<{ ok: boolean, code?: string, candidates?: { lease_id: string }[] }|null|void>,
 *   isEnding?: () => boolean, // shutdown has begun; the caller can retry on a new gateway
 *   onBound?: (who: { uid: number, user: string, pid: number|null }) => void,
 *   // The session's terminal (gateway/door_terminal.js), or null without one:
 *   // open() refuses with an error, or gives what runs the switched connection.
 *   terminal?: { open: (who: { peer: object, account: object, size: { rows: number, cols: number } }) =>
 *     Promise<{ ok: false, error: string }|{ ok: true, run: (socket: unknown, head: Buffer) => Promise<void> }> }|null,
 *   // The developer's checkout (gateway/project_door.js), or null without one.
 *   project?: ReturnType<typeof import("./project_door.js").createProjectDoor>|null,
 *   record?: (refused: object) => void, // a refused start or terminal, for the ledger
 *   signinRequired?: () => { server: string, command: string }[],
 *   // Desk MCP (gateway/desk_mcp.js): list, add, remove. Null leaves those paths unknown.
 *   deskMcp?: ((ask: { op: "list"|"add"|"remove", uid: number, user: string, body: object|null }) =>
 *     Promise<{ status?: number, body?: object }>)|null,
 *   hold?: () => object|null, // the current turn's hold, for `held`
 *   classification?: () => string|null, // why the turn runs ReadOnly without a row or a hold, for `classification`
 *   unlanded?: () => { path: string, why: string }[], // for `not_landed`
 *   // The session's bearer for /mcp and model calls, in a start's answer only:
 *   // only the account that started the session gets one.
 *   sessionToken?: () => string|null,
 *   // The work `who` could resume (tool_plane/broker.js listResumableWork), or null without a ledger.
 *   listWork?: (who: { uid: number, user: string }) => { lease_id: string, started_at?: number|null, last_active?: number|null, expires_at?: number|null }[]|null,
 *   // The rows the session's work started with (its root's `ceiling`), or null.
 *   workCeiling?: () => string[]|null,
 *   // The bound work-root's lease, once it is no longer active; null while it is.
 *   workEnded?: () => { lease_id: string, state: string, stopped?: object }|null,
 *   log?: (...args: unknown[]) => void,
 *   readPeer?: ((socket: unknown) => { uid: number, gid?: number, pid?: number }|null)|null,
 *   lookupAccount?: (uid: number) => { name: string }|null,
 *   link?: (existingPath: string, newPath: string) => void,
 *   ownUid?: number|null,
 *   env?: Record<string, string|undefined>,
 * }} opts  readPeer, lookupAccount and link replace the kernel, the user database and link() in tests.
 */
export function createSessionDoor({
  config,
  identity,
  start,
  isEnding = () => false,
  onBound = () => {},
  terminal = null,
  project = null,
  record = () => {},
  signinRequired = () => [],
  deskMcp = null,
  hold = () => null,
  services = () => [],
  classification = () => null,
  unlanded = () => [],
  sessionToken = () => null,
  listWork = () => null,
  workEnded = () => null,
  workCeiling = () => null,
  endsWithHarness = false,
  log = () => {},
  readPeer = null,
  lookupAccount = accountForUid,
  link = linkSync,
  ownUid = typeof process.getuid === "function" ? process.getuid() : null,
  env = process.env,
}) {
  let release;
  const bound = new Promise((resolve) => {
    release = resolve;
  });
  let startedBy = null;
  let firstAsk = { newWork: false, resume: null };
  let unbound = null; // why the last start bound no work-root
  let server = null;
  let own = null; // the door's socket at config.path, by device and inode
  let helperDir = null;
  let bin = null;

  function peerOf(socket) {
    if (readPeer) return readPeer(socket);
    const peer = readPeerCred(socket, bin);
    return peer && !peer.skipped ? peer : null;
  }

  function sessionView() {
    const signin = signinRequired();
    const held = hold();
    const note = classification();
    const open = services();
    const notLanded = unlanded();
    const ended = identity.lineageBound ? workEnded() : null;
    return {
      session: identity.session,
      user: identity.user,
      uid: identity.uid,
      user_source: identity.userSource,
      lease_id: identity.lineageBound ? identity.lineage.lease_id : null,
      campaign_id: identity.lineageBound ? identity.lineage.campaign_id ?? null : null,
      ...(unbound && !identity.lineageBound ? { unbound } : {}),
      ...(ended ? { work_ended: ended } : {}),
      ...(signin.length ? { signin_required: signin } : {}),
      ...(held ? { held } : {}),
      ...(note ? { classification: note } : {}),
      ...(open?.length ? { services: open } : {}),
      ...(notLanded?.length ? { not_landed: notLanded } : {}),
      ...(endsWithHarness ? { ends_with_harness: true } : {}),
    };
  }

  // The file wins over AXIS_USER, and it is read on every ask: --add-desk-user
  // changes who may start without restarting the gateway.
  function allowedDeskUsers() {
    if (config.deskUsersFile) return loadDeskUsers(config.deskUsersFile);
    return config.deskUser ? { names: [config.deskUser] } : { names: null };
  }

  function workView(peer, account) {
    const listed = listWork({ uid: peer.uid, user: account.name });
    if (!Array.isArray(listed)) return null;
    const mine = startedBy?.uid === peer.uid && identity.lineageBound ? identity.lineage.campaign_id || identity.lineage.lease_id : null;
    return listed.map((w) => ({
      lease_id: w.lease_id,
      started_at: w.started_at ?? null,
      last_active: w.last_active ?? null,
      expires_at: w.expires_at ?? null,
      this_session: mine !== null && (w.lease_id === mine || w.campaign_id === mine),
    }));
  }

  function refusalFor(peer, account) {
    if (!peer || !Number.isInteger(peer.uid) || peer.uid < 0) return "peer_unreadable";
    if (peer.uid === 0) return "peer_is_root";
    if (config.refuseOwnUid && peer.uid === ownUid) return "peer_is_the_gateway";
    if (startedBy && startedBy.uid !== peer.uid) return "session_belongs_to_another_user";
    if (!account) return "peer_has_no_account";
    const allowed = allowedDeskUsers();
    if (allowed.error) return allowed.error;
    if (allowed.names && !allowed.names.includes(account.name)) return "user_mismatch";
    return null;
  }

  async function readBody(req, max = MAX_BODY) {
    const chunks = [];
    let size = 0;
    for await (const c of req) {
      size += c.length;
      if (size > max) return null;
      chunks.push(c);
    }
    return Buffer.concat(chunks).toString("utf8").trim();
  }

  const PROJECT_ROUTES = {
    "/session/project": "POST",
    "/session/project/manifest": "GET",
    "/session/project/files": "POST",
    "/session/project/review/manifest": "GET",
    "/session/project/review/files": "POST",
    "/session/project/landed": "POST",
    "/session/project/staging": "GET",
    "/session/project/staging/release": "POST",
    "/session/project/staging/discard": "POST",
    "/session/project/staging/export": "POST",
    "/session/project/staging/show": "POST",
    "/session/project/staging/approve": "POST",
    "/session/project/staging/deny": "POST",
  };

  async function handleStaging(req, url, reply) {
    if (!project.staging) {
      req.resume();
      return reply(409, { error: "staging_off", detail: "GAS_TURN_STAGING is off" });
    }
    if (url === "/session/project/staging") {
      const status = project.staging.status();
      return status ? reply(200, status) : reply(409, { error: "no_work", detail: "the session has no work yet" });
    }
    const raw = await readBody(req, MAX_RECEIPT_BODY);
    let id = null;
    let digest = null;
    let file = null;
    try {
      ({ id, digest = null, file = null } = JSON.parse(raw ?? ""));
    } catch {
      /* refused below */
    }
    if (typeof id !== "string" || !STAGING_ID.test(id)) return reply(400, { error: "bad_body" });
    if (file !== null && (!url.endsWith("/show") || typeof file !== "string" || !file || file.length > 4096)) return reply(400, { error: "bad_body", detail: "only show takes a file" });
    if ((file !== null || url.endsWith("/approve") || url.endsWith("/deny")) && (typeof digest !== "string" || !/^sha256:[0-9a-f]{64}$/.test(digest))) {
      return reply(400, { error: "bad_body", detail: "a file or decision takes the review digest from show" });
    }
    const unheld = { outcome: "not_dev" };
    let r;
    try {
      if (url.endsWith("/release")) r = await project.staging.release(id);
      else if (url.endsWith("/export")) r = project.staging.exportBackup ? project.staging.exportBackup(id) : { outcome: "no_backup" };
      else if (url.endsWith("/show")) r = project.staging.showRelease ? project.staging.showRelease(id, { file, digest }) : unheld;
      else if (url.endsWith("/approve") || url.endsWith("/deny")) {
        r = project.staging.decideRelease
          ? project.staging.decideRelease(id, { decision: url.endsWith("/approve") ? "approved" : "denied", digest, by: startedBy.user })
          : unheld;
      } else r = project.staging.discard(id);
    } catch (e) {
      log(`session ${identity.session}: project ${url} failed: ${e.message || e}`);
      return reply(409, { error: "staging_busy", detail: e.message || String(e) });
    }
    if (r.outcome === "no_work") return reply(409, { error: "no_work", detail: "the session has no work yet" });
    if (r.outcome === "no_staging") return reply(404, { error: "no_staging", detail: `no staging ${id}` });
    if (r.outcome === "no_backup") return reply(404, { error: "no_backup", detail: `no backup ${id}` });
    if (r.outcome === "no_file") return reply(404, { error: "no_file", detail: `the held release of ${id} does not change ${r.path}` });
    if (r.outcome === "too_large") return reply(413, { error: "too_large", detail: `backup ${id} holds ${r.bytes} bytes or more` });
    if (r.outcome === "missing_content") return reply(409, { error: "missing_content", detail: `backup ${id}: ${r.path} is gone` });
    if (r.outcome === "not_dev") return reply(403, { error: "not_dev", detail: "under GAS_PROFILE=production a held release is the approver's" });
    if (r.outcome === "not_held") return reply(409, { error: "not_held", detail: `staging ${id} has no release waiting${r.state ? ` (it was ${r.state})` : ""}` });
    if (r.outcome === "approver_hold") return reply(403, { error: "approver_hold", detail: `an approver put this work's releases on hold (${r.hold_id}): only an approver decides this release` });
    if (r.outcome === "wrong_digest") return reply(409, { error: "wrong_digest", detail: "that is not the digest of this pending release: show it again" });
    return reply(200, r);
  }

  async function handleProject(req, res, url, reply) {
    const peer = peerOf(req.socket);
    const account = peer && Number.isInteger(peer.uid) && peer.uid >= 0 ? lookupAccount(peer.uid) : null;
    if (req.method !== PROJECT_ROUTES[url]) return reply(405, { error: "method_not_allowed" });
    const why = refusalFor(peer, account) ?? (!startedBy ? "session_not_started" : !project ? "no_project" : null);
    if (why) {
      const r = { reason: why, route: "project", peer_uid: peer?.uid ?? null, peer_pid: peer?.pid ?? null, peer_user: account?.name ?? null };
      log(`session door refused a project request from uid ${r.peer_uid ?? "?"} (pid ${r.peer_pid ?? "?"}): ${why}`);
      try {
        record(r);
      } catch (e) {
        log("session door record failed:", e.message || e);
      }
      req.resume();
      return reply(403, { error: why });
    }
    const refused = (e) => {
      if (!["no_work", "work_started", "work_not_empty", "work_tainted", "head_not_synced", "sandbox_lost", "generation_gone", "bad_frames", "bad_receipt"].includes(e?.code)) throw e;
      log(`session ${identity.session}: project ${url} refused: ${e.message}`);
      req.resume();
      return reply(["bad_frames", "bad_receipt"].includes(e.code) ? 400 : 409, { error: e.code, detail: e.message });
    };
    if (url.startsWith("/session/project/staging")) return handleStaging(req, url, reply);
    if (url === "/session/project/landed") {
      const raw = await readBody(req, MAX_RECEIPT_BODY);
      let receipt = null;
      try {
        receipt = JSON.parse(raw ?? "");
      } catch {
        /* refused below */
      }
      try {
        return reply(200, project.landed(receipt));
      } catch (e) {
        return refused(e);
      }
    }
    if (url === "/session/project") {
      try {
        return reply(200, await project.receive(req));
      } catch (e) {
        return refused(e);
      }
    }
    const purpose = url.startsWith("/session/project/review/") ? "review" : "pull";
    if (url.endsWith("/manifest")) {
      try {
        return reply(200, await project.manifest({ purpose }));
      } catch (e) {
        return refused(e);
      }
    }
    const body = await readBody(req, MAX_PATHS_BODY);
    let paths;
    let generation;
    try {
      ({ paths, generation } = JSON.parse(body ?? ""));
    } catch {
      paths = null;
    }
    if (!Array.isArray(paths) || !paths.every((p) => typeof p === "string")) return reply(400, { error: "bad_body" });
    if (generation !== undefined && generation !== null && !(Number.isSafeInteger(generation) && generation >= 0)) return reply(400, { error: "bad_body" });
    if (!project.workRoot()) return reply(409, { error: "no_work", detail: "the session has no work yet" });
    try {
      project.outReady?.({ generation, purpose });
    } catch (e) {
      return refused(e);
    }
    res.writeHead(200, { "content-type": FRAMES_TYPE });
    await project.send(paths, res, { generation, purpose });
    res.end();
  }

  async function handle(req, res) {
    const reply = (status, body) => {
      const text = JSON.stringify(body);
      res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text) });
      res.end(text);
    };
    const url = (req.url || "").split("?")[0];
    if (PROJECT_ROUTES[url]) return handleProject(req, res, url, reply);
    const peer = peerOf(req.socket);
    const account = peer && Number.isInteger(peer.uid) && peer.uid >= 0 ? lookupAccount(peer.uid) : null;
    const deny = (why) => {
      const refused = { reason: why, peer_uid: peer?.uid ?? null, peer_pid: peer?.pid ?? null, peer_user: account?.name ?? null };
      log(`session door refused uid ${refused.peer_uid ?? "?"} (pid ${refused.peer_pid ?? "?"}): ${why}`);
      try {
        record(refused);
      } catch (e) {
        log("session door record failed:", e.message || e);
      }
      return reply(403, { error: why });
    };
    const mcpOp = deskOp(req.method, url);
    if (mcpOp && !deskMcp) return reply(404, { error: "not_found" });
    if (mcpOp === "method") return reply(405, { error: "method_not_allowed" });
    if (mcpOp) {
      const why = refusalFor(peer, account);
      if (why) return deny(why);
      let parsed = null;
      if (mcpOp !== "list") {
        const raw = await readBody(req, DESK_BODY);
        if (raw === null) return reply(413, { error: "body_too_large" });
        parsed = parseDeskBody(mcpOp, raw);
        if (parsed.error) return reply(400, { error: parsed.error });
      }
      try {
        const out = await deskMcp({ op: mcpOp, uid: peer.uid, user: account.name, body: parsed?.body ?? null });
        return reply(out?.status ?? 200, out?.body ?? {});
      } catch (e) {
        log("session door desk MCP:", e.message || e);
        return reply(500, { error: "desk_mcp_failed" });
      }
    }
    if (url !== "/session" && url !== "/session/start" && url !== "/session/work") return reply(404, { error: "not_found" });
    const body = await readBody(req);
    if (url === "/session/work") {
      if (req.method !== "GET") return reply(405, { error: "method_not_allowed" });
      const why = refusalFor(peer, account);
      if (why) return reply(403, { error: why });
      const work = workView(peer, account);
      if (!work) return reply(503, { error: "work_unavailable" });
      return reply(200, { you: { uid: peer.uid, user: account.name }, work });
    }
    if (url === "/session") {
      if (req.method !== "GET") return reply(405, { error: "method_not_allowed" });
      const you = { uid: peer?.uid ?? null, user: account?.name ?? null };
      if (!startedBy) return reply(200, { started: false, session: identity.session, you });
      if (peer?.uid !== startedBy.uid) return reply(200, { started: true, you });
      return reply(200, { started: true, ...sessionView(), you });
    }
    const checking = req.method === "GET";
    if (!checking && req.method !== "POST") return reply(405, { error: "method_not_allowed" });
    if (body === null) return reply(413, { error: "body_too_large" });
    const ask = checking ? {} : startAsk(body);
    if (ask.error) return reply(400, { error: ask.error });
    const why = refusalFor(peer, account);
    if (why) return deny(why);
    // This is a safe retry only before the request can bind or start work.
    if (isEnding()) return reply(503, { error: "session_ending" });
    if (checking) return reply(200, {});
    const sameWork = ask.resume && [identity.lineage.campaign_id, identity.lineage.lease_id].includes(ask.resume);
    if ((ask.newWork || ask.resume) && identity.lineageBound && !sameWork) {
      return reply(409, { error: "session_has_work", lease_id: identity.lineage.lease_id });
    }
    // A work keeps the rows it started with: other rows are refused, not ignored.
    const otherRows = () => {
      if (!ask.ceiling || !identity.lineageBound) return null;
      const ceiling = workCeiling();
      return JSON.stringify(ceiling) === JSON.stringify(ask.ceiling) ? null : { error: "session_has_rows", lease_id: identity.lineage.lease_id, ceiling };
    };
    const has = otherRows();
    if (has) return reply(409, has);
    const asking = ask.newWork ? ", for new work" : ask.resume ? `, to resume ${ask.resume}` : "";
    const first = !startedBy;
    if (first) {
      identity.bindKernelUser({ uid: peer.uid, user: account.name });
      startedBy = { uid: peer.uid, user: account.name, pid: Number.isInteger(peer.pid) ? peer.pid : null };
      firstAsk = { newWork: ask.newWork, resume: ask.resume, ...(ask.ceiling ? { ceiling: ask.ceiling } : {}) };
      log(`session ${identity.session} started by ${account.name} (uid ${peer.uid}, pid ${startedBy.pid ?? "?"})${asking}`);
      onBound(startedBy);
      release(startedBy);
    } else if (asking && !identity.lineageBound) {
      log(`session ${identity.session}: ${account.name} asked again${asking}`);
    }
    let started;
    try {
      started = await start({ newWork: ask.newWork, resume: ask.resume, ...(ask.ceiling ? { ceiling: ask.ceiling } : {}), first });
    } catch (e) {
      return reply(500, { error: "session_start_failed", detail: String(e?.message || e) });
    }
    // A call may have started the work while this start waited.
    const got = otherRows();
    if (got) return reply(409, got);
    unbound =
      started && started.ok === false && !identity.lineageBound
        ? { code: started.code ?? null, candidates: (started.candidates || []).map((c) => c?.lease_id).filter(Boolean) }
        : null;
    if (unbound) log(`session ${identity.session} has no work: ${unbound.code}${unbound.candidates.length ? ` (live: ${unbound.candidates.join(", ")})` : ""}`);
    const token = sessionToken();
    return reply(200, { ...sessionView(), ...(token ? { token } : {}) });
  }

  // POST /session/terminal with Upgrade: everything is checked, and the
  // gateway has opened the terminal, before the connection switches.
  async function upgrade(req, socket, head) {
    const refuse = (status, error) => {
      const text = JSON.stringify({ error });
      socket.end(
        `HTTP/1.1 ${status} ${STATUS_TEXT[status]}\r\ncontent-type: application/json\r\n` +
          `content-length: ${Buffer.byteLength(text)}\r\nconnection: close\r\n\r\n${text}`,
      );
    };
    const url = new URL(req.url || "/", "http://door");
    if (url.pathname !== "/session/terminal") return refuse(404, "not_found");
    if (req.method !== "POST" || String(req.headers.upgrade || "").toLowerCase() !== TERMINAL_UPGRADE) {
      return refuse(400, "bad_upgrade");
    }
    const rows = Number(url.searchParams.get("rows"));
    const cols = Number(url.searchParams.get("cols"));
    if (![rows, cols].every((n) => Number.isInteger(n) && n >= 1 && n <= 1000)) return refuse(400, "bad_size");
    const peer = peerOf(socket);
    const account = peer && Number.isInteger(peer.uid) && peer.uid >= 0 ? lookupAccount(peer.uid) : null;
    const refused = (status, reason) => {
      const r = { reason, route: "terminal", peer_uid: peer?.uid ?? null, peer_pid: peer?.pid ?? null, peer_user: account?.name ?? null };
      log(`session door refused a terminal to uid ${r.peer_uid ?? "?"} (pid ${r.peer_pid ?? "?"}): ${reason}`);
      try {
        record(r);
      } catch (e) {
        log("session door record failed:", e.message || e);
      }
      return refuse(status, reason);
    };
    const why = refusalFor(peer, account) ?? (!startedBy ? "session_not_started" : !terminal ? "no_terminal" : null);
    if (why) return refused(403, why);
    // The person may leave while the gateway opens the terminal. That has to
    // reach the relay, or the helper's attach stays taken while the lease lives.
    let gone = false;
    const left = () => {
      gone = true;
    };
    socket.once("end", left);
    socket.once("close", left);
    socket.on("error", left);
    const opened = await terminal.open({ peer, account, size: { rows, cols } });
    socket.off("end", left);
    socket.off("close", left);
    if (!opened?.ok) return refused(409, opened?.error ?? "terminal_refused");
    if (gone || socket.destroyed || socket.readableEnded) {
      log(`session ${identity.session}: ${account.name} (uid ${peer.uid}) left while the terminal opened`);
    } else {
      socket.write(`HTTP/1.1 101 Switching Protocols\r\nupgrade: ${TERMINAL_UPGRADE}\r\nconnection: Upgrade\r\n\r\n`);
      log(`session ${identity.session}: terminal attached for ${account.name} (uid ${peer.uid})`);
    }
    // On a connection already gone, run ends at once and lets the attach go.
    await opened.run(socket, head);
  }

  return {
    path: config.path,
    /** Resolves with { uid, user, pid } once the session's user is bound. */
    bound,
    isBound: () => startedBy !== null,
    startedBy: () => startedBy,
    /** What the start that bound the session asked for: { newWork, resume }. */
    firstAsk: () => firstAsk,
    async listen() {
      const pipe = process.platform === "win32";
      if (!pipe) await claimDoorPath(config.path);
      if (!readPeer && process.platform === "linux") {
        if (!String(env.GAS_PEERCRED_BIN || "").trim()) helperDir = mkdtempSync(join(tmpdir(), "gas-peercred-"));
        bin = peercredHelper(env, helperDir);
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
      server.on("upgrade", (req, socket, head) => {
        upgrade(req, socket, head).catch((e) => {
          log("session door terminal:", e.message || e);
          socket.destroy();
        });
      });
      // The socket is bound under a name of its own, made the door's, then
      // linked at the door's path, which link() takes only while nothing is
      // there: a door that appeared since is not replaced. Node removes the
      // bound name when the server closes, never the door's path. The socket's
      // device and inode are read from the bound name, before the link: the
      // door's path can be another's as soon as it is linked.
      const bound = pipe ? config.path : `${config.path}.${randomBytes(3).toString("hex")}`;
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen(bound, resolve);
      });
      if (!pipe) {
        try {
          if (config.gid !== null) chownSync(bound, -1, config.gid);
          chmodSync(bound, config.gid !== null ? 0o660 : 0o600);
          const st = lstatSync(bound);
          link(bound, config.path);
          own = st;
        } catch (e) {
          await new Promise((resolve) => server.close(() => resolve()));
          server = null;
          throw e.code === "EEXIST" ? new Error(`a session door appeared at ${config.path} while this one started: another gateway has that session`) : e;
        } finally {
          try {
            unlinkSync(bound);
          } catch {
            /* removed by close */
          }
        }
      }
      log(`session door ${config.path}${config.gid !== null ? ` (gid ${config.gid})` : ""}`);
    },
    async close() {
      // The server's close waits for its connections, a switched terminal's too.
      terminal?.close?.();
      if (server) await new Promise((resolve) => server.close(() => resolve()));
      server = null;
      if (own && sameFile(config.path, own)) {
        try {
          unlinkSync(config.path);
        } catch {
          /* absent */
        }
      }
      own = null;
      if (helperDir) rmSync(helperDir, { recursive: true, force: true });
      helperDir = null;
    },
  };
}
