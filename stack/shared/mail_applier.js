// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Mail hop. Operator starts this process with a catalog. The catalog maps
// slot → { from, to }. The unix-socket API accepts a slot index, subject,
// and body — never a recipient, never SMTP. Caller to/from/cc/bcc is
// to_not_allowed. Caller smtp/dsn/relay is smtp_not_allowed.
//
// Pinning To bounds the audience, not the content. Subject and body remain
// caller-controlled; exfiltration to the pinned recipient is still possible.
// The content control is a human reading the held bytes. That is confirm,
// and it is why two-phase is load-bearing rather than ceremony.
//
// The confirm digest binds what was approved to what gets sent. It
// authenticates nobody. Confirm does not check named_approver. A same-uid
// process that can read the hold dir can compute the digest. Same-uid is
// not a boundary: the gateway can finish the hop.
//
// Ticket TTL authorizes reserve only. Confirm converts the hold into
// durably-recorded authority (occupancy of confirmed/). Send does not
// redeem a live ticket. Confirm/cancel listen on a second unix socket
// the gateway never receives. Apply-socket /confirm is operator_only.
// With a broker (GAS_BROKER_PROXY_SOCKET), the broker is asked twice. A hold
// is reserved only when it says, first, that the grant is unspent and
// unexpired, for this slot, message and valid_until, with its publish and
// writer leases live and the slot's sender and recipient the ones the
// publish lease holds; any no, or no answer, reserves nothing. A ticket
// does not stand for that answer. A confirmed hold is sent only
// when the broker, asked immediately before the hold moves to attempting,
// says its grant is still for this message and valid_until, its grant's
// publish and writer leases are live, or ended only because
// their turn was over, and that the hold's own sender and recipient are the
// ones the publish lease holds. A recorded refusal that will not change (a
// lease was stopped or expired, or the grant or lease is for something else) cancels the hold
// for good (journal "refused"); a person's confirm does not stand for a lease
// that was stopped. Any other refusal, or no answer, leaves the hold
// confirmed, mtime touched, for a later drain.
//
// Six directories, rename the only transition. Send path:
//   held → confirmed → attempting → receipted
// Cancel is held|confirmed → canceled. Attempting is the in-flight bucket:
// the marker is renamed there and the directory fsynced BEFORE the SMTP
// conversation opens. terminator_armed is fsynced to the journal BEFORE
// `.\r\n`. The hold file is not rewritten. From that fsync onward the
// outcome is smtp_indeterminate. not_sent only if the flag was never
// durable — those holds return to confirmed, mtime touched so drain waits.
// exclusiveRename is link+unlink. link is the commit; unlink is cleanup.
// A crash between them leaves one hold under two state names (nlink 2),
// which every reader refuses. After this process owns the sockets,
// repairTwoNames journals intent, then keeps the unique forward dest
// (held→confirmed, confirmed→attempting, …). An unordered pair
// (receipted+canceled, or nlink 2 with no unique dest) quarantines —
// never a coin flip. Re-run on an already-repaired hold is a no-op.
// Leftover attempting/ still goes to rescanAttempting and never resends.
//
// confirm.sock stays next to applier.sock. Adjacency is not a boundary
// and is not reachability-as-authority. CONFIRM_PEER_UID is the pin;
// SO_PEERCRED must match. Equal to the applier uid is an honest
// degenerate: one startup line, the socket is not a boundary. Confirm is
// journalled with peer uid/pid, recomputed digest, at, until.
//
// holdRoot is required, lasting, and private: open O_DIRECTORY|O_NOFOLLOW,
// fchmod+fstat that fd, euid owner, no group/other bits, not tmpfs.
// Path chmod is not the pin. A world-writable ancestor can still rename
// the root away; this check is only as strong as the path above it.
// registry and log are O_NOFOLLOW on the final component (backstop).
// ELOOP is fatal. Listen on both sockets is the hold_root_in_use lock;
// repair runs after that, not on the connect probe. The digest
// is { slot, from, to, subject, body, grant_id, valid_until } re-derived
// from the bytes. Confirm compares the recomputed digest and now vs the
// stamp. valid_until is capped by the grant descriptor, not the caller.
// Expiry fails at confirm, not a startup sweep. Rescan quarantines leftover
// attempting only — never held, never confirmed.
//
// Quarantine is a drain, not a resolve. Operator queries the relay or
// reconciles by hand. This hop does not auto-retry quarantined holds.
// STARTTLS/AUTH are network policy for the operator SMTP, not a hop
// control. This process speaks cleartext to the catalog relay.
// Claim-on-grant_id is O_EXCL create. Same-uid is not a boundary.

import http from "node:http";
import net from "node:net";
import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  statfsSync,
  statSync,
  unlinkSync,
  utimesSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";

import { assertCatalog, egressDestDigest, normalizeEgress } from "./catalog.js";
import { MAIL_APPLY_STATUS, MAIL_SEND_DESCRIPTOR } from "./effect_grant.js";
import { PEERCRED_SRC, compilePeercred, readPeerCred } from "./peercred.js";
export { mailSlotOnLease } from "./catalog.js";
export { PEERCRED_SRC };

export const MAIL_TICKET_TTL_MS = 60 * 1000;
export const MAIL_HOLD_MS = 30 * 1000;
const MAIL_DRAIN_MAX = 4;
export const MAIL_SMTP_TIMEOUT_MS = 10_000;
export const MAIL_STATES = MAIL_APPLY_STATUS;
const TMPFS_MAGIC = 0x01021994;
const RAMFS_MAGIC = 0x858458f6;

const SLOT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const GRANT_ID = /^[a-f0-9]{64}$/;
const MAX_BODY = 12 * 1024 * 1024;
const PRIMARY = [
  MAIL_STATES.held,
  MAIL_STATES.confirmed,
  MAIL_STATES.attempting,
  MAIL_STATES.receipted,
  MAIL_STATES.canceled,
  MAIL_STATES.quarantined,
];
/** Unique dest of a known exclusiveRename. Pairs not in this list quarantine. */
const FORWARD_DEST = [
  [MAIL_STATES.held, MAIL_STATES.confirmed],
  [MAIL_STATES.held, MAIL_STATES.canceled],
  [MAIL_STATES.confirmed, MAIL_STATES.attempting],
  [MAIL_STATES.confirmed, MAIL_STATES.canceled],
  [MAIL_STATES.attempting, MAIL_STATES.receipted],
  [MAIL_STATES.attempting, MAIL_STATES.quarantined],
];

export function mailSlotsFromCatalog(catalog) {
  assertCatalog(catalog);
  const slots = new Map();
  for (const row of catalog.rows) {
    for (const item of normalizeEgress(row.egress)) {
      if (item.audience !== "mail") continue;
      if (!SLOT.test(item.slot) || !item.from || !item.to) {
        throw new Error(`catalog mail slot ${item.slot || "?"} needs from and to`);
      }
      if (slots.has(item.slot)) throw new Error(`duplicate mail slot ${item.slot}`);
      slots.set(item.slot, { slot: item.slot, from: item.from, to: item.to });
    }
  }
  return slots;
}

export function writeRegistryFile(slots, path) {
  const lines = [];
  for (const [slot, row] of slots) {
    lines.push([slot, row.from, row.to].join("\t"));
  }
  let flags = fsConstants.O_CREAT | fsConstants.O_TRUNC | fsConstants.O_WRONLY;
  if (fsConstants.O_NOFOLLOW) flags |= fsConstants.O_NOFOLLOW;
  const fd = openSync(path, flags, 0o600);
  try {
    writeSync(fd, `${lines.join("\n")}${lines.length ? "\n" : ""}`);
    fsyncSync(fd);
    try {
      fchmodSync(fd, 0o600);
    } catch {
      /* win32 */
    }
  } finally {
    closeSync(fd);
  }
  return path;
}

export function catalogIdOf(registryPath) {
  return `sha256:${createHash("sha256").update(readFileSync(registryPath)).digest("hex")}`;
}

function pinValidUntil(raw) {
  const n = Math.floor(Number(raw));
  if (!Number.isFinite(n) || n <= 0) return null;
  const ceiling = Math.ceil((Date.now() + MAIL_SEND_DESCRIPTOR.valid_for_ms) / 1000) + 60;
  if (n > ceiling) return null;
  return n;
}

function pinConfirmPeerUid(raw) {
  if (raw == null || raw === "") return null;
  const n = Number(raw);
  if (!Number.isInteger(n) || n < 0) return null;
  return n;
}

/** The effect a mail grant names: canonical JSON of { slot, subject, body }. */
export function mailEffectId({ slot, subject, body }) {
  const canonical = JSON.stringify({ slot: String(slot), subject: String(subject), body: String(body) });
  return `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
}

/** The sender and recipient a hold will be sent with, as the broker compares them. */
function mailDestDigest({ from, to }) {
  return egressDestDigest({ audience: "mail", from, to });
}

/** Pin of the held bytes, including the grant's valid_until ceiling. */
export function holdDigest({ slot, from, to, subject, body, grant_id, valid_until }) {
  const until = pinValidUntil(valid_until);
  if (until == null) return null;
  const canonical = JSON.stringify({ slot, from, to, subject, body, grant_id, valid_until: until });
  return createHash("sha256").update(canonical).digest("hex");
}

function sockPath(dir, name) {
  if (process.platform === "win32") {
    return `\\\\.\\pipe\\gas-mail-${name.replace(".sock", "")}-${randomBytes(8).toString("hex")}`;
  }
  return join(dir, name);
}

/** RFC 5321 §4.5.2: a line that is only "." ends DATA. Refuse it at freeze. */
export function mailBodyForbidden(body) {
  return /(^|\r\n|\n|\r)\.(\r\n|\n|\r|$)/.test(String(body || ""));
}

/** RFC 5321 §4.5.2: prepend an extra "." to any line that starts with ".". */
export function dotStuff(body) {
  const crlf = String(body || "")
    .replace(/\r\n/g, "\n")
    .replace(/\r/g, "\n")
    .replace(/\n/g, "\r\n");
  return crlf
    .split("\r\n")
    .map((line) => (line.startsWith(".") ? `.${line}` : line))
    .join("\r\n");
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(data) });
  res.end(data);
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let n = 0;
    req.on("data", (c) => {
      n += c.length;
      if (n > MAX_BODY) {
        req.destroy();
        reject(new Error("too_large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function rejectSmtp(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return json.smtp != null || json.dsn != null || json.relay != null || json.host != null || json.port != null;
}

function rejectRecipients(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return json.to != null || json.from != null || json.cc != null || json.bcc != null;
}

function rejectDestRoot(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return json.dest_root != null || json.destRoot != null || json.root != null;
}

const APPLY_KEYS = new Set(["ticket", "slot", "grant_id", "subject", "body", "valid_until"]);
const TICKET_KEYS = new Set(["slot"]);
const REVOKE_KEYS = new Set(["ticket"]);
const CONFIRM_KEYS = new Set(["grant_id", "digest"]);
const CANCEL_KEYS = new Set(["grant_id", "digest"]);

function unexpectedFields(json, allowed) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return true;
  return Object.keys(json).some((key) => !allowed.has(key));
}

function keysFor(url) {
  if (url === "/ticket" || url.startsWith("/ticket")) return TICKET_KEYS;
  if (url === "/revoke") return REVOKE_KEYS;
  if (url === "/confirm") return CONFIRM_KEYS;
  if (url === "/cancel") return CANCEL_KEYS;
  if (url === "/apply") return APPLY_KEYS;
  return null;
}

function fsyncPath(p) {
  const fd = openSync(p, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function fsyncDir(p) {
  try {
    fsyncPath(p);
  } catch {
    /* win32 / some FS refuse directory fsync */
  }
}

function mkdirState(root, name) {
  const dir = join(root, name);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  return dir;
}

function stateDirs(root) {
  const dirs = {};
  for (const name of PRIMARY) dirs[name] = mkdirState(root, name);
  return dirs;
}

const LOOKUP = [
  MAIL_STATES.receipted,
  MAIL_STATES.quarantined,
  MAIL_STATES.attempting,
  MAIL_STATES.canceled,
  MAIL_STATES.confirmed,
  MAIL_STATES.held,
];

function findState(dirs, grant_id) {
  for (const name of LOOKUP) {
    const p = join(dirs[name], grant_id);
    if (existsSync(p)) return { state: name, path: p };
  }
  return null;
}

function holdOpenFlags() {
  let flags = fsConstants.O_RDONLY;
  if (fsConstants.O_NONBLOCK) flags |= fsConstants.O_NONBLOCK;
  if (fsConstants.O_NOFOLLOW) flags |= fsConstants.O_NOFOLLOW;
  if (fsConstants.O_CLOEXEC) flags |= fsConstants.O_CLOEXEC;
  return flags;
}

function isRegularHold(st) {
  return (st.mode & fsConstants.S_IFMT) === fsConstants.S_IFREG && st.nlink === 1;
}

function notAFile() {
  const err = new Error("not_a_file");
  err.reason = "not_a_file";
  return err;
}

/** O_NONBLOCK + regular file + nlink 1. A FIFO named as grant_id must not hang. */
function readHold(path) {
  let fd;
  try {
    fd = openSync(path, holdOpenFlags());
  } catch (e) {
    if (e && (e.code === "ENOENT" || e.code === "ENOTDIR")) return null;
    throw notAFile();
  }
  try {
    const st = fstatSync(fd);
    if (!isRegularHold(st)) throw notAFile();
    const n = Math.min(Number(st.size) || 0, MAX_BODY);
    const buf = Buffer.alloc(n + 1);
    const got = readSync(fd, buf, 0, buf.length, 0);
    const json = JSON.parse(buf.slice(0, got).toString("utf8"));
    if (!json || json.kind !== "hold" || !json.grant_id) return null;
    return json;
  } catch (e) {
    if (e?.reason === "not_a_file") throw e;
    return null;
  } finally {
    try {
      closeSync(fd);
    } catch {
      /* */
    }
  }
}

function loadHold(path) {
  try {
    const row = readHold(path);
    return { row, reason: row ? null : "busy" };
  } catch (e) {
    if (e?.reason === "not_a_file") return { row: null, reason: "not_a_file" };
    throw e;
  }
}

/** Exclusive rename: dest must not exist. link+unlink only — no renameSync
 *  fallback (that is missing RENAME_NOREPLACE and can overwrite). A crash
 *  between link and unlink is repairTwoNames at startup. */
export function exclusiveRename(src, dst) {
  try {
    linkSync(src, dst);
  } catch {
    const err = new Error("busy");
    err.reason = "busy";
    throw err;
  }
  try {
    unlinkSync(src);
  } catch {
    /* src already gone */
  }
  return dst;
}

function appendJournal(root, leaf) {
  const log = join(root, "log");
  let flags = fsConstants.O_CREAT | fsConstants.O_APPEND | fsConstants.O_WRONLY;
  if (fsConstants.O_NOFOLLOW) flags |= fsConstants.O_NOFOLLOW;
  const fd = openSync(log, flags, 0o600);
  try {
    writeSync(fd, `${JSON.stringify(leaf)}\n`);
    fsyncSync(fd);
    try {
      fchmodSync(fd, 0o600);
    } catch {
      /* already 0600 */
    }
  } finally {
    closeSync(fd);
  }
}

function writeHoldExclusive(path, row) {
  const data = `${JSON.stringify(row)}\n`;
  const fd = openSync(path, fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY, 0o600);
  try {
    writeSync(fd, data);
    fsyncSync(fd);
  } catch (e) {
    try {
      closeSync(fd);
    } catch {
      /* */
    }
    try {
      unlinkSync(path);
    } catch {
      /* */
    }
    throw e;
  }
  closeSync(fd);
}

/** A peer that could not be read (no SO_PEERCRED off Linux) does not match. */
function peerMatchesPin(peer, pin) {
  return Boolean(peer) && !peer.skipped && Number.isInteger(peer.uid) && peer.uid === pin;
}

function sockInUse(path) {
  if (process.platform === "win32") return Promise.resolve(false);
  return new Promise((done) => {
    let settled = false;
    let socket = null;
    const timer = setTimeout(() => finish(false), 500);
    function finish(used) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        /* */
      }
      done(used);
    }
    socket = net.connect(path);
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

function holdRootNotPrivate() {
  const err = new Error("hold_root_not_private");
  err.reason = "hold_root_not_private";
  return err;
}

function ownerUid() {
  if (typeof process.geteuid === "function") return process.geteuid();
  if (typeof process.getuid === "function") return process.getuid();
  return null;
}

/** Pin the hold root inode. Path lstat/chmod is not the check. */
function pinHoldRoot(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform === "win32" || fsConstants.O_DIRECTORY == null || fsConstants.O_NOFOLLOW == null) {
    return null;
  }
  let fd;
  try {
    fd = openSync(dir, fsConstants.O_RDONLY | fsConstants.O_DIRECTORY | fsConstants.O_NOFOLLOW);
  } catch {
    throw holdRootNotPrivate();
  }
  try {
    fchmodSync(fd, 0o700);
  } catch {
    closeSync(fd);
    throw holdRootNotPrivate();
  }
  let st;
  try {
    st = fstatSync(fd);
  } catch (e) {
    closeSync(fd);
    throw e;
  }
  const uid = ownerUid();
  if (!st.isDirectory() || (uid != null && st.uid !== uid) || (st.mode & 0o077) !== 0) {
    closeSync(fd);
    throw holdRootNotPrivate();
  }
  if (typeof statfsSync === "function") {
    try {
      const fsinfo = statfsSync(`/proc/self/fd/${fd}`);
      const type = Number(fsinfo?.type);
      if (type === TMPFS_MAGIC || type === RAMFS_MAGIC) throw holdRootNotPrivate();
    } catch (e) {
      if (e?.reason === "hold_root_not_private") {
        closeSync(fd);
        throw e;
      }
    }
  }
  return fd;
}

class MailTickets {
  #tickets = new Map();
  #ttlMs;
  constructor({ ttlMs = MAIL_TICKET_TTL_MS } = {}) {
    this.#ttlMs = ttlMs;
  }
  issue(slot) {
    const s = String(slot || "").trim();
    if (!SLOT.test(s)) return { ok: false, reason: "unknown_slot", ticket: null };
    this.#gc();
    const ticket = `tkt_${randomBytes(24).toString("hex")}`;
    this.#tickets.set(ticket, { slot: s, exp: Date.now() + this.#ttlMs });
    return { ok: true, reason: null, ticket, slot: s };
  }
  redeem(ticket) {
    const t = String(ticket || "").trim();
    const row = this.#tickets.get(t);
    if (!row) return { ok: false, reason: "unknown_ticket", slot: null };
    if (Date.now() > row.exp) {
      this.#tickets.delete(t);
      return { ok: false, reason: "expired_ticket", slot: null };
    }
    return { ok: true, reason: null, slot: row.slot };
  }
  revoke(ticket) {
    return this.#tickets.delete(String(ticket || "").trim());
  }
  #gc() {
    const now = Date.now();
    for (const [k, v] of this.#tickets) {
      if (now > v.exp) this.#tickets.delete(k);
    }
  }
}

function rfc822({ from, to, subject, body }) {
  return `From: ${from}\r\nTo: ${to}\r\nSubject: ${subject}\r\n\r\n${dotStuff(body)}`;
}

function attachReplyReader(socket) {
  let buf = "";
  const lines = [];
  let waiter = null;
  socket.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    for (;;) {
      const i = buf.indexOf("\r\n");
      if (i < 0) break;
      lines.push(buf.slice(0, i));
      buf = buf.slice(i + 2);
    }
    if (waiter) {
      const got = takeReply(lines);
      if (got != null) {
        const w = waiter;
        waiter = null;
        w.resolve(got);
      }
    }
  });
  function nextReply(timeoutMs) {
    return new Promise((resolve, reject) => {
      const got = takeReply(lines);
      if (got != null) {
        resolve(got);
        return;
      }
      const timer = setTimeout(() => {
        if (waiter && waiter.reject === reject) waiter = null;
        const err = new Error("timeout");
        err.reason = "timeout";
        reject(err);
      }, timeoutMs);
      waiter = {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject,
      };
    });
  }
  return { nextReply };
}

function takeReply(lines) {
  for (let i = 0; i < lines.length; i++) {
    if (/^\d{3} /.test(lines[i])) {
      const text = lines.slice(0, i + 1).join("\r\n");
      lines.splice(0, i + 1);
      return text;
    }
  }
  return null;
}

/** 4xx before the terminator is greylist/temp — not_sent, retry. After the
 *  terminator a 4xx is indeterminate (the DATA may already be queued). */
function smtpFail(reply, { afterTerminator = false } = {}) {
  const text = String(reply || "");
  if (afterTerminator) {
    if (/^4\d\d/.test(text)) return { ok: false, reason: "smtp_indeterminate", reply: text };
    return { ok: false, reason: "smtp_rejected", reply: text };
  }
  if (/^4\d\d/.test(text)) return { ok: false, reason: "not_sent", reply: text };
  return { ok: false, reason: "smtp_rejected", reply: text };
}

export function sendSmtpMessage({
  host,
  port,
  from,
  to,
  subject,
  body,
  timeoutMs = MAIL_SMTP_TIMEOUT_MS,
  onBeforeTerminator,
} = {}) {
  return new Promise((resolve) => {
    let settled = false;
    let terminatorArmed = false;
    const failIo = () => done({ ok: false, reason: terminatorArmed ? "smtp_indeterminate" : "not_sent" });
    const done = (out) => {
      if (settled) return;
      settled = true;
      try {
        socket.destroy();
      } catch {
        /* */
      }
      resolve(out);
    };
    const socket = net.connect({ host, port }, () => {});
    const reader = attachReplyReader(socket);
    socket.on("error", failIo);
    socket.setTimeout(timeoutMs, () => {});
    (async () => {
      try {
        const greet = await reader.nextReply(timeoutMs);
        if (!String(greet).startsWith("220")) {
          done(smtpFail(greet));
          return;
        }
        socket.write("EHLO gas.mail\r\n");
        const ehlo = await reader.nextReply(timeoutMs);
        if (!String(ehlo).startsWith("250")) {
          done(smtpFail(ehlo));
          return;
        }
        socket.write(`MAIL FROM:<${from}>\r\n`);
        const mf = await reader.nextReply(timeoutMs);
        if (!String(mf).startsWith("250")) {
          done(smtpFail(mf));
          return;
        }
        socket.write(`RCPT TO:<${to}>\r\n`);
        const rt = await reader.nextReply(timeoutMs);
        if (!String(rt).startsWith("250")) {
          done(smtpFail(rt));
          return;
        }
        socket.write("DATA\r\n");
        const go = await reader.nextReply(timeoutMs);
        if (!String(go).startsWith("354")) {
          done(smtpFail(go));
          return;
        }
        socket.write(rfc822({ from, to, subject, body }));
        if (settled) return;
        if (typeof onBeforeTerminator === "function") {
          await onBeforeTerminator();
        }
        if (settled) return;
        terminatorArmed = true;
        socket.write("\r\n.\r\n");
        let rc;
        try {
          rc = await reader.nextReply(timeoutMs);
        } catch (e) {
          if (e?.reason === "timeout") {
            done({ ok: false, reason: "smtp_indeterminate" });
            return;
          }
          failIo();
          return;
        }
        if (String(rc).startsWith("250")) {
          done({ ok: true, reason: null, reply: rc });
          return;
        }
        done(smtpFail(rc, { afterTerminator: true }));
      } catch (e) {
        if (e?.reason === "timeout") failIo();
        else failIo();
      }
    })();
  });
}

export function startFakeSmtp(opts = {}) {
  const hangAfterDot = Boolean(opts.hangAfterDot);
  const resetAfterRcpt = Boolean(opts.resetAfterRcpt);
  const dataCode = Number(opts.dataCode || 250);
  const rcptCode = Number(opts.rcptCode || 250);
  const messages = [];
  const server = net.createServer((sock) => {
    let buf = "";
    let inData = false;
    let dataBuf = "";
    const envelope = { from: "", to: [] };
    sock.write("220 fake\r\n");
    sock.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      for (;;) {
        if (inData) {
          const end = buf.indexOf("\r\n.\r\n");
          if (end < 0) return;
          dataBuf += buf.slice(0, end);
          buf = buf.slice(end + 5);
          inData = false;
          messages.push({ from: envelope.from, to: [...envelope.to], data: dataBuf });
          if (hangAfterDot) return;
          sock.write(`${dataCode} ${dataCode === 250 ? "ok" : "no"}\r\n`);
          dataBuf = "";
          continue;
        }
        const nl = buf.indexOf("\r\n");
        if (nl < 0) return;
        const line = buf.slice(0, nl);
        buf = buf.slice(nl + 2);
        const u = line.toUpperCase();
        if (u.startsWith("EHLO") || u.startsWith("HELO")) {
          sock.write("250-FAKE\r\n250 HELP\r\n");
        } else if (u.startsWith("MAIL FROM:")) {
          envelope.from = line.slice(10).trim().replace(/^<|>$/g, "");
          sock.write("250 ok\r\n");
        } else if (u.startsWith("RCPT TO:")) {
          envelope.to.push(line.slice(8).trim().replace(/^<|>$/g, ""));
          if (resetAfterRcpt) {
            sock.destroy();
            return;
          }
          sock.write(`${rcptCode} ${rcptCode === 250 ? "ok" : "no"}\r\n`);
        } else if (u === "DATA") {
          inData = true;
          sock.write("354 go\r\n");
        } else if (u === "QUIT") {
          sock.write("221 bye\r\n");
          sock.end();
        } else {
          sock.write("250 ok\r\n");
        }
      }
    });
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        host: "127.0.0.1",
        port: addr.port,
        messages,
        close: () =>
          new Promise((done) => {
            server.close(() => done());
          }),
      });
    });
  });
}

/**
 * The answer to a request for a mail this grant already holds, in whatever
 * state it is now (`conflict` when the request is another message); null when
 * there is none. A repeat reserves nothing, so the broker is not asked again:
 * its no to a turn since over or a grant spent at the hold would tell the
 * caller the mail failed while a person can still confirm it.
 */
function heldAlready(ctx, { grant_id, slot, subject, body }) {
  const found = findState(ctx.dirs, grant_id);
  if (!found) return null;
  const loaded = loadHold(found.path);
  if (loaded.reason === "not_a_file") return { ok: false, reason: "not_a_file" };
  const row = loaded.row;
  if (!row) return { ok: false, reason: "busy" };
  if (row.slot !== slot || row.subject !== subject || row.body !== body) {
    return { ok: false, reason: "conflict" };
  }
  return { ok: true, reason: null, status: found.state, digest: row.digest, grant_id };
}

function reserveHold(ctx, { grant_id, slot, subject, body, valid_until, check_id = null }) {
    if (/[\r\n]/.test(String(subject || ""))) return { ok: false, reason: "usage" };
    if (mailBodyForbidden(body)) return { ok: false, reason: "usage" };
    const until = pinValidUntil(valid_until);
    if (until == null) return { ok: false, reason: "usage" };
    const spec = ctx.slots.get(slot);
    if (!spec) return { ok: false, reason: "unknown_slot" };
    const already = heldAlready(ctx, { grant_id, slot, subject, body });
    if (already) return already;
  const row = {
    kind: "hold",
    grant_id,
    slot,
    from: spec.from,
    to: spec.to,
    subject,
    body,
    valid_until: until,
    catalog_id: ctx.catalog_id,
  };
  row.digest = holdDigest(row);
  if (!row.digest) return { ok: false, reason: "usage" };
  const path = join(ctx.dirs[MAIL_STATES.held], grant_id);
  try {
    writeHoldExclusive(path, row);
  } catch (e) {
    if (e && e.code === "EEXIST") {
      const again = findState(ctx.dirs, grant_id);
      if (!again) return { ok: false, reason: "busy" };
      const existing = loadHold(again.path);
        if (existing.reason === "not_a_file") return { ok: false, reason: "not_a_file" };
        if (!existing.row) return { ok: false, reason: "busy" };
        if (existing.row.digest !== row.digest) return { ok: false, reason: "conflict" };
        return { ok: true, reason: null, status: again.state, digest: existing.row.digest, grant_id };
    }
    throw e;
  }
  fsyncDir(ctx.dirs[MAIL_STATES.held]);
  appendJournal(ctx.holdRoot, {
    kind: "held",
    grant_id,
    slot,
    digest: row.digest,
    catalog_id: ctx.catalog_id,
    from: spec.from,
    to: spec.to,
    ...(check_id ? { check_id } : {}),
  });
  return { ok: true, reason: null, status: MAIL_STATES.held, digest: row.digest, grant_id };
}

function confirmHold(ctx, { grant_id, digest, peer }) {
  const found = findState(ctx.dirs, grant_id);
  if (!found) return { ok: false, reason: "not_found" };
  const loaded = loadHold(found.path);
  if (loaded.reason === "not_a_file") return { ok: false, reason: "not_a_file" };
  const row = loaded.row;
  const recomputed = row ? holdDigest(row) : null;
  const want = String(digest || "");
  if (!row || !recomputed || recomputed !== row.digest || recomputed !== want) {
    return { ok: false, reason: "digest_mismatch" };
  }
  if (found.state === MAIL_STATES.confirmed || found.state === MAIL_STATES.attempting || found.state === MAIL_STATES.receipted) {
    return { ok: true, reason: null, status: found.state, digest: row.digest, grant_id };
  }
  if (found.state !== MAIL_STATES.held) {
    return { ok: false, reason: found.state, status: found.state };
  }
  const until = pinValidUntil(row.valid_until);
  if (until == null || Math.floor(Date.now() / 1000) > until) {
    return { ok: false, reason: "grant_expired", status: found.state };
  }
  try {
    exclusiveRename(found.path, join(ctx.dirs[MAIL_STATES.confirmed], grant_id));
  } catch (e) {
    return { ok: false, reason: e?.reason || "busy" };
  }
  const dst = join(ctx.dirs[MAIL_STATES.confirmed], grant_id);
  const now = new Date();
  try {
    utimesSync(dst, now, now);
  } catch {
    /* occupancy is the authority */
  }
  fsyncDir(ctx.dirs[MAIL_STATES.confirmed]);
  appendJournal(ctx.holdRoot, {
    kind: "confirmed",
    grant_id,
    digest: row.digest,
    catalog_id: row.catalog_id,
    peer_uid: Number.isInteger(peer?.uid) ? peer.uid : null,
    peer_pid: Number.isInteger(peer?.pid) ? peer.pid : null,
    at: Math.floor(Date.now() / 1000),
    until,
  });
  return { ok: true, reason: null, status: MAIL_STATES.confirmed, digest: row.digest, grant_id };
}

function cancelHold(ctx, { grant_id, digest }) {
  const found = findState(ctx.dirs, grant_id);
  if (!found) return { ok: false, reason: "not_found" };
  const loaded = loadHold(found.path);
  if (loaded.reason === "not_a_file") return { ok: false, reason: "not_a_file" };
  const row = loaded.row;
  const recomputed = row ? holdDigest(row) : null;
  if (!row || !recomputed || recomputed !== row.digest || recomputed !== String(digest || "")) {
    return { ok: false, reason: "digest_mismatch" };
  }
  if (found.state === MAIL_STATES.canceled) {
    return { ok: true, reason: null, status: MAIL_STATES.canceled, digest: row.digest, grant_id };
  }
  if (found.state === MAIL_STATES.attempting || found.state === MAIL_STATES.receipted || found.state === MAIL_STATES.quarantined) {
    return { ok: false, reason: found.state, status: found.state };
  }
  try {
    exclusiveRename(found.path, join(ctx.dirs[MAIL_STATES.canceled], grant_id));
  } catch (e) {
    const again = findState(ctx.dirs, grant_id);
    if (again?.state === MAIL_STATES.attempting || again?.state === MAIL_STATES.receipted) {
      return { ok: false, reason: again.state, status: again.state };
    }
    return { ok: false, reason: e?.reason || "busy" };
  }
  fsyncDir(ctx.dirs[MAIL_STATES.canceled]);
  appendJournal(ctx.holdRoot, { kind: "canceled", grant_id, digest: row.digest });
  return { ok: true, reason: null, status: MAIL_STATES.canceled, digest: row.digest, grant_id };
}

function eligibleConfirmed(ctx, grant_id) {
  const p = join(ctx.dirs[MAIL_STATES.confirmed], grant_id);
  if (!existsSync(p)) return false;
  try {
    const st = statSync(p);
    if (!isRegularHold(st)) return false;
    return st.mtimeMs + ctx.holdMs <= Date.now();
  } catch {
    return false;
  }
}

// The refusals that do not change: a lease that was stopped or expired, or
// one whose work it received (dependency_not_active), or whose catalog row
// was withdrawn (row_withdrawn: a restore does not bring the lease back), a
// grant read and found to be for something else, or a hold whose sender or
// recipient is not the lease's (both are fixed when made). After any other, such as a
// grant the broker could not read this time, the hold waits and is asked about
// again.
const LEASE_STOPPED = ["lease_not_active", "parent_not_active", "lease_expired", "parent_expired", "dependency_not_active", "row_withdrawn"];
const BROKER_FINAL = new Set([...LEASE_STOPPED, ...LEASE_STOPPED.map((r) => `writer_${r}`), "not_a_mail_grant", "grant_mismatch", "dest_mismatch"]);

/**
 * Why a hold that did not read never will: not a regular file, or its bytes
 * are not a hold. Null when the read itself failed (too many open files, an
 * I/O error), which says nothing about the hold.
 */
function damagedHold(path) {
  try {
    if (!isRegularHold(lstatSync(path))) return "not_a_file";
    const text = readFileSync(path, "utf8");
    try {
      const json = JSON.parse(text);
      return json?.kind === "hold" && json.grant_id ? null : "unmatched";
    } catch {
      return "unmatched";
    }
  } catch {
    return null;
  }
}

/**
 * A confirmed hold the broker cannot be asked about, because it did not read.
 * It is never sent: a later read can succeed, and would send it unasked. A
 * damaged one is quarantined; any other stays confirmed and touched, and the
 * broker is asked once it reads.
 */
function unreadHold(ctx, src, grant_id) {
  const damaged = damagedHold(src);
  if (damaged) {
    try {
      exclusiveRename(src, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
    } catch (e) {
      return { ok: false, reason: e?.reason || "busy", grant_id };
    }
    fsyncDir(ctx.dirs[MAIL_STATES.quarantined]);
    appendJournal(ctx.holdRoot, { kind: "quarantined", grant_id, digest: null, reason: damaged });
    return { ok: false, reason: damaged, status: MAIL_STATES.quarantined, grant_id };
  }
  const now = new Date();
  try {
    utimesSync(src, now, now);
    appendJournal(ctx.holdRoot, { kind: "not_sent", grant_id, digest: null, reason: "hold_unreadable" });
  } catch {
    /* what stopped the read can stop these too; the hold stays confirmed */
  }
  return { ok: false, reason: "hold_unreadable", status: MAIL_STATES.confirmed, grant_id };
}

/**
 * Without a broker, yes. With one, its answer before a hold is reserved for
 * this grant, slot, message and valid_until, with the sender and recipient
 * the slot gives it. Any no, or no answer, reserves nothing, and the caller
 * may ask again: nothing is held, so nothing waits. A yes that does not say
 * it checked a hold is from a broker that judged it as a send, without the
 * grant's spend or expiry, and is a no (broker_too_old).
 */
async function holdAllowed(ctx, { grant_id, slot, subject, body, valid_until }) {
  if (!ctx.broker) return { ok: true, check_id: null };
  const spec = ctx.slots.get(slot);
  if (!spec) return { ok: false, reason: "unknown_slot" };
  let answer;
  try {
    answer = await ctx.broker({
      op: "mail.check",
      stage: "hold",
      grant_id,
      slot,
      effect_id: mailEffectId({ slot, subject, body }),
      valid_until,
      dest_digest: mailDestDigest(spec),
    });
  } catch {
    answer = { ok: false, error: "broker_unavailable" };
  }
  if (answer?.ok === true && answer.stage === "hold") return { ok: true, check_id: answer.check_id ?? null };
  const reason = answer?.ok === true ? "broker_too_old" : answer?.error || "broker_refused";
  const check_id = typeof answer?.check_id === "string" ? answer.check_id : null;
  try {
    appendJournal(ctx.holdRoot, { kind: "hold_refused", grant_id, digest: null, reason, check_id });
  } catch {
    /* refused either way */
  }
  return { ok: false, reason, ...(check_id ? { check_id } : {}) };
}

/**
 * Without a broker, yes. With one, its answer for this confirmed hold. A
 * recorded refusal that will not change (BROKER_FINAL) cancels the hold; any
 * other no (unreachable, timed out, not recorded, a fault) leaves it confirmed
 * and touched, so the drain waits before it asks again. Either way nothing is
 * sent.
 */
async function sendAllowed(ctx, src, grant_id) {
  if (!ctx.broker) return { ok: true, check_id: null, effect_id: null, dest_digest: null, valid_until: null };
  const row = loadHold(src).row;
  if (!row) return { ok: false, out: unreadHold(ctx, src, grant_id) };
  const effect_id = mailEffectId(row);
  const dest_digest = mailDestDigest(row);
  const valid_until = row.valid_until;
  let answer;
  try {
    answer = await ctx.broker({ op: "mail.check", stage: "send", grant_id, slot: row.slot, effect_id, valid_until, dest_digest });
  } catch {
    answer = { ok: false, error: "broker_unavailable" };
  }
  if (answer?.ok) {
    appendJournal(ctx.holdRoot, { kind: "send_checked", grant_id, digest: row.digest, check_id: answer.check_id ?? null });
    return { ok: true, check_id: answer.check_id ?? null, effect_id, dest_digest, valid_until };
  }
  const reason = answer?.error || "broker_refused";
  if (answer?.check_id && BROKER_FINAL.has(reason)) {
    try {
      exclusiveRename(src, join(ctx.dirs[MAIL_STATES.canceled], grant_id));
    } catch (e) {
      return { ok: false, out: { ok: false, reason: e?.reason || "busy", grant_id } };
    }
    fsyncDir(ctx.dirs[MAIL_STATES.canceled]);
    appendJournal(ctx.holdRoot, { kind: "refused", grant_id, digest: row.digest, reason, check_id: answer.check_id });
    return { ok: false, out: { ok: false, reason, status: MAIL_STATES.canceled, grant_id } };
  }
  const now = new Date();
  try {
    utimesSync(src, now, now);
  } catch {
    /* occupancy is the authority; mtime is the drain clock */
  }
  appendJournal(ctx.holdRoot, { kind: "not_sent", grant_id, digest: row.digest, reason });
  return { ok: false, out: { ok: false, reason, status: MAIL_STATES.confirmed, grant_id } };
}

async function sendOne(ctx, grant_id) {
  const src = join(ctx.dirs[MAIL_STATES.confirmed], grant_id);
  const attempting = join(ctx.dirs[MAIL_STATES.attempting], grant_id);
  const allowed = await sendAllowed(ctx, src, grant_id);
  if (!allowed.ok) return allowed.out;
  try {
    exclusiveRename(src, attempting);
  } catch (e) {
    return { ok: false, reason: e?.reason || "busy", grant_id };
  }
  fsyncDir(ctx.dirs[MAIL_STATES.attempting]);
  const loaded = loadHold(attempting);
  if (loaded.reason === "not_a_file") {
    try {
      exclusiveRename(attempting, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
    } catch {
      /* */
    }
    return { ok: false, reason: "not_a_file", grant_id };
  }
  const row = loaded.row;
  if (!row) {
    try {
      exclusiveRename(attempting, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
    } catch {
      /* */
    }
    return { ok: false, reason: "unmatched", grant_id };
  }
  const pin = holdDigest(row);
  if (!pin || pin !== row.digest) {
    try {
      exclusiveRename(attempting, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
    } catch {
      /* */
    }
    fsyncDir(ctx.dirs[MAIL_STATES.quarantined]);
    appendJournal(ctx.holdRoot, {
      kind: "quarantined",
      grant_id,
      digest: row.digest,
      reason: "digest_mismatch",
    });
    return { ok: false, reason: "digest_mismatch", status: MAIL_STATES.quarantined, grant_id };
  }
  if (
    allowed.effect_id &&
    (mailEffectId(row) !== allowed.effect_id || mailDestDigest(row) !== allowed.dest_digest || row.valid_until !== allowed.valid_until)
  ) {
    try {
      exclusiveRename(attempting, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
    } catch {
      /* */
    }
    fsyncDir(ctx.dirs[MAIL_STATES.quarantined]);
    appendJournal(ctx.holdRoot, { kind: "quarantined", grant_id, digest: row.digest, reason: "changed_since_check" });
    return { ok: false, reason: "changed_since_check", status: MAIL_STATES.quarantined, grant_id };
  }
  const smtp = ctx.smtp;
  const out = await sendSmtpMessage({
    host: smtp.host,
    port: smtp.port,
    from: row.from,
    to: row.to,
    subject: row.subject,
    body: row.body,
    timeoutMs: ctx.sendTimeoutMs,
    onBeforeTerminator: () => {
      appendJournal(ctx.holdRoot, {
        kind: "terminator_armed",
        grant_id,
        digest: row.digest,
      });
    },
  });
  if (out.ok) {
    try {
      exclusiveRename(attempting, join(ctx.dirs[MAIL_STATES.receipted], grant_id));
    } catch (e) {
      return { ok: false, reason: e?.reason || "busy", grant_id };
    }
    fsyncDir(ctx.dirs[MAIL_STATES.receipted]);
    appendJournal(ctx.holdRoot, {
      kind: "receipted",
      grant_id,
      digest: row.digest,
      catalog_id: row.catalog_id,
      from: row.from,
      to: row.to,
    });
    return { ok: true, reason: null, status: MAIL_STATES.receipted, digest: row.digest, grant_id };
  }
  if (out.reason === "not_sent") {
    const back = join(ctx.dirs[MAIL_STATES.confirmed], grant_id);
    try {
      exclusiveRename(attempting, back);
    } catch (e) {
      return { ok: false, reason: e?.reason || "busy", grant_id };
    }
    const now = new Date();
    try {
      utimesSync(back, now, now);
    } catch {
      /* occupancy is the authority; mtime is the drain clock */
    }
    fsyncDir(ctx.dirs[MAIL_STATES.confirmed]);
    appendJournal(ctx.holdRoot, {
      kind: "not_sent",
      grant_id,
      digest: row.digest,
    });
    return { ok: false, reason: "not_sent", status: MAIL_STATES.confirmed, grant_id };
  }
  try {
    exclusiveRename(attempting, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
  } catch {
    /* already gone */
  }
  fsyncDir(ctx.dirs[MAIL_STATES.quarantined]);
  appendJournal(ctx.holdRoot, {
    kind: "quarantined",
    grant_id,
    digest: row.digest,
    reason: out.reason,
  });
  return { ok: false, reason: out.reason, status: MAIL_STATES.quarantined, grant_id };
}

/**
 * Handle every confirmed hold whose wait is over, up to MAIL_DRAIN_MAX at once
 * over all passes, so one slow answer does not keep the others waiting. A pass
 * starts while an earlier one still waits on the broker or the relay: a hold
 * is in `ctx.handling` from before its question until its outcome is on disk,
 * so it has one question open at a time and its wait after a no is kept. The
 * set needs no recovery: one applier serves a hold root, and a hold still
 * being asked about is in confirmed. A pass that finds no room leaves the rest
 * to the next.
 */
export async function drainMail(ctx) {
  const names = readdirSync(ctx.dirs[MAIL_STATES.confirmed]).filter((n) => GRANT_ID.test(n));
  const results = [];
  let next = 0;
  const work = async () => {
    while (next < names.length && ctx.handling.size < MAIL_DRAIN_MAX) {
      const at = next++;
      const grant_id = names[at];
      if (ctx.handling.has(grant_id) || !eligibleConfirmed(ctx, grant_id)) continue;
      ctx.handling.add(grant_id);
      try {
        results[at] = await sendOne(ctx, grant_id);
      } finally {
        ctx.handling.delete(grant_id);
      }
    }
  };
  await Promise.all(Array.from({ length: MAIL_DRAIN_MAX }, work));
  return results.filter(Boolean);
}

function uniqueForwardDest(a, b) {
  const hits = [];
  for (const [src, dst] of FORWARD_DEST) {
    if ((a === src && b === dst) || (a === dst && b === src)) hits.push(dst);
  }
  return hits.length === 1 ? hits[0] : null;
}

function namesForGrant(ctx, grant_id) {
  const found = [];
  for (const state of PRIMARY) {
    const p = join(ctx.dirs[state], grant_id);
    try {
      const st = statSync(p);
      if (st.isFile()) found.push({ state, path: p, st });
    } catch {
      /* missing */
    }
  }
  return found;
}

function dropStateName(ctx, row) {
  unlinkSync(row.path);
  fsyncDir(ctx.dirs[row.state]);
}

function quarantineTwoNames(ctx, grant_id, found) {
  appendJournal(ctx.holdRoot, { kind: "repair_intent", grant_id, keep: MAIL_STATES.quarantined, reason: "two_names_unordered" });
  const q = join(ctx.dirs[MAIL_STATES.quarantined], grant_id);
  if (!found.some((f) => f.state === MAIL_STATES.quarantined)) {
    try {
      linkSync(found[0].path, q);
    } catch {
      /* dest exists */
    }
  }
  for (const row of found) {
    if (row.state === MAIL_STATES.quarantined) continue;
    try {
      dropStateName(ctx, row);
    } catch {
      /* already gone */
    }
  }
  fsyncDir(ctx.dirs[MAIL_STATES.quarantined]);
  appendJournal(ctx.holdRoot, { kind: "quarantined", grant_id, reason: "two_names_unordered" });
}

/** A crash between link() and unlink() in exclusiveRename leaves one hold
 *  under two state names, which every reader refuses (nlink 2). Unique
 *  forward dest is kept; anything else quarantines. Journal intent first. */
export function repairTwoNames(ctx) {
  const ids = new Set();
  for (const state of PRIMARY) {
    for (const n of readdirSync(ctx.dirs[state]).filter((name) => GRANT_ID.test(name))) ids.add(n);
  }
  const out = [];
  for (const grant_id of ids) {
    const found = namesForGrant(ctx, grant_id);
    if (found.length <= 1) continue;
    const dest =
      found.length === 2 && found[0].st.ino === found[1].st.ino
        ? uniqueForwardDest(found[0].state, found[1].state)
        : null;
    if (dest) {
      const drop = found.find((f) => f.state !== dest);
      const keep = found.find((f) => f.state === dest);
      appendJournal(ctx.holdRoot, { kind: "repair_intent", grant_id, keep: dest, drop: drop.state });
      dropStateName(ctx, drop);
      appendJournal(ctx.holdRoot, { kind: "repaired", grant_id, dropped: drop.state, kept: keep.state });
      out.push({ grant_id, kept: dest });
      continue;
    }
    quarantineTwoNames(ctx, grant_id, found);
    out.push({ grant_id, kept: MAIL_STATES.quarantined });
  }
  return out;
}

/** Quarantine leftover attempting only. Never held, never confirmed.
 *  Expiry is a confirm check, not a startup sweep. Never resend. */
export function rescanAttempting(ctx) {
  const names = readdirSync(ctx.dirs[MAIL_STATES.attempting]).filter((n) => GRANT_ID.test(n));
  const out = [];
  for (const grant_id of names) {
    const src = join(ctx.dirs[MAIL_STATES.attempting], grant_id);
    try {
      exclusiveRename(src, join(ctx.dirs[MAIL_STATES.quarantined], grant_id));
    } catch (e) {
      out.push({ grant_id, reason: e?.reason || "busy" });
      continue;
    }
    appendJournal(ctx.holdRoot, { kind: "quarantined", grant_id, reason: "rescan_attempting" });
    out.push({ grant_id, reason: "rescan_attempting" });
  }
  fsyncDir(ctx.dirs[MAIL_STATES.quarantined]);
  return out;
}

async function handle(req, res, ctx) {
  const url = String(req.url || "").split("?")[0];
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  if (ctx.channel === "apply" && (url === "/confirm" || url === "/cancel")) {
    sendJson(res, 403, { ok: false, reason: "operator_only" });
    return;
  }
  if (ctx.channel === "confirm" && url !== "/confirm" && url !== "/cancel") {
    sendJson(res, 403, { ok: false, reason: "apply_only" });
    return;
  }
  let peer = { skipped: true, uid: null, pid: null };
  if (ctx.channel === "confirm") {
    peer = readPeerCred(req.socket, ctx.peercredBin);
    if (!peerMatchesPin(peer, ctx.confirmPeerUid)) {
      sendJson(res, 403, { ok: false, reason: "peer_uid_mismatch" });
      return;
    }
  }
  let json = {};
  try {
    json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
  } catch (e) {
    sendJson(res, 400, { ok: false, reason: e?.message === "too_large" ? "too_large" : "invalid" });
    return;
  }
  if (rejectSmtp(json)) {
    sendJson(res, 400, { ok: false, reason: "smtp_not_allowed" });
    return;
  }
  if (rejectRecipients(json)) {
    sendJson(res, 400, { ok: false, reason: "to_not_allowed" });
    return;
  }
  if (rejectDestRoot(json)) {
    sendJson(res, 400, { ok: false, reason: "dest_root_not_allowed" });
    return;
  }
  const allowed = keysFor(url);
  if (allowed && unexpectedFields(json, allowed)) {
    sendJson(res, 400, { ok: false, reason: "dest_root_not_allowed" });
    return;
  }
  if (url === "/ticket" || url.startsWith("/ticket")) {
    const slot = String(json.slot || "").trim();
    if (!ctx.slots.has(slot)) {
      sendJson(res, 403, { ok: false, reason: "unknown_slot" });
      return;
    }
    const issued = ctx.tickets.issue(slot);
    sendJson(res, issued.ok ? 200 : 403, issued);
    return;
  }
  if (url === "/revoke") {
    ctx.tickets.revoke(json.ticket);
    sendJson(res, 200, { ok: true });
    return;
  }
  if (url === "/confirm") {
    const grant_id = String(json.grant_id || "").trim();
    const digest = String(json.digest || "").trim();
    if (!GRANT_ID.test(grant_id)) {
      sendJson(res, 400, { ok: false, reason: "invalid_grant" });
      return;
    }
    if (!GRANT_ID.test(digest)) {
      sendJson(res, 400, { ok: false, reason: "digest_mismatch" });
      return;
    }
    const out = confirmHold(ctx, { grant_id, digest, peer });
    sendJson(res, out.ok ? 200 : 400, out);
    return;
  }
  if (url === "/cancel") {
    const grant_id = String(json.grant_id || "").trim();
    const digest = String(json.digest || "").trim();
    if (!GRANT_ID.test(grant_id)) {
      sendJson(res, 400, { ok: false, reason: "invalid_grant" });
      return;
    }
    if (!GRANT_ID.test(digest)) {
      sendJson(res, 400, { ok: false, reason: "digest_mismatch" });
      return;
    }
    const out = cancelHold(ctx, { grant_id, digest });
    sendJson(res, out.ok ? 200 : 400, out);
    return;
  }
  const redeemed = ctx.tickets.redeem(json.ticket);
  if (!redeemed.ok) {
    sendJson(res, 401, { ok: false, reason: redeemed.reason });
    return;
  }
  if (url !== "/apply") {
    sendJson(res, 404, { ok: false, reason: "not_found" });
    return;
  }
  const grant_id = String(json.grant_id || "").trim();
  if (!GRANT_ID.test(grant_id)) {
    sendJson(res, 400, { ok: false, reason: "invalid_grant" });
    return;
  }
  const slotFromBody = json.slot != null && String(json.slot).trim() !== "" ? String(json.slot).trim() : null;
  if (slotFromBody && slotFromBody !== redeemed.slot) {
    sendJson(res, 403, { ok: false, reason: "unknown_slot" });
    return;
  }
  const subject = String(json.subject || "").trim();
  const body = String(json.body || "");
  if (!subject || !body) {
    sendJson(res, 400, { ok: false, reason: "no_message" });
    return;
  }
  if (/[\r\n]/.test(subject) || mailBodyForbidden(body)) {
    sendJson(res, 400, { ok: false, reason: "usage" });
    return;
  }
  const until = pinValidUntil(json.valid_until);
  if (until == null) {
    sendJson(res, 400, { ok: false, reason: "usage" });
    return;
  }
  const already = heldAlready(ctx, { grant_id, slot: redeemed.slot, subject, body });
  if (already) {
    sendJson(res, already.ok ? 200 : 400, already);
    return;
  }
  const asked = await holdAllowed(ctx, { grant_id, slot: redeemed.slot, subject, body, valid_until: until });
  if (!asked.ok) {
    sendJson(res, 403, asked);
    return;
  }
  const out = reserveHold(ctx, { grant_id, slot: redeemed.slot, subject, body, valid_until: until, check_id: asked.check_id });
  sendJson(res, out.ok ? 200 : 400, out);
}

function probeSmtp({ host, port, timeoutMs = 2000 }) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error("no_smtp"));
    }, timeoutMs);
    const fail = () => {
      clearTimeout(timer);
      socket.destroy();
      reject(new Error("no_smtp"));
    };
    socket.once("error", fail);
    socket.once("data", (chunk) => {
      clearTimeout(timer);
      socket.destroy();
      if (String(chunk).startsWith("220")) resolve();
      else reject(new Error("no_smtp"));
    });
  });
}

export async function startMailApplier({
  catalog,
  ttlMs = MAIL_TICKET_TTL_MS,
  holdMs = MAIL_HOLD_MS,
  sendTimeoutMs = MAIL_SMTP_TIMEOUT_MS,
  holdRoot,
  smtp,
  fakeSmtp,
  autoDrain = false,
  confirmPeerUid: confirmPeerUidOpt,
  broker = null,
} = {}) {
  const slots = mailSlotsFromCatalog(catalog);
  if (slots.size === 0) return Promise.reject(new Error("no_mail_slot"));
  const confirmPeerUid = pinConfirmPeerUid(confirmPeerUidOpt ?? process.env.CONFIRM_PEER_UID);
  if (confirmPeerUid == null) {
    return Promise.reject(new Error("no_confirm_peer_uid"));
  }
  let ownedFake = null;
  let smtpConn = smtp;
  if (!smtpConn && fakeSmtp) {
    ownedFake = await startFakeSmtp(fakeSmtp === true ? {} : fakeSmtp);
    smtpConn = { host: ownedFake.host, port: ownedFake.port };
  }
  if (!smtpConn?.host || !Number(smtpConn.port)) {
    return Promise.reject(new Error("no_smtp"));
  }
  try {
    await probeSmtp({ host: smtpConn.host, port: Number(smtpConn.port) });
  } catch (e) {
    if (ownedFake) await ownedFake.close();
    return Promise.reject(e instanceof Error ? e : new Error("no_smtp"));
  }
  const dir = String(holdRoot || "").trim();
  if (!dir) {
    if (ownedFake) await ownedFake.close();
    return Promise.reject(new Error("no_hold_root"));
  }
  let dirFd = null;
  try {
    dirFd = pinHoldRoot(dir);
  } catch (e) {
    if (ownedFake) await ownedFake.close();
    return Promise.reject(e instanceof Error ? e : new Error("hold_root_not_private"));
  }
  const releaseRoot = () => {
    if (dirFd == null) return;
    try {
      closeSync(dirFd);
    } catch {
      /* */
    }
    dirFd = null;
  };
  const applyPath = sockPath(dir, "applier.sock");
  const confirmPath = sockPath(dir, "confirm.sock");
  // A unix socket path holds at most 107 bytes: a deeper hold root cannot listen.
  if (
    process.platform !== "win32" &&
    Math.max(Buffer.byteLength(applyPath), Buffer.byteLength(confirmPath)) > 107
  ) {
    releaseRoot();
    if (ownedFake) await ownedFake.close();
    const err = new Error("hold_root_path_too_long");
    err.reason = "hold_root_path_too_long";
    return Promise.reject(err);
  }
  if ((await sockInUse(applyPath)) || (await sockInUse(confirmPath))) {
    releaseRoot();
    if (ownedFake) await ownedFake.close();
    const err = new Error("hold_root_in_use");
    err.reason = "hold_root_in_use";
    return Promise.reject(err);
  }
  if (typeof process.getuid === "function" && confirmPeerUid === process.getuid()) {
    process.stderr.write(
      "mail applier: CONFIRM_PEER_UID equals applier uid; confirm.sock is not a uid boundary\n",
    );
  }
  const unlinkSock = (p) => {
    if (process.platform === "win32") return;
    try {
      unlinkSync(p);
    } catch {
      /* fresh */
    }
  };
  unlinkSock(applyPath);
  unlinkSock(confirmPath);
  const ctx = {
    slots,
    dirs: null,
    holdRoot: dir,
    catalog_id: "",
    tickets: null,
    ttlMs,
    holdMs,
    sendTimeoutMs,
    smtp: smtpConn,
    confirmPeerUid,
    peercredBin: null,
    broker,
  };
  let serving = false;
  const onRequest = (channel) => (req, res) => {
    if (!serving) {
      sendJson(res, 503, { ok: false, reason: "starting" });
      return;
    }
    handle(req, res, { ...ctx, channel }).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "applier_failed" });
    });
  };
  const applyServer = http.createServer(onRequest("apply"));
  const confirmServer = http.createServer(onRequest("confirm"));
  let timer = null;
  const prevUmask = process.platform === "win32" ? null : process.umask(0o077);
  const listen = (server, path) =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(path, () => {
        try {
          chmodSync(path, 0o600);
        } catch {
          /* win32 */
        }
        resolve();
      });
    });
  try {
    await listen(applyServer, applyPath);
    await listen(confirmServer, confirmPath);
  } catch (e) {
    if (prevUmask != null) process.umask(prevUmask);
    applyServer.close();
    confirmServer.close();
    unlinkSock(applyPath);
    unlinkSock(confirmPath);
    releaseRoot();
    if (ownedFake) await ownedFake.close();
    const err = new Error("hold_root_in_use");
    err.reason = "hold_root_in_use";
    return Promise.reject(err);
  }
  if (prevUmask != null) process.umask(prevUmask);
  let peercredBin = null;
  if (process.platform === "linux") {
    try {
      peercredBin = compilePeercred(join(dir, "peercred"));
    } catch {
      applyServer.close();
      confirmServer.close();
      unlinkSock(applyPath);
      unlinkSock(confirmPath);
      releaseRoot();
      if (ownedFake) await ownedFake.close();
      return Promise.reject(new Error("peercred_compile"));
    }
  }
  const dirs = stateDirs(dir);
  let catalog_id;
  try {
    writeRegistryFile(slots, join(dir, "registry"));
    catalog_id = catalogIdOf(join(dir, "registry"));
  } catch (e) {
    applyServer.close();
    confirmServer.close();
    unlinkSock(applyPath);
    unlinkSock(confirmPath);
    releaseRoot();
    if (ownedFake) await ownedFake.close();
    return Promise.reject(e instanceof Error ? e : new Error("registry"));
  }
  const tickets = new MailTickets({ ttlMs });
  ctx.dirs = dirs;
  ctx.catalog_id = catalog_id;
  ctx.tickets = tickets;
  ctx.handling = new Set();
  ctx.peercredBin = peercredBin;
  repairTwoNames(ctx);
  rescanAttempting(ctx);
  serving = true;
  if (autoDrain) {
    timer = setInterval(() => {
      drainMail(ctx).catch(() => {});
    }, Math.max(20, Math.min(holdMs || 20, 250)));
    if (typeof timer.unref === "function") timer.unref();
  }
  const closeOne = (server, path) =>
    new Promise((done) => {
      server.close(() => {
        unlinkSock(path);
        done();
      });
    });
  return {
    ticketSock: applyPath,
    confirmSock: confirmPath,
    holdRoot: dir,
    catalog_id,
    dirs,
    smtp: smtpConn,
    fake: ownedFake,
    drain: () => drainMail(ctx),
    close: async () => {
      if (timer) clearInterval(timer);
      serving = false;
      await closeOne(applyServer, applyPath);
      await closeOne(confirmServer, confirmPath);
      releaseRoot();
      if (ownedFake) await ownedFake.close();
    },
  };
}

function mailRequest(ticketSock, path, payload, timeout = 20_000) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (sock.startsWith("http://") || sock.startsWith("https://")) {
      resolve({ ok: false, reason: "gateway_only" });
      return;
    }
    if (!sock) {
      resolve({ ok: false, reason: "no_mail_applier" });
      return;
    }
    const body = JSON.stringify(payload || {});
    const req = http.request(
      {
        socketPath: sock,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
        },
        timeout,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => {
          try {
            const json = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
            resolve(json && typeof json === "object" ? json : { ok: false, reason: "io" });
          } catch {
            resolve({ ok: false, reason: "io" });
          }
        });
      },
    );
    req.on("error", () => resolve({ ok: false, reason: "no_mail_applier" }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_mail_applier" });
    });
    req.end(body);
  });
}

export function issueMailTicket(ticketSock, slot) {
  return mailRequest(ticketSock, "/ticket", { slot: String(slot || "") });
}

export function revokeMailTicket(ticketSock, ticket) {
  return mailRequest(ticketSock, "/revoke", { ticket: String(ticket || "") });
}

export function mailApplierApply(ticketSock, args = {}) {
  const payload = {
    ticket: args.ticket,
    slot: args.slot,
    grant_id: args.grant_id,
    subject: args.subject,
    body: args.body,
    valid_until: args.valid_until,
  };
  for (const key of ["to", "from", "cc", "bcc", "smtp", "dsn", "relay", "dest_root", "destRoot", "root", "extra"]) {
    if (args[key] !== undefined) payload[key] = args[key];
  }
  return mailRequest(ticketSock, "/apply", payload);
}

/** Operator confirm sock. Not GATEWAY_MAIL_APPLIER_SOCK. Not called from effect_mail.js. */
export function mailApplierConfirm(confirmSock, { grant_id, digest } = {}) {
  return mailRequest(confirmSock, "/confirm", { grant_id, digest });
}

/** Operator confirm sock. Not GATEWAY_MAIL_APPLIER_SOCK. Not called from effect_mail.js. */
export function mailApplierCancel(confirmSock, { grant_id, digest } = {}) {
  return mailRequest(confirmSock, "/cancel", { grant_id, digest });
}

export function mailApplierSock(env = process.env) {
  return String(env?.GATEWAY_MAIL_APPLIER_SOCK || "").trim();
}
