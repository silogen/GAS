// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// File hop Node side. Operator starts this process with a catalog. Dest-root
// is read from that catalog and snapshotted into a roots file the C helper
// uses. The unix-socket API accepts a slot index and a relative path — never
// dest_root. A dest_root field on the request is dest_root_not_allowed.
//
// Path escape is a correctness property of openat2 in the helper, not a
// trust boundary. Same-uid does not make the gateway unable to write.
// RESOLVE_NO_SYMLINKS is a chosen policy for a fresh dest-root.
//
// With a broker (GAS_BROKER_PROXY_SOCKET), an apply or resolve runs only
// when the broker confirms a file grant for exactly this slot, path and
// from -> to whose publish and writer leases are still ACTIVE (and, for an
// apply, unspent and unexpired). The grant_id format alone is not enough.
//
// The C helper is pinned: its source must match FILE_APPLIER_SRC_SHA256
// before it is compiled, and the compiled binary's digest is checked again
// before every run, so a swapped source or helper is refused. Same-uid is
// still not a boundary; this catches a swap, it does not stop a writer.

import http from "node:http";
import { execFile, execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { assertCatalog, assertHeldCatalogDests, fileSlotOnLease, isPinnedDestRoot, normalizeEgress, slotOnLease } from "./catalog.js";
import { APPLY_STATUS } from "./effect_grant.js";

const ZEROS40 = "0".repeat(40);

export const FILE_TICKET_TTL_MS = 60 * 1000;
export const FILE_APPLIER_SRC = join(dirname(fileURLToPath(import.meta.url)), "file_applier.c");
/** sha256 of file_applier.c. Changes in the same commit as the source. */
export const FILE_APPLIER_SRC_SHA256 = "sha256:00db8a0c0dc33208e10c8170c9a484ff4b34faff463d74b4680e9eb6d51fb3cb";
const SHA256 = /^sha256:[a-f0-9]{64}$/;

const SLOT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RELPATH = /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))(?!.*(?:^|\/)\.(?:\/|$))[A-Za-z0-9._][A-Za-z0-9._/-]*$/;
const FILE_HASH = /^(?:0{40}|sha256:[a-f0-9]{64})$/;
const GRANT_HEX = /^[a-f0-9]{8,64}$/;

export { isPinnedDestRoot, fileSlotOnLease, slotOnLease };

function validFileHash(value) {
  return FILE_HASH.test(String(value || ""));
}

function validGrantId(value) {
  return GRANT_HEX.test(String(value || "").trim());
}

export function fileSlotsFromCatalog(catalog) {
  assertCatalog(catalog);
  const slots = new Map();
  for (const row of catalog.rows) {
    for (const item of normalizeEgress(row.egress)) {
      if (item.audience !== "file") continue;
      if (!SLOT.test(item.slot) || !isPinnedDestRoot(item.dest_root)) {
        throw new Error(`catalog file slot ${item.slot || "?"} dest_root must be absolute`);
      }
      if (slots.has(item.slot)) throw new Error(`duplicate file slot ${item.slot}`);
      slots.set(item.slot, item.dest_root);
    }
  }
  return slots;
}

const sha256Of = (bytes) => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;

/** The `sha256:<hex>` digest of the file at `path`. */
export function fileApplierDigest(path) {
  return sha256Of(readFileSync(path));
}

/**
 * Compiles the helper from `src` once its bytes match FILE_APPLIER_SRC_SHA256,
 * else throws file_applier_unpinned. cc reads a private copy of the checked
 * bytes, not `src`, so a source swapped after the check is not compiled.
 */
export function compileFileApplier(outPath, src = FILE_APPLIER_SRC) {
  const bytes = readFileSync(src);
  const got = sha256Of(bytes);
  if (got !== FILE_APPLIER_SRC_SHA256) {
    throw new Error(`file_applier_unpinned: ${src} is ${got}, the pin is ${FILE_APPLIER_SRC_SHA256}`);
  }
  const copy = `${outPath}.c`;
  writeFileSync(copy, bytes, { mode: 0o600, flag: "wx" });
  try {
    compileChecked(outPath, copy);
  } finally {
    try {
      unlinkSync(copy);
    } catch {
      /* gone */
    }
  }
  return String(outPath);
}

function compileChecked(outPath, src) {
  execFileSync(
    "cc",
    [
      "-O2",
      "-std=c11",
      "-U_FORTIFY_SOURCE",
      "-D_FORTIFY_SOURCE=2",
      "-D_GNU_SOURCE",
      "-fstack-protector-strong",
      "-fPIE",
      "-pie",
      "-Wl,-z,relro,-z,now",
      "-o",
      String(outPath),
      String(src),
    ],
    {
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  try {
    chmodSync(outPath, 0o700);
  } catch {
    /* win32 */
  }
}

function sendJson(res, status, body) {
  const data = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(data) });
  res.end(data);
}

const MAX_BODY = 12 * 1024 * 1024;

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

const APPLY_KEYS = new Set(["ticket", "path", "slot", "from", "precondition", "to", "grant_id", "bytes_b64"]);
const RESOLVE_KEYS = new Set(["ticket", "path", "slot", "from", "to", "grant_id"]);
const PRECONDITION_KEYS = new Set(["ticket", "path", "slot"]);
const TICKET_KEYS = new Set(["slot"]);
const REVOKE_KEYS = new Set(["ticket"]);

function unexpectedFields(json, allowed) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return true;
  return Object.keys(json).some((key) => !allowed.has(key));
}

function rejectDestRoot(json) {
  if (!json || typeof json !== "object" || Array.isArray(json)) return false;
  return json.dest_root != null || json.destRoot != null || json.root != null;
}

function parseHelper(stdout) {
  const line = String(stdout || "").trim().split("\n").pop() || "";
  try {
    const json = JSON.parse(line);
    if (!json || typeof json !== "object") return { ok: false, reason: "io" };
    return json;
  } catch {
    return { ok: false, reason: "io" };
  }
}

function helperIsPinned(helper) {
  try {
    return fileApplierDigest(helper.path) === helper.sha256;
  } catch {
    return false;
  }
}

/** Runs the helper; one whose digest moved since start is not run (applier_changed). */
function runHelper(helper, roots, args, { stdin, timeout = 15_000 } = {}) {
  if (!helperIsPinned(helper)) return Promise.resolve({ ok: false, reason: "applier_changed" });
  return new Promise((resolve) => {
    const child = execFile(
      helper.path,
      ["--roots", roots, ...args],
      { timeout, maxBuffer: 16 * 1024 * 1024, encoding: "utf8" },
      (err, stdout, stderr) => {
        const parsed = parseHelper(stdout);
        if (parsed.ok || parsed.reason) {
          resolve(parsed);
          return;
        }
        resolve({ ok: false, reason: err ? "io" : "io", stderr: String(stderr || "") });
      },
    );
    if (stdin != null) {
      child.stdin.on("error", () => {});
      child.stdin.end(stdin);
    } else {
      child.stdin.end();
    }
  });
}

class FileTickets {
  #tickets = new Map();
  #ttlMs;
  constructor({ ttlMs = FILE_TICKET_TTL_MS } = {}) {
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

function validPath(path) {
  const p = String(path || "").trim().replaceAll("\\", "/");
  if (!p || p.length > 1024) return null;
  if (!RELPATH.test(p)) return null;
  if (p.split("/").includes(".gas-file-journal")) return null;
  return p;
}

/** Without a broker, true. With one, its answer; a refusal is sent here. */
async function brokerAllows(ctx, res, check) {
  if (!ctx.broker) return true;
  const answer = await ctx.broker({ op: "file.check", ...check });
  if (answer.ok) return true;
  sendJson(res, 403, { ok: false, reason: answer.error || "broker_refused" });
  return false;
}

async function handle(req, res, ctx) {
  const url = String(req.url || "").split("?")[0];
  if (req.method !== "POST") {
    sendJson(res, 405, { ok: false, reason: "method" });
    return;
  }
  let json = {};
  try {
    json = JSON.parse((await readBody(req)).toString("utf8") || "{}");
  } catch (e) {
    sendJson(res, 400, { ok: false, reason: e?.message === "too_large" ? "too_large" : "invalid" });
    return;
  }
  if (rejectDestRoot(json)) {
    sendJson(res, 400, { ok: false, reason: "dest_root_not_allowed" });
    return;
  }
  const route =
    url === "/ticket" || url.startsWith("/ticket")
      ? "/ticket"
      : url === "/revoke"
        ? "/revoke"
        : url === "/precondition"
          ? "/precondition"
          : url === "/apply"
            ? "/apply"
            : url === "/resolve"
              ? "/resolve"
              : null;
  const allowed =
    route === "/ticket"
      ? TICKET_KEYS
      : route === "/revoke"
        ? REVOKE_KEYS
        : route === "/precondition"
          ? PRECONDITION_KEYS
          : route === "/apply"
            ? APPLY_KEYS
            : route === "/resolve"
              ? RESOLVE_KEYS
              : null;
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
  const redeemed = ctx.tickets.redeem(json.ticket);
  if (!redeemed.ok) {
    sendJson(res, 401, { ok: false, reason: redeemed.reason });
    return;
  }
  const path = validPath(json.path);
  if (!path) {
    sendJson(res, 400, { ok: false, reason: "bad_path" });
    return;
  }
  const slotFromBody = json.slot != null && String(json.slot).trim() !== "" ? String(json.slot).trim() : null;
  if (slotFromBody && slotFromBody !== redeemed.slot) {
    sendJson(res, 403, { ok: false, reason: "unknown_slot" });
    return;
  }
  const slot = redeemed.slot;
  if (url === "/precondition") {
    const out = await runHelper(ctx.helper, ctx.rootsPath, ["--op", "hash", "--slot", slot, "--path", path]);
    sendJson(res, out.ok ? 200 : 400, {
      ok: Boolean(out.ok),
      reason: out.reason || null,
      precondition: out.precondition || ZEROS40,
      source: out.source || "applier",
    });
    return;
  }
  if (url === "/apply") {
    const from = String(json.from || json.precondition || "");
    const to = String(json.to || "");
    const grant = String(json.grant_id || "").trim();
    let bytes = null;
    if (typeof json.bytes_b64 === "string") {
      try {
        bytes = Buffer.from(json.bytes_b64, "base64");
      } catch {
        bytes = null;
      }
    }
    if (!Buffer.isBuffer(bytes)) {
      sendJson(res, 400, { ok: false, reason: "no_bytes" });
      return;
    }
    if (!validFileHash(from) || !validFileHash(to) || !validGrantId(grant)) {
      sendJson(res, 400, { ok: false, reason: "usage" });
      return;
    }
    if (!(await brokerAllows(ctx, res, { grant_id: grant, slot, path, from, to, resolve: false }))) return;
    const out = await runHelper(
      ctx.helper,
      ctx.rootsPath,
      ["--op", "apply", "--slot", slot, "--path", path, "--from", from, "--to", to, "--grant-id", grant],
      { stdin: bytes },
    );
    const applied = Boolean(out.ok) && out.status === APPLY_STATUS.applied && String(out.dest_hash || "") === to;
    const status =
      out.status === APPLY_STATUS.applied || out.status === APPLY_STATUS.stale ? out.status : null;
    sendJson(res, applied ? 200 : out.reason === "stale" ? 409 : 400, {
      ok: applied,
      reason: applied ? null : out.reason || "stale_lock",
      status: applied ? APPLY_STATUS.applied : status === APPLY_STATUS.stale ? APPLY_STATUS.stale : null,
      source: out.source || "applier",
      dest_hash: out.dest_hash || null,
    });
    return;
  }
  if (url === "/resolve") {
    const from = String(json.from || "");
    const to = String(json.to || "");
    const grant = String(json.grant_id || "").trim();
    if (!validFileHash(from) || !validFileHash(to) || !validGrantId(grant)) {
      sendJson(res, 400, { ok: false, reason: "usage" });
      return;
    }
    if (!(await brokerAllows(ctx, res, { grant_id: grant, slot, path, from, to, resolve: true }))) return;
    const out = await runHelper(ctx.helper, ctx.rootsPath, [
      "--op",
      "resolve",
      "--slot",
      slot,
      "--path",
      path,
      "--from",
      from,
      "--to",
      to,
      "--grant-id",
      grant,
    ]);
    const applied = Boolean(out.ok) && out.status === APPLY_STATUS.applied && String(out.dest_hash || "") === to;
    sendJson(res, applied ? 200 : 400, {
      ...out,
      ok: applied,
      reason: applied ? null : out.reason || "stale_lock",
      status: applied ? APPLY_STATUS.applied : null,
    });
    return;
  }
  sendJson(res, 404, { ok: false, reason: "not_found" });
}

export function writeRootsFile(slots, path) {
  const lines = [];
  for (const [slot, dest] of slots) {
    lines.push(`${slot}\t${dest}`);
  }
  writeFileSync(path, lines.join("\n") + (lines.length ? "\n" : ""), { mode: 0o600 });
  try {
    chmodSync(path, 0o600);
  } catch {
    /* win32 */
  }
  return path;
}

/**
 * Starts the applier. Without `bin` it compiles the pinned source. A given
 * `bin` needs `binSha256`, its `sha256:<hex>` digest, checked before listen.
 * `bin` is made absolute first: execFile would look a bare name up on PATH,
 * not where the digest was read.
 */
export async function startFileApplier({ catalog, bin: given, binSha256, ttlMs = FILE_TICKET_TTL_MS, broker = null } = {}) {
  if (process.platform !== "linux") {
    return Promise.reject(new Error("file_effects_linux_only: the file applier needs openat2"));
  }
  const slots = fileSlotsFromCatalog(catalog);
  assertHeldCatalogDests(catalog);
  if (slots.size === 0) return Promise.reject(new Error("no_file_slot"));
  const bin = given ? resolve(String(given)) : null;
  if (bin) {
    if (!SHA256.test(String(binSha256 || ""))) {
      return Promise.reject(new Error("file_applier_unpinned: a given bin needs binSha256 (sha256:<hex>)"));
    }
    if (!helperIsPinned({ path: bin, sha256: binSha256 })) {
      return Promise.reject(new Error(`file_applier_unpinned: ${bin} is not ${binSha256}`));
    }
  }
  const dir = join(tmpdir(), `gas-file-run-${randomBytes(6).toString("hex")}`);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  try {
    chmodSync(dir, 0o700);
  } catch {
    /* win32 */
  }
  let helper;
  if (bin) {
    helper = { path: bin, sha256: binSha256 };
  } else {
    const path = compileFileApplier(join(dir, "applier"));
    helper = { path, sha256: fileApplierDigest(path) };
  }
  const rootsPath = join(dir, "roots");
  writeRootsFile(slots, rootsPath);
  const tickets = new FileTickets({ ttlMs });
  const ctx = { slots, helper, rootsPath, tickets, broker };
  const path = join(dir, "applier.sock");
  try {
    unlinkSync(path);
  } catch {
    /* fresh */
  }
  const server = http.createServer((req, res) => {
    handle(req, res, ctx).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { ok: false, reason: "applier_failed" });
    });
  });
  const prevUmask = process.umask(0o077);
  return new Promise((resolve, reject) => {
    server.once("error", (err) => {
      process.umask(prevUmask);
      reject(err);
    });
    server.listen(path, () => {
      process.umask(prevUmask);
      try {
        chmodSync(path, 0o600);
        chmodSync(dir, 0o700);
      } catch {
        /* win32 */
      }
      resolve({
        ticketSock: path,
        bin: helper.path,
        binSha256: helper.sha256,
        rootsPath,
        runDir: dir,
        close: () =>
          new Promise((done) => {
            server.close(() => {
              try {
                unlinkSync(path);
              } catch {
                /* gone */
              }
              done();
            });
          }),
      });
    });
  });
}

function fileRequest(ticketSock, path, payload, { bytes } = {}) {
  return new Promise((resolve) => {
    const sock = String(ticketSock || "").trim();
    if (sock.startsWith("http://") || sock.startsWith("https://")) {
      resolve({ ok: false, reason: "gateway_only" });
      return;
    }
    if (!sock) {
      resolve({ ok: false, reason: "no_file_applier" });
      return;
    }
    const bodyObj = { ...payload };
    if (bytes != null) {
      bodyObj.bytes_b64 = Buffer.isBuffer(bytes) ? bytes.toString("base64") : Buffer.from(String(bytes)).toString("base64");
    }
    const body = JSON.stringify(bodyObj);
    const req = http.request(
      {
        socketPath: sock,
        path,
        method: "POST",
        headers: {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
        },
        timeout: 20_000,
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
    req.on("error", () => resolve({ ok: false, reason: "no_file_applier" }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ ok: false, reason: "no_file_applier" });
    });
    req.end(body);
  });
}

export function issueFileTicket(ticketSock, slot) {
  return fileRequest(ticketSock, "/ticket", { slot: String(slot || "") });
}

export function revokeFileTicket(ticketSock, ticket) {
  return fileRequest(ticketSock, "/revoke", { ticket: String(ticket || "") });
}

export function fileApplierPrecondition(ticketSock, { ticket, path, slot } = {}) {
  return fileRequest(ticketSock, "/precondition", { ticket, path, slot });
}

export function fileApplierApply(ticketSock, args = {}) {
  const { bytes, ...rest } = args;
  return fileRequest(
    ticketSock,
    "/apply",
    { ...rest, from: args.from || args.precondition },
    { bytes },
  );
}

export function fileApplierResolve(ticketSock, args = {}) {
  return fileRequest(ticketSock, "/resolve", {
    ticket: args.ticket,
    path: args.path,
    from: args.from,
    to: args.to,
    grant_id: args.grant_id,
  });
}

export function fileApplierSock(env = process.env) {
  return String(env?.GATEWAY_FILE_APPLIER_SOCK || "").trim();
}
