// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Move a ledger to a new writer on the same desk (freeze §8.6): the
// single-user gateway's ledger into the installed services. Never desk→rack;
// that is a hop.
//
//   quiesce     nothing has the source open, and its last checkpoint is a stop
//   fence       before anything is read, the source's path becomes a tombstone
//               (ledger_tombstone.js) and the ledger is held under a second
//               name, so nothing can open it anew; whoever still holds it, then
//               or until the handoff, stops the promotion
//   checkpoint  the manifest: rows, heads, epochs, handles, artifact ids
//   validate    the copy matches the manifest, its STATE matches its log, its
//               rows reproduce the last checkpoint, every wallet root is in it;
//               the source must not change while it is copied
//   promote     the copy goes in place with the new writer as owner
//   resume      the tombstone names the new writer, so the old writer cannot
//               reopen the source
//
// The source is only read through a private copy: opening a WAL ledger in place
// would leave -wal and -shm files its own gateway could not write. Any failure
// removes what was created and puts the source back as it was.

import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  lchownSync,
  linkSync,
  lstatSync,
  mkdtempSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
} from "node:fs";
import { dirname, join, resolve } from "node:path";
import Database from "better-sqlite3";

import { AuthorityFold } from "./authority_log.js";
import { WitnessClient, auditLedger, cosignatureOk } from "./ledger_checkpoint.js";
import { movedMessage, readTombstone, writeTombstone } from "./ledger_tombstone.js";
import { stateRootFromAuditDb } from "./state_namespace.js";
import { loadStore, walletPathFromAuditDb } from "./wallet.js";

const QUIET = new Set(["stop", "suspend"]);

export class PromoteRefused extends Error {}

const refuse = (msg) => {
  throw new PromoteRefused(msg);
};

function has(db, table) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table));
}

/** STATE agrees with the authority log it claims to fold. */
export function stateMatchesLog(db) {
  const fold = new AuthorityFold().sync(db);
  if (fold.broken) return { ok: false, why: fold.broken };
  for (const raw of db.prepare("SELECT * FROM leases").all()) {
    const m = fold.compareLease(raw);
    if (m) return { ok: false, why: `lease ${raw.lease_id} ${m.field}` };
  }
  if (has(db, "publish_grants")) {
    for (const raw of db.prepare("SELECT * FROM publish_grants").all()) {
      const m = fold.compareGrant(raw);
      if (m) return { ok: false, why: `grant ${raw.command_id} ${m.field}` };
    }
  }
  return { ok: true };
}

/** The checkpoint step: what must be identical on the copy. */
export function ledgerManifest(db) {
  const count = (t) => (has(db, t) ? db.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get().n : 0);
  const last = (t, k) => (has(db, t) ? (db.prepare(`SELECT MAX(${k}) AS m FROM ${t}`).get().m ?? 0) : 0);
  const fold = new AuthorityFold().sync(db);
  const cp = has(db, "ledger_checkpoints")
    ? db.prepare("SELECT seq, body, body_hash FROM ledger_checkpoints ORDER BY seq DESC LIMIT 1").get()
    : null;
  return {
    ledger_id: has(db, "ledger_meta") ? (db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get()?.value ?? null) : null,
    authority: { seq: fold.seq, head: fold.head },
    events: { rows: count("events"), last_id: last("events", "id") },
    device_samples: { rows: count("device_samples"), last_id: last("device_samples", "id") },
    leases: { rows: count("leases"), epochs: has(db, "leases") ? (db.prepare("SELECT TOTAL(lease_epoch) AS e FROM leases").get().e ?? 0) : 0 },
    handles: count("handles"),
    publish_grants: count("publish_grants"),
    publish_exports: count("publish_exports"),
    checkpoint: cp ? { seq: cp.seq, reason: JSON.parse(cp.body).reason, body_hash: cp.body_hash } : null,
  };
}

const inode = (st) => `${st.dev}:${st.ino}`;

/**
 * Pids with any of `paths` open (Linux; as root it sees every process). Matched
 * by inode: a process that opened the ledger under a name the fence replaced
 * still holds it.
 */
export function openersOf(paths) {
  if (process.platform !== "linux") return [];
  const want = new Set();
  for (const p of paths) {
    try {
      want.add(inode(statSync(p, { bigint: true })));
    } catch {
      // not there
    }
  }
  if (!want.size) return [];
  const pids = [];
  for (const pid of readdirSync("/proc")) {
    if (!/^\d+$/.test(pid)) continue;
    let fds;
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      let st;
      try {
        st = statSync(`/proc/${pid}/fd/${fd}`, { bigint: true });
      } catch {
        continue;
      }
      if (want.has(inode(st))) {
        pids.push(Number(pid));
        break;
      }
    }
  }
  return pids;
}

/**
 * Hold the ledger at `held` and leave a tombstone at `src`. The tombstone is
 * renamed over the source's name, so there is no moment with nothing at `src`
 * for a gateway to start a second history in.
 */
function fence(src, held, info) {
  linkSync(src, held);
  const tomb = `${held}.tombstone`;
  try {
    writeTombstone(tomb, info);
    renameSync(tomb, src);
  } catch (e) {
    rmSync(tomb, { force: true });
    rmSync(held, { force: true });
    throw e;
  }
  try {
    for (const ext of ["-wal", "-shm"]) if (existsSync(`${src}${ext}`)) renameSync(`${src}${ext}`, `${held}${ext}`);
  } catch (e) {
    unfence(src, held);
    throw e;
  }
}

/** rename(2) over `to`, a read-only tombstone: Windows refuses that until it is writable. */
function renameOverTombstone(from, to) {
  if (process.platform === "win32") chmodSync(to, 0o644);
  renameSync(from, to);
}

/** The fence undone: the ledger back at `src`, over the tombstone. */
function unfence(src, held) {
  for (const ext of ["-wal", "-shm"]) if (existsSync(`${held}${ext}`)) renameSync(`${held}${ext}`, `${src}${ext}`);
  renameOverTombstone(held, src);
}

/** The fence's tombstone replaced by the one that names the new writer. */
function retomb(src, info) {
  const tomb = `${src}.tombstone-${process.pid}`;
  writeTombstone(tomb, info);
  renameOverTombstone(tomb, src);
}

function fingerprint(paths) {
  return paths.map((p) => {
    try {
      const st = statSync(p);
      return `${p}:${st.size}:${st.mtimeMs}`;
    } catch {
      return `${p}:-`;
    }
  }).join("|");
}

function chownTree(path, uid, gid) {
  lchownSync(path, uid, gid);
  const st = lstatSync(path);
  if (!st.isDirectory()) return;
  for (const name of readdirSync(path)) chownTree(join(path, name), uid, gid);
}

async function witnessAgrees(manifest, url, pem) {
  const latest = await new WitnessClient({ url }).latest(manifest.ledger_id);
  if (!latest) refuse("the witness holds no checkpoint for this ledger");
  if (pem && !cosignatureOk(pem, latest.witnessed, { ledger_id: manifest.ledger_id, seq: latest.seq, body_hash: latest.body_hash })) {
    refuse("the witness's answer is not cosigned by the pinned witness key");
  }
  const mine = manifest.checkpoint;
  if (latest.seq !== mine?.seq || latest.body_hash !== mine?.body_hash) {
    refuse(`the witness holds checkpoint ${latest.seq}, this ledger ends at ${mine?.seq ?? "none"}: it is not the witnessed ledger`);
  }
}

/**
 * Promote `source` to `target` with its wallet, state tree and fallback log.
 * `owner` is { uid, gid } for the new writer (null keeps root). Those three
 * go where a gateway on `sideTarget` (default `target`) finds them, owned by
 * `sideOwner` (default `owner`): with a broker, the ledger is its and they are
 * the gateway's. One already in place stays. Returns the manifest; throws
 * PromoteRefused with the reason otherwise.
 */
export async function promoteLedger({
  source,
  target,
  owner = null,
  sideTarget = target,
  sideOwner = owner,
  witnessUrl = "",
  witnessPublicKeyPem = null,
  openers = openersOf,
  now = () => Date.now() / 1000,
} = {}) {
  const src = resolve(source);
  const dst = resolve(target);
  const sideDst = resolve(sideTarget);
  if (src === dst) refuse("source and target are the same path");
  const moved = readTombstone(src);
  if (moved) refuse(movedMessage(src, moved));
  if (!existsSync(src)) refuse(`no ledger at ${src}`);
  for (const dir of new Set([dirname(dst), dirname(sideDst)])) {
    if (!existsSync(dir)) refuse(`${dir} does not exist; the installer creates it`);
  }

  const side = [
    [walletPathFromAuditDb(src), walletPathFromAuditDb(sideDst)],
    [stateRootFromAuditDb(src, {}), stateRootFromAuditDb(sideDst, {})],
    [`${src}.fallback.jsonl`, `${sideDst}.fallback.jsonl`],
  ].filter(([from, to]) => existsSync(from) && from !== to);
  for (const to of [dst, ...side.map(([, t]) => t)]) {
    if (existsSync(to)) refuse(`${to} already exists; promote never overwrites`);
  }
  const holdersOf = (paths) => {
    const holders = openers(paths);
    if (holders.length) refuse(`the source is open in pid ${holders.join(", ")}: stop its gateway first`);
  };
  holdersOf([src, `${src}-wal`, `${src}-shm`]);
  const held = `${src}.moved-${Math.floor(now())}`;
  for (const p of [held, `${held}-wal`, `${held}-shm`]) if (existsSync(p)) refuse(`${p} already exists; promote never overwrites`);

  const work = mkdtempSync(join(dirname(dst), ".promote-"));
  const created = [];
  let manifest;
  let fenced = false;
  try {
    fence(src, held, { promoting_to: dst, held_at: held, at: now(), by: "promote_ledger" });
    fenced = true;
    const live = [held, `${held}-wal`, `${held}-shm`];
    holdersOf(live);
    const before = fingerprint(live);
    copyFileSync(held, join(work, "source.db"));
    if (existsSync(`${held}-wal`)) copyFileSync(`${held}-wal`, join(work, "source.db-wal"));
    if (fingerprint(live) !== before || openers(live).length) refuse("the source changed while it was copied: its gateway is still writing");

    const copy = new Database(join(work, "source.db"));
    try {
      if (!has(copy, "authority_log")) refuse("the ledger has no authority log yet: open it once with this gateway first");
      const state = stateMatchesLog(copy);
      if (!state.ok) refuse(`STATE does not match the authority log (${state.why})`);
      manifest = ledgerManifest(copy);
      if (manifest.checkpoint) {
        if (!QUIET.has(manifest.checkpoint.reason)) {
          refuse(`the last checkpoint (${manifest.checkpoint.seq}) is "${manifest.checkpoint.reason}", not a stop: stop the source gateway cleanly first`);
        }
        const body = JSON.parse(copy.prepare("SELECT body FROM ledger_checkpoints WHERE seq = ?").get(manifest.checkpoint.seq).body);
        const audit = auditLedger(copy, body.logs);
        if (!audit.ok) refuse(`the rows do not reproduce checkpoint ${manifest.checkpoint.seq}: ${audit.problems.join("; ")}`);
      }
      if (witnessUrl) await witnessAgrees(manifest, witnessUrl, witnessPublicKeyPem);
      await copy.backup(join(work, "target.db"));
    } finally {
      copy.close();
    }

    const check = new Database(join(work, "target.db"), { readonly: true });
    try {
      if (JSON.stringify(ledgerManifest(check)) !== JSON.stringify(manifest)) refuse("the copy does not match the source's manifest");
      if (!stateMatchesLog(check).ok) refuse("the copy's STATE does not match its authority log");
      const wallet = walletPathFromAuditDb(src);
      for (const entry of Object.values(existsSync(wallet) ? loadStore(wallet).entries : {})) {
        if (!check.prepare("SELECT 1 FROM leases WHERE lease_id = ?").get(entry.lease_id)) {
          refuse(`wallet root ${entry.lease_id} is not in the ledger`);
        }
      }
    } finally {
      check.close();
    }

    renameSync(join(work, "target.db"), dst);
    created.push(dst);
    chmodSync(dst, 0o600);
    if (owner) chownTree(dst, owner.uid, owner.gid);
    for (const [from, to] of side) {
      cpSync(from, to, { recursive: true, verbatimSymlinks: true, preserveTimestamps: true });
      created.push(to);
      if (sideOwner) chownTree(to, sideOwner.uid, sideOwner.gid);
    }
    const state = stateRootFromAuditDb(sideDst, {});
    if (existsSync(state)) chmodSync(state, 0o700);

    if (fingerprint(live) !== before || openers(live).length) refuse("the source changed during the promotion: its gateway is still writing");
    retomb(src, { moved_to: dst, ledger_id: manifest.ledger_id, at: now(), by: "promote_ledger", source_kept_at: held });
    fenced = false;
    return { ...manifest, source: src, target: dst, source_kept_at: held };
  } catch (e) {
    for (const p of created.reverse()) rmSync(p, { recursive: true, force: true });
    if (fenced) {
      try {
        unfence(src, held);
      } catch (u) {
        throw new Error(`${e.message}; the source could not be put back (${u.message}): the ledger is at ${held}`);
      }
    }
    throw e;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}
