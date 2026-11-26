// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A turn's lease starts with its work's files.
//
// Every turn mints a child lease in its work-root's tree, unless it keeps the
// last turn's for the same authority (GAS_TURN_LEASE), and every lease runs
// in its own directory below the state root. Before the first call of a turn
// lease, that directory is filled with a copy of the work head: the directory
// of the work's last seeded turn lease or, before the first one, the
// work-root's own. A head the session sandbox ran is synced back first, and
// released: a turn's lease does not run again once the next turn's has.
//
// The copy is files and directories only. Nothing is linked, so revoking or
// deleting one lease's directory leaves the others; no symlink is followed;
// inbox/ (envelopes addressed to that one lease), tmp/ and .axis-tmp/ stay behind. A
// directory that already holds files is never seeded. The new lease keeps its
// own envelope policy: a ReadOnly lease can read the copy, not change it.
//
// Works never mix. The head is looked up by the target's root as the lease
// authority stores it, and both leases must walk parent_lease_id to that same
// root. A head outside the target's work, or one that is not ACTIVE and was
// not retired by this session at a turn boundary, seeds nothing.
//
// The head names the lease whose directory holds the work's latest files. It
// moves to a lease only once that lease received them: the copy succeeded or
// there was nothing to copy. A head whose host copy is behind a sandbox's is
// never copied: one that did not sync back (source_not_synced), one whose
// sandbox is gone before it did, also across a gateway restart and onto host
// AXIS (source_lost, from `<state root>.in-sandbox/`, session_sandbox.js), one that ended
// outside a turn boundary of this gateway (source_not_active), one on host
// AXIS whose commands outlived its retirement (source_busy, lease_cgroups.js),
// and a copy or a seed that failed (copy_failed) all leave the head where it was, and
// every call on the lease they did not seed is refused (workspace_not_seeded,
// `unseededReason`). The next turn tries again; after source_lost that fails
// until an operator removes the head's in-sandbox mark, to continue from the
// host's copy (or one recovered from the helper's export_root) while the head
// may still seed, and after source_not_active until AXIS_NEW_WORK mints a new
// root, whose work has no head.
//
// The head pointer lives in `<state root>.heads/`, beside the state root and
// never inside a lease directory, so no sandbox sees or syncs it. It only
// names a candidate; the checks above decide. axis.workspace_seed records each
// seed: the source lease and a digest of the copied names, sizes and content
// hashes, never content.
//
// A subagent's session keeps a head of its own, under the lease it presented:
// its first turn starts from the work's head, its later turns from its own,
// and the work's head stays with the parent, so the parent's next turn never
// starts from a subagent's retired lease.
//
// A session with no turn leases (LEMON_CLASSIFY=off) runs its calls on the
// catalog children AXIS_TASK minted at its start. Each is seeded before its
// first call from the work's head, or from the work-root when that head is
// another work's. A child that takes the head is refused when that head is no
// longer ACTIVE, as for a turn lease (source_lost, source_not_active), so the
// earlier edits stay the head and a later pull cannot write the original files
// back. A ReadOnly child never takes the head, so the same refusal does not
// stop it: it starts from the work-root. A head the session sandbox runs stays
// in it. Only the one child whose envelope may change files takes the head, so
// the work's edits stay in one place. A refused seed is tried again on the
// child's next call, since no next turn would.

import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";

import { LEASE_STATE } from "../../shared/lease_authority.js";
import { safeLeaseId, workspacePath } from "../../shared/state_namespace.js";
import { inSandboxDir, SANDBOX_LOST } from "./session_sandbox.js";

/** Top-level names of a lease directory that a seed never copies: a call
 *  cut short leaves AXIS's exclusive `.axis-tmp`, which would fail every
 *  later call of the lease it was copied into. */
export const SEED_SKIP = ["inbox", "tmp", ".axis-tmp"];

/** Refusals after which the work's files exist but are not in the lease. */
const UNSEEDED = new Set(["source_not_synced", "source_lost", "source_not_active", "source_busy", "copy_failed"]);

const UNSEEDED_WHY = {
  source_not_synced: (seed) => `the work's files did not come back from the sandbox (${seed.sync_error ?? "no reason given"})`,
  source_lost: () =>
    "the sandbox that ran the work's last turn is gone and its files never came back; " +
    "an operator can continue from the copy the host has, or start new work (AXIS_NEW_WORK)",
  source_not_active: () =>
    "the lease that holds the work's files ended outside a turn boundary of this gateway " +
    "(revoked, expired, or retired before a restart), so no later turn starts from it; " +
    "an operator can recover its files by hand, or start new work (AXIS_NEW_WORK)",
  source_busy: () => "commands of the work's last turn are still running, so its files may still change",
  copy_failed: () => "the work's files could not be copied",
};

/** The refusal for a head the executor's settle found not current. */
function notCurrent(error) {
  if (error === SANDBOX_LOST) return "source_lost";
  return error === "source_busy" ? "source_busy" : "source_not_synced";
}

/** Why no call runs on a lease `seed` left without the work's files
 *  (workspace_not_seeded, disposition.js), or null when calls may run. */
export function unseededReason(seed) {
  if (!UNSEEDED.has(seed?.refused)) return null;
  return `${seed.refused}: ${UNSEEDED_WHY[seed.refused](seed)}`;
}

export function headsDir(stateRoot) {
  return `${resolve(stateRoot)}.heads`;
}

/** The lease the work rooted at `rootId` was last seeded into, or null. */
export function readHead(stateRoot, rootId) {
  const id = safeLeaseId(rootId);
  if (!id) return null;
  try {
    return safeLeaseId(JSON.parse(readFileSync(join(headsDir(stateRoot), `${id}.json`), "utf8")).lease_id);
  } catch {
    return null;
  }
}

export function writeHead(stateRoot, rootId, leaseId) {
  const id = safeLeaseId(rootId);
  const head = safeLeaseId(leaseId);
  if (!id || !head) return false;
  const dir = headsDir(stateRoot);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = join(dir, `${id}.json`);
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ lease_id: head, at: Date.now() / 1000 })}\n`, { mode: 0o600 });
  renameSync(tmp, file);
  return true;
}

/** The root `id` walks to through parent_lease_id; null when a row is
 *  missing or the chain loops. */
export function rootOf(get, id) {
  const seen = new Set();
  let row = get(id);
  while (row?.parent_lease_id) {
    if (seen.has(row.lease_id)) return null;
    seen.add(row.lease_id);
    row = get(row.parent_lease_id);
  }
  return row?.lease_id ?? null;
}

/** True when nothing but directories (and inbox/) is below `dir`, or it does
 *  not exist: a lease that has not worked yet. */
export function holdsNoWork(dir) {
  const walk = (rel) => {
    let entries;
    try {
      entries = readdirSync(join(dir, rel), { withFileTypes: true });
    } catch {
      return true;
    }
    for (const entry of entries) {
      if (!rel && entry.name === "inbox") continue;
      if (!entry.isDirectory()) return false;
      if (!walk(rel ? `${rel}/${entry.name}` : entry.name)) return false;
    }
    return true;
  };
  return walk("");
}

function fileDigest(path) {
  const hash = createHash("sha256");
  const buf = Buffer.alloc(1 << 20);
  const fd = openSync(path, "r");
  try {
    for (let n; (n = readSync(fd, buf, 0, buf.length, null)) > 0; ) hash.update(buf.subarray(0, n));
  } finally {
    closeSync(fd);
  }
  return hash.digest("hex");
}

const byName = (a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0);

/**
 * Copies the regular files and directories below `src` into `dst`, top-level
 * `skip` names excepted, never following a link. Returns the counts, what was
 * left out, and a digest of the copy (relative names, sizes, content hashes).
 * On failure what it copied is removed again.
 */
export function copyWorkTree(src, dst, { skip = SEED_SKIP } = {}) {
  const hash = createHash("sha256");
  const out = { files: 0, bytes: 0, skipped: [] };
  const created = [];
  const walk = (rel) => {
    for (const entry of readdirSync(join(src, rel), { withFileTypes: true }).sort(byName)) {
      if (!rel && skip.includes(entry.name)) continue;
      const child = rel ? `${rel}/${entry.name}` : entry.name;
      const from = join(src, child);
      const to = join(dst, child);
      const st = lstatSync(from);
      if (st.isDirectory()) {
        mkdirSync(to, { recursive: true });
        if (!rel) created.push(to);
        hash.update(`d ${child}\n`);
        walk(child);
      } else if (st.isFile()) {
        copyFileSync(from, to, constants.COPYFILE_FICLONE | constants.COPYFILE_EXCL);
        if (!rel) created.push(to);
        hash.update(`f ${child} ${st.size} ${fileDigest(to)}\n`);
        out.files += 1;
        out.bytes += st.size;
      } else {
        out.skipped.push(`${child} (${st.isSymbolicLink() ? "symlink" : "not a regular file"})`);
      }
    }
  };
  mkdirSync(dst, { recursive: true });
  try {
    walk("");
  } catch (e) {
    for (const path of created) rmSync(path, { recursive: true, force: true });
    throw e;
  }
  return { ...out, digest: `sha256:${hash.digest("hex")}` };
}

/**
 * Seeds each turn lease's directory once, before its first call.
 *
 * @param {{ sink: object, stateRoot: string,
 *   executor?: { settle: (leaseId: string, o?: { reason?: string }) =>
 *     Promise<{ current: boolean, inSandbox: boolean, error?: string }> } | null,
 *   record?: (identity: object, seed: object) => void,
 *   log?: (...a: unknown[]) => void }} opts
 *   executor is the session sandbox, or with host AXIS, whose lease
 *   directories are the host's, hostLeaseSettler (lease_cgroups.js); record
 *   writes axis.workspace_seed.
 *   headKey is the lease the session presented (SessionIdentity
 *   presentedLeaseId): a subagent's lease keeps the head of its own turns.
 */
export function createWorkspaceSeeder({ sink, stateRoot, executor = null, record = () => {}, log = () => {}, headKey = null }) {
  const retired = new Set();
  const seeded = new Map();
  // Lease → the lease its files were copied from, once its seed gave it the
  // work's files (the work-root when there was nothing to copy).
  const sources = new Map();
  // Leases whose seed left them without the work's files, the session
  // catalog children excepted: those try again on their next call.
  const unseeded = new Set();
  const track = (target, seeding) => {
    seeded.set(target, seeding);
    seeding.then((s) => {
      if (unseededReason(s) && seeded.get(target) === seeding) unseeded.add(target);
    });
    return seeding;
  };
  const get = (id) => {
    try {
      return sink?.leases?.()?.get?.(id) ?? null;
    } catch {
      return null;
    }
  };

  /** Why `head` may not seed a lease of the work rooted at `root`, or null. */
  function refusal(head, root) {
    const row = get(head);
    if (!row) return "unknown_source";
    if (rootOf(get, head) !== root || (row.campaign_id && row.campaign_id !== root)) return "cross_work";
    if (row.state === LEASE_STATE.ACTIVE) return null;
    if (head !== root && retired.has(head)) return null;
    // Retired by a gateway that is gone: its in-sandbox mark says whether its
    // directory ever came back, which the retired set cannot after a restart.
    return inSandbox(head) ? "source_lost" : "source_not_active";
  }

  /** A sandbox holds `leaseId`'s directory, which the host may lack. */
  function inSandbox(leaseId) {
    const id = safeLeaseId(leaseId);
    return Boolean(id) && existsSync(join(inSandboxDir(stateRoot), id));
  }

  /** A seed that threw: the lease has not been given the work's files, so no
   *  call runs on it, as after a copy that failed. */
  function failed(identity, target, e) {
    log(`workspace seed for ${target}: ${e.message}`);
    const seedRecord = { lease_id: target, refused: "copy_failed", sync_error: e.message };
    try {
      record(identity, seedRecord);
    } catch (recordError) {
      log(`workspace seed record for ${target}: ${recordError.message}`);
    }
    return seedRecord;
  }

  async function seed(identity, target, { catalogChild = false, takeHead = !catalogChild } = {}) {
    const row = get(target);
    // A root runs in its own directory, which outlives its sessions.
    if (!row?.parent_lease_id) return null;
    const root = rootOf(get, target);
    if (!root || (row.campaign_id && row.campaign_id !== root)) return null;
    const dst = workspacePath(stateRoot, target);
    if (!dst || !holdsNoWork(dst)) return null;
    const key = headKey || root;
    const pointed = readHead(stateRoot, key) ?? (key !== root ? readHead(stateRoot, root) : null);
    let head = pointed && pointed !== target ? pointed : root;
    // Another work's head is not this work's files. A child that takes the
    // head is refused below when that head is no longer ACTIVE, so its edits
    // stay the head. A ReadOnly child never takes the head, so the same
    // refusal does not stop it: it starts from the work-root.
    if (catalogChild && head !== root) {
      const why = refusal(head, root);
      if (why === "cross_work" || (why && !takeHead)) head = root;
    }
    const seedRecord = {
      lease_id: target,
      source_lease_id: head,
      source_synced: null,
      head_before: pointed ?? null,
      head_advanced: false,
    };
    const refused = refusal(head, root);
    if (refused) {
      seedRecord.refused = refused;
    } else {
      let settled = executor
        ? await executor.settle(head, catalogChild ? { reason: "turn_end", keep: true } : { reason: "turn_end" })
        : { current: true, inSandbox: false };
      // Until released, no host call of `head` starts and changes what is copied.
      const release = settled.release ?? (() => {});
      try {
        // A settler that ran no sandbox for `head` cannot see one an earlier
        // gateway ran it in, as on host AXIS after a restart without a sandbox.
        if (!settled.inSandbox && inSandbox(head)) settled = { current: false, inSandbox: false, error: SANDBOX_LOST };
        if (settled.inSandbox) seedRecord.source_synced = settled.current;
        if (!settled.current) {
          seedRecord.refused = notCurrent(settled.error);
          seedRecord.sync_error = settled.error ?? null;
        } else {
          const src = workspacePath(stateRoot, head);
          if (holdsNoWork(src)) {
            if (head === root && !pointed) seedRecord.source_lease_id = null;
          } else {
            try {
              Object.assign(seedRecord, copyWorkTree(src, dst));
            } catch (e) {
              seedRecord.refused = "copy_failed";
              log(`workspace seed copy ${head} -> ${target}: ${e.message}`);
            }
          }
        }
      } finally {
        release();
      }
    }
    if (takeHead && !UNSEEDED.has(seedRecord.refused)) {
      try {
        seedRecord.head_advanced = writeHead(stateRoot, key, target);
      } catch (e) {
        log(`workspace head of ${key}: ${e.message}`);
      }
    }
    if (seedRecord.refused) log(`workspace seed for ${target} from ${head} refused: ${seedRecord.refused}`);
    else sources.set(target, head);
    try {
      record(identity, seedRecord);
    } catch (e) {
      log(`workspace seed record for ${target}: ${e.message}`);
    }
    return seedRecord;
  }

  // A carried child's lease takes over its old lease's files, which no other
  // lease is seeded from; the work's head stays where it is.
  async function handover(identity, source, target) {
    const seedRecord = { lease_id: target, source_lease_id: source, source_synced: null, head_before: null, head_advanced: false, carried: true };
    const dst = workspacePath(stateRoot, target);
    if (!dst || !holdsNoWork(dst)) return null;
    let settled = executor ? await executor.settle(source, { reason: "authority_carried" }) : { current: true, inSandbox: false };
    const release = settled.release ?? (() => {});
    try {
      if (!settled.inSandbox && inSandbox(source)) settled = { current: false, inSandbox: false, error: SANDBOX_LOST };
      if (settled.inSandbox) seedRecord.source_synced = settled.current;
      if (!settled.current) {
        seedRecord.refused = notCurrent(settled.error);
        seedRecord.sync_error = settled.error ?? null;
      } else {
        const src = workspacePath(stateRoot, source);
        if (src && !holdsNoWork(src)) {
          try {
            Object.assign(seedRecord, copyWorkTree(src, dst));
          } catch (e) {
            seedRecord.refused = "copy_failed";
            log(`workspace carry ${source} -> ${target}: ${e.message}`);
          }
        }
      }
    } finally {
      release();
    }
    if (seedRecord.refused) log(`workspace carry for ${target} from ${source} refused: ${seedRecord.refused}`);
    else sources.set(target, source);
    try {
      record(identity, seedRecord);
    } catch (e) {
      log(`workspace seed record for ${target}: ${e.message}`);
    }
    return seedRecord;
  }

  return {
    /** This session retired `leaseId` at a turn boundary: it stays a head. */
    retired(leaseId) {
      if (leaseId) retired.add(leaseId);
    },
    /** An approval replaced `leaseId`, its turn's held lease, with the lease
     *  `identity` acts on now. That lease takes the work over as soon as
     *  whatever seeded the held one has settled: a later session refuses a
     *  revoked head, and the approved lease may never run a call. */
    supersede(leaseId, identity) {
      if (leaseId) retired.add(leaseId);
      const target = safeLeaseId(identity?.lineage?.lease_id);
      if (!target) return Promise.resolve(null);
      if (!seeded.has(target)) {
        const before = seeded.get(leaseId) ?? Promise.resolve(null);
        track(target, before.then(() => seed(identity, target)).catch((e) => failed(identity, target, e)));
      }
      return seeded.get(target);
    },
    /** A catalog child `from` was carried to `to` under a re-admitted turn
     *  (axis.authority.carried): `to` starts from `from`'s files, once a
     *  sandbox that ran `from` has synced them back. */
    carry(from, to, identity) {
      const source = safeLeaseId(from);
      const target = safeLeaseId(to);
      if (!source || !target) return Promise.resolve(null);
      if (!seeded.has(target)) track(target, handover(identity, source, target).catch((e) => failed(identity, target, e)));
      return seeded.get(target);
    },
    /** The lease `leaseId`'s files were seeded from, or null before its seed
     *  gave it the work's files (or when this seeder did not seed it). */
    sourceOf(leaseId) {
      return sources.get(safeLeaseId(leaseId)) ?? null;
    },
    /** True once `leaseId` is seeded or being seeded: its calls wait for it. */
    tracks(leaseId) {
      return seeded.has(safeLeaseId(leaseId));
    },
    /** True when `leaseId`'s seed left it without the work's files, so every
     *  call on it is refused (workspace_not_seeded) and only a new lease,
     *  seeded again, can run the work. */
    refused(leaseId) {
      return unseeded.has(safeLeaseId(leaseId));
    },
    /** Seeds the call's lease once; every call of that lease waits for it.
     *  With `catalogChild`, a session catalog child with no turn lease above
     *  it: it takes the head only with `takeHead`, and a refusal is not kept. */
    ensure(identity, { catalogChild = false, takeHead = !catalogChild } = {}) {
      const target = safeLeaseId(identity?.lineage?.lease_id);
      if (!target) return Promise.resolve(null);
      if (!seeded.has(target)) {
        const seeding = seed(identity, target, { catalogChild, takeHead }).catch((e) => failed(identity, target, e));
        if (catalogChild) {
          seeded.set(target, seeding);
          seeding.then((s) => {
            if (unseededReason(s) && seeded.get(target) === seeding) seeded.delete(target);
          });
        } else {
          track(target, seeding);
        }
      }
      return seeded.get(target);
    },
  };
}
