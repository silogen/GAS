// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of a developer's checkout (GAS #103, shared/project_tree.js),
// reached only through the session door by the account that started the session.
//
//   receive(stream)  the checkout's files, into the work-root's directory, once:
//                    refused (409) without bound work, after a turn's lease was
//                    seeded (work_started), or when the directory holds files
//                    (work_not_empty). Written to a directory beside the state
//                    root first, then moved in, so a broken upload leaves nothing.
//   manifest()       the work head's files that may leave it (mayLeaveWork):
//                    { root, lease_id, files: { rel: { sha256, size, exec } } }.
//                    When the session sandbox holds the head lease, it is synced
//                    back first, at most every GAS_PROJECT_SYNC_MS (3000; 0 never),
//                    so edits arrive without SANDBOX_SYNC=each.
//   send(paths, out) those files from the head, as frames.
//
// The head is the lease the work's next turn would be seeded from
// (tool_plane/workspace_seed.js): the head pointer, else the work-root. Each
// receive and send is recorded (axis.project_in, axis.project_out) with counts
// and a digest of names, sizes and hashes, never content.

import { randomBytes } from "node:crypto";
import { mkdirSync, readdirSync, renameSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";

import { safeLeaseId, workspacePath } from "../shared/state_namespace.js";
import {
  LEASE_OWN,
  fileFacts,
  inPlaceSink,
  mayLeaveWork,
  readFrames,
  relativeParts,
  scanTree,
  treeDigest,
  writeFrames,
} from "../shared/project_tree.js";
import { holdsNoWork, readHead } from "./tool_plane/workspace_seed.js";

const DEFAULT_MAX_BYTES = 4 * 1024 ** 3;
const DEFAULT_MAX_FILES = 500_000;
const DEFAULT_SYNC_MS = 3000;

const intFromEnv = (raw, fallback) => {
  const n = Number(String(raw ?? "").trim() || NaN);
  return Number.isSafeInteger(n) && n >= 0 ? n : fallback;
};

export class ProjectRefused extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.code = code;
  }
}

/**
 * @param {{ stateRoot: string, identity: object,
 *   executor?: { holds?: (leaseId: string) => boolean, syncLease?: (leaseId: string) => Promise<object> } | null,
 *   record?: (event: "in"|"out", fields: object) => void,
 *   log?: (...a: unknown[]) => void, env?: Record<string, string|undefined>, now?: () => number }} opts
 */
export function createProjectDoor({ stateRoot, identity, executor = null, record = () => {}, log = () => {}, env = process.env, now = Date.now }) {
  const root = resolve(stateRoot);
  const maxBytes = intFromEnv(env.GAS_PROJECT_MAX_BYTES, DEFAULT_MAX_BYTES);
  const maxFiles = intFromEnv(env.GAS_PROJECT_MAX_FILES, DEFAULT_MAX_FILES);
  const syncMs = intFromEnv(env.GAS_PROJECT_SYNC_MS, DEFAULT_SYNC_MS);
  let lastSync = { lease: null, at: 0 };
  // Hashes of head files by name, size, mtime and inode: a poll rehashes only what changed.
  const facts = new Map();

  function workRoot() {
    if (!identity.lineageBound) return null;
    return safeLeaseId(identity.lineage?.campaign_id || identity.lineage?.lease_id);
  }

  /** As the seeder picks a turn's source: the head pointer, else the root. */
  function headOf(work) {
    const key = safeLeaseId(identity.presentedLeaseId) || work;
    return readHead(root, key) ?? (key !== work ? readHead(root, work) : null) ?? work;
  }

  function need() {
    const work = workRoot();
    if (!work) throw new ProjectRefused("no_work", "the session has no work yet");
    return work;
  }

  async function receive(readable) {
    const work = need();
    if (headOf(work) !== work || executor?.holds?.(work)) throw new ProjectRefused("work_started", "a turn of this work already started from its files");
    const dir = workspacePath(root, work);
    if (!holdsNoWork(dir)) throw new ProjectRefused("work_not_empty", "the work already has files");
    const staging = join(`${root}.project`, `${work}-${randomBytes(4).toString("hex")}`);
    mkdirSync(staging, { recursive: true, mode: 0o700 });
    const skipped = [];
    try {
      const got = await readFrames(readable, {
        maxBytes,
        maxFiles,
        onFile: ({ path, exec }) => {
          if (LEASE_OWN.includes(relativeParts(path)[0])) {
            skipped.push(`${path} (the gateway's own name)`);
            return null;
          }
          return inPlaceSink(staging, path, { exec, onDone: () => {} });
        },
      });
      if (!holdsNoWork(dir) || headOf(work) !== work) throw new ProjectRefused("work_started", "the work changed during the upload");
      mkdirSync(dir, { recursive: true });
      for (const name of readdirSync(staging)) renameSync(join(staging, name), join(dir, name));
      const { files } = scanTree(dir, { skipTop: LEASE_OWN });
      const result = { lease_id: work, files: got.files, bytes: got.bytes, digest: treeDigest(files), skipped };
      log(`project in: ${got.files} files (${got.bytes} bytes) into ${work}`);
      record("in", result);
      return result;
    } finally {
      rmSync(staging, { recursive: true, force: true });
    }
  }

  async function freshHead(work) {
    const lease = headOf(work);
    if (syncMs > 0 && executor?.holds?.(lease) && executor.syncLease) {
      const t = now();
      if (lastSync.lease !== lease || t - lastSync.at >= syncMs) {
        lastSync = { lease, at: t };
        const synced = await executor.syncLease(lease).catch((e) => ({ ok: false, reason: e.message }));
        if (!synced?.ok) log(`project: sync of ${lease} before a pull failed: ${synced?.reason}`);
      }
    }
    return lease;
  }

  async function manifest() {
    const work = need();
    const lease = await freshHead(work);
    const dir = workspacePath(root, lease);
    const listed = scanTree(dir, { keep: (rel) => mayLeaveWork(rel), skipTop: LEASE_OWN, facts: false });
    const files = {};
    const seen = new Set();
    for (const [rel, { size, mtimeMs, ino }] of listed.files) {
      const key = `${lease}\0${rel}`;
      const stamp = `${size}:${mtimeMs}:${ino}`;
      let f = facts.get(key);
      if (f?.stamp !== stamp) {
        const fresh = fileFacts(join(dir, rel));
        if (!fresh) continue;
        f = { ...fresh, stamp };
        facts.set(key, f);
      }
      seen.add(key);
      files[rel] = { sha256: f.sha256, size: f.size, exec: f.exec };
    }
    for (const key of facts.keys()) if (!seen.has(key)) facts.delete(key);
    return { root: work, lease_id: lease, files };
  }

  async function send(paths, out) {
    const work = need();
    const lease = headOf(work);
    const rels = [...new Set(paths)].filter((p) => mayLeaveWork(p));
    const sent = await writeFrames(out, workspacePath(root, lease), rels);
    if (sent.files) {
      const listed = scanTree(workspacePath(root, lease), {
        keep: (r, isDir) => (isDir ? rels.some((p) => p.startsWith(`${r}/`)) : rels.includes(r)),
        skipTop: LEASE_OWN,
      });
      record("out", { lease_id: lease, files: sent.files, bytes: sent.bytes, digest: treeDigest(listed.files) });
    }
    return sent;
  }

  return { receive, manifest, send, workRoot, headOf };
}
