// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What changed in a work's files under a taint, for the approver who decides
// whether to clear it (THREAT_MODEL.md, "Taint across sessions").
//
// The files are compared between two lease directories: `base`, the lease the
// work's files were seeded from when the first call that could change them
// ran under the taint (its directory is no longer written to), and `head`,
// the lease the work's next turn would start from. Only what a pull may
// bring into the developer's checkout counts (mayLeaveWork). The approver
// gets the list, a unified diff of the text files, clipped at `diffBytes` as sent,
// and a digest of the whole change set: names, sizes and content hashes on
// both sides. A clear names that digest, so it answers the changes shown.
//
// DefenseClaw reads what the changes add and advises. Its answer is shown to
// the approver and recorded with the decision; it never clears a taint and
// never holds one. On files that run, every rule counts; on the rest, as on a
// tool result, command and path rules do not (shared/ingress.js contentConsult).

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { combineConsults, contentConsult, ingressConfig, scanChunks } from "../shared/ingress.js";
import { consultSummary } from "../shared/admit_consult.js";
import { LEASE_OWN, mayLeaveWork, scanTreeAsync } from "../shared/project_tree.js";
import { addedLines, unifiedHunks } from "../shared/text_diff.js";

// With the rest of a request, under the approver's 64 KB line (approver/protocol.js).
export const DIFF_BYTES = 20 * 1024;
export const LISTED_FILES = 40;
const LISTED_PATH = 256;
// A file larger than this is listed with its sizes, not diffed or read.
const TEXT_BYTES = 256 * 1024;
const SCRIPT_EXT = /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)$/i;

const encoded = (text) => Buffer.byteLength(JSON.stringify(text), "utf8");

const isScript = (path, exec, text) => Boolean(exec) || SCRIPT_EXT.test(path) || String(text ?? "").startsWith("#!");

async function textOf(dir, rel, size) {
  if (size > TEXT_BYTES) return null;
  let buf;
  try {
    buf = await readFile(join(dir, rel));
  } catch {
    return null;
  }
  if (buf.includes(0)) return null;
  const text = buf.toString("utf8");
  return Buffer.from(text, "utf8").equals(buf) ? text : null;
}

/** The digest of a change set: every changed name with its size and hash on each side. */
export function changesDigest(files) {
  const hash = createHash("sha256");
  for (const f of [...files].sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : 0))) {
    const side = (s) => (s ? `${s.size} ${s.sha256} ${s.exec ? "x" : "-"}` : "none");
    hash.update(`${f.path}\0${side(f.before)}\0${side(f.after)}\n`);
  }
  return `sha256:${hash.digest("hex")}`;
}

/**
 * The work's changes from lease directory `baseDir` to `headDir`.
 * Returns { base_lease_id, head_lease_id, digest, counts, files, diff,
 * clipped, added }: `files` the first LISTED_FILES changes as { path,
 * change, before, after } (sizes), `diff` the unified diff up to `diffBytes`,
 * and `added` per changed text file what it adds, for screenChanges. Only
 * the digest, counts and leases are for the ledger.
 */
export async function workChanges({ baseDir, headDir, baseLease, headLease, diffBytes = DIFF_BYTES }) {
  const scan = async (dir) => (await scanTreeAsync(dir, { keep: (rel) => mayLeaveWork(rel), skipTop: LEASE_OWN })).files;
  const [before, after] = await Promise.all([scan(baseDir), scan(headDir)]);
  const changed = [];
  for (const [path, a] of after) {
    const b = before.get(path);
    if (!b) changed.push({ path, change: "added", before: null, after: a });
    else if (b.sha256 !== a.sha256 || Boolean(b.exec) !== Boolean(a.exec)) changed.push({ path, change: "modified", before: b, after: a });
  }
  for (const [path, b] of before) if (!after.has(path)) changed.push({ path, change: "deleted", before: b, after: null });
  changed.sort((x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : 0));
  const facts = (s) => (s ? { size: s.size, sha256: s.sha256, exec: Boolean(s.exec) } : null);
  const digest = changesDigest(changed.map((f) => ({ path: f.path, before: facts(f.before), after: facts(f.after) })));
  const counts = { added: 0, modified: 0, deleted: 0 };
  let diff = "";
  let clipped = false;
  const added = [];
  for (const f of changed) {
    counts[f.change] += 1;
    const was = f.before ? await textOf(baseDir, f.path, f.before.size) : "";
    const now = f.after ? await textOf(headDir, f.path, f.after.size) : "";
    let body;
    if (was === null || now === null) {
      body = `binary or larger than ${TEXT_BYTES} bytes: ${f.before?.size ?? 0} -> ${f.after?.size ?? 0} bytes\n`;
    } else {
      body = unifiedHunks(was, now) ?? `too many changed lines to show: ${f.before?.size ?? 0} -> ${f.after?.size ?? 0} bytes\n`;
      if (body === "" && f.change === "modified") body = "only the execute bit changed\n";
    }
    if (f.after && now !== null) {
      const text = f.change === "added" ? now : (addedLines(was ?? "", now) ?? now);
      if (text) added.push({ path: f.path, text, script: isScript(f.path, f.after.exec, now) });
    } else if (f.after) {
      added.push({ path: f.path, text: null, script: isScript(f.path, f.after.exec, "") });
    }
    const header = `--- ${f.before ? `a/${f.path}` : "/dev/null"}\n+++ ${f.after ? `b/${f.path}` : "/dev/null"}\n`;
    if (clipped) continue;
    let piece = header + body;
    // Counted as the approver's protocol sends it (approver/protocol.js, one JSON line).
    while (piece && encoded(diff + piece) > diffBytes) {
      piece = piece.slice(0, Math.floor(piece.length / 2));
      clipped = true;
    }
    diff += piece;
  }
  return {
    base_lease_id: baseLease,
    head_lease_id: headLease,
    digest,
    counts,
    files: changed
      .slice(0, LISTED_FILES)
      .map((f) => ({ path: f.path.slice(0, LISTED_PATH), change: f.change, before: f.before?.size ?? null, after: f.after?.size ?? null })),
    diff,
    clipped,
    added,
  };
}

/**
 * DefenseClaw's advice on what the changes add: { class, severity, rule_ids,
 * reachable, policy_digest, flagged, unread, truncated }. `unread` counts the
 * changed files it could not be given (binary or too large); `flagged` names up
 * to 8 files it found something in. Null when no consult is configured.
 */
export async function screenChanges(added, { consult, env = {} }) {
  if (!consult) return null;
  const { scanChars } = ingressConfig(env);
  let left = scanChars;
  let truncated = false;
  const judged = [];
  const unread = added.filter((f) => f.text === null).length;
  try {
    for (const f of added) {
      if (f.text === null) continue;
      if (left <= 0) {
        truncated = true;
        break;
      }
      const { chunks, truncated: cut } = scanChunks(f.text, { limit: left });
      left -= Math.min(f.text.length, left);
      truncated ||= cut;
      const verdicts = await Promise.all(chunks.map((text) => consult({ text, identity: null })));
      const summary = consultSummary(combineConsults(verdicts));
      judged.push({ path: f.path, verdict: f.script ? summary : contentConsult(summary) });
    }
  } catch (e) {
    return { class: "unreachable", severity: null, rule_ids: [], reachable: false, policy_digest: null, flagged: [], read: 0, unread, truncated, reason: String(e?.message || e).slice(0, 200) };
  }
  if (!judged.length) return { class: "clean", severity: "NONE", rule_ids: [], reachable: true, policy_digest: null, flagged: [], read: 0, unread, truncated };
  const v = combineConsults(judged.map((j) => j.verdict));
  return {
    class: v.class,
    severity: v.severity ?? null,
    rule_ids: v.rule_ids ?? [],
    reachable: v.reachable !== false,
    policy_digest: v.policy_digest ?? null,
    flagged: judged.filter((j) => j.verdict.class !== "clean").map((j) => j.path).slice(0, 8),
    read: judged.length,
    unread,
    truncated,
  };
}
