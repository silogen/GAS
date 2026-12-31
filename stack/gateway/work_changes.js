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
// bring into the developer's checkout counts (mayLeaveWork). A digest names
// the whole change set: names, sizes, content hashes and execute bits on both
// sides. A clear names that digest, so it answers the changes shown.
// manifestChanges compares two manifests the same way: a marked staging's
// release (gateway/staging_plane.js) shows its approver the staging's changes
// to the head it started from, and is approved by their digest.
//
// The approver gets two views. The request carries an overview: the first
// LISTED_FILES files and a unified diff clipped at `diffBytes` as sent. Each
// changed file's whole diff follows the request as pages (changesPages),
// up to PAGED_BYTES in all, which the approver service keeps while the
// request is pending, so a reviewer reads any file page by page. A file with
// too many changed lines for a diff is shown as it is now; a binary file, or
// one larger than TEXT_BYTES, is listed with its sizes.
//
// DefenseClaw reads what the changes add and advises, file by file. Its
// answer is shown to the approver beside each file and recorded with the
// decision; it never clears a taint and never holds one. On files that run,
// every rule counts; on the rest, as on a tool result, command and path rules
// do not (shared/ingress.js contentConsult).

import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

import { combineConsults, contentConsult, ingressConfig, scanChunks } from "../shared/ingress.js";
import { consultSummary } from "../shared/admit_consult.js";
import { LEASE_OWN, mayLeaveWork, scanTreeAsync } from "../shared/project_tree.js";
import { addedLines, linesOf, unifiedHunks } from "../shared/text_diff.js";

// With the rest of a request, under the approver's 64 KB line (approver/protocol.js).
export const DIFF_BYTES = 20 * 1024;
export const LISTED_FILES = 40;
// One page of one file's diff, as sent, with room for the page's other fields.
export const PAGE_BYTES = 32 * 1024;
// Every page of one request; past it, a file's pages say they were not sent.
export const PAGED_BYTES = 8 * 1024 * 1024;
const LISTED_PATH = 256;
// A file larger than this is listed with its sizes, not diffed or read.
export const TEXT_BYTES = 1024 * 1024;
const SCRIPT_EXT = /\.(sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd)$/i;

const encoded = (text) => Buffer.byteLength(JSON.stringify(text), "utf8");
const byPath = (x, y) => (x.path < y.path ? -1 : x.path > y.path ? 1 : 0);

const isScript = (path, exec, text) => Boolean(exec) || SCRIPT_EXT.test(path) || String(text ?? "").startsWith("#!");

async function textOf(path, size) {
  if (size > TEXT_BYTES) return null;
  let buf;
  try {
    buf = await readFile(path);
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
  for (const f of [...files].sort(byPath)) {
    const side = (s) => (s ? `${s.size} ${s.sha256} ${s.exec ? "x" : "-"}` : "none");
    hash.update(`${f.path}\0${side(f.before)}\0${side(f.after)}\n`);
  }
  return `sha256:${hash.digest("hex")}`;
}

// One file's diff body, without its header, and how it was shown.
function bodyOf(f, was, now) {
  const sizes = `${f.before?.size ?? 0} -> ${f.after?.size ?? 0} bytes`;
  if (was === null || now === null) return { body: `binary or larger than ${TEXT_BYTES} bytes: ${sizes}\n`, shown: "listed" };
  const hunks = unifiedHunks(was, now);
  if (hunks === null) {
    const whole = linesOf(now).map((line) => `+${line}`);
    return { body: `@@ too many changed lines for a diff (${sizes}); the file as it is now @@\n${whole.join("\n")}\n`, shown: "whole" };
  }
  if (hunks === "" && f.change === "modified") return { body: "only the execute bit changed\n", shown: "diff" };
  return { body: hunks, shown: "diff" };
}

/**
 * The work's changes from lease directory `baseDir` to `headDir`, or to the
 * manifest `headFiles` whose content is at headPath(sha256) (a staged head,
 * which has no directory).
 * Returns { base_lease_id, head_lease_id, digest, counts, entries, diff,
 * clipped, added }: `entries` every change as { path, change, before, after,
 * shown, body } (sizes; `body` the whole diff of that file), `diff` the
 * overview up to `diffBytes`, `added` per changed text file what it adds, for
 * screenChanges. Only the digest, counts and leases are for the ledger.
 */
export async function workChanges({ baseDir, headDir = null, headFiles = null, headPath = null, baseLease, headLease, diffBytes = DIFF_BYTES }) {
  const scan = async (dir) => (await scanTreeAsync(dir, { keep: (rel) => mayLeaveWork(rel), skipTop: LEASE_OWN })).files;
  const leaving = (files) => Object.fromEntries(Object.entries(files).filter(([rel]) => mayLeaveWork(rel)));
  const [before, after] = await Promise.all([scan(baseDir), headFiles ? leaving(headFiles) : scan(headDir)]);
  const c = await manifestChanges({
    before,
    after,
    pathOf: (side, rel, f) => (side === "before" ? join(baseDir, rel) : headFiles ? headPath(f.sha256) : join(headDir, rel)),
    diffBytes,
  });
  return { base_lease_id: baseLease, head_lease_id: headLease, ...c };
}

/**
 * The changes from manifest `before` to `after` (Maps or objects of
 * { size, sha256, exec }), each side's content read at pathOf(side, rel).
 * Returns { digest, counts, entries, diff, clipped, added }, as workChanges.
 */
export async function manifestChanges({ before: b0, after: a0, pathOf, diffBytes = DIFF_BYTES }) {
  const asMap = (m) => (m instanceof Map ? m : new Map(Object.entries(m ?? {})));
  const before = asMap(b0);
  const after = asMap(a0);
  const changed = [];
  for (const [path, a] of after) {
    const b = before.get(path);
    if (!b) changed.push({ path, change: "added", before: null, after: a });
    else if (b.sha256 !== a.sha256 || Boolean(b.exec) !== Boolean(a.exec)) changed.push({ path, change: "modified", before: b, after: a });
  }
  for (const [path, b] of before) if (!after.has(path)) changed.push({ path, change: "deleted", before: b, after: null });
  changed.sort(byPath);
  const facts = (s) => (s ? { size: s.size, sha256: s.sha256, exec: Boolean(s.exec) } : null);
  const digest = changesDigest(changed.map((f) => ({ path: f.path, before: facts(f.before), after: facts(f.after) })));
  const counts = { added: 0, modified: 0, deleted: 0 };
  let diff = "";
  let clipped = false;
  const added = [];
  const entries = [];
  for (const f of changed) {
    counts[f.change] += 1;
    const was = f.before ? await textOf(pathOf("before", f.path, f.before), f.before.size) : "";
    const now = f.after ? await textOf(pathOf("after", f.path, f.after), f.after.size) : "";
    const { body, shown } = bodyOf(f, was, now);
    if (f.after && now !== null) {
      const text = f.change === "added" ? now : (addedLines(was ?? "", now) ?? now);
      if (text) added.push({ path: f.path, text, script: isScript(f.path, f.after.exec, now) });
    } else if (f.after) {
      added.push({ path: f.path, text: null, script: isScript(f.path, f.after.exec, "") });
    }
    const header = `--- ${f.before ? `a/${f.path}` : "/dev/null"}\n+++ ${f.after ? `b/${f.path}` : "/dev/null"}\n`;
    entries.push({ path: f.path, change: f.change, before: f.before?.size ?? null, after: f.after?.size ?? null, shown, body: header + body });
    if (clipped) continue;
    let piece = header + body;
    // Counted as the approver's protocol sends it (approver/protocol.js, one JSON line).
    while (piece && encoded(diff + piece) > diffBytes) {
      piece = piece.slice(0, Math.floor(piece.length / 2));
      clipped = true;
    }
    diff += piece;
  }
  return { digest, counts, entries, diff, clipped, added };
}

/** What the request carries of `entries`: the first LISTED_FILES, each with its advice. */
export function listedFiles(entries, advice = null) {
  const verdict = adviceByPath(advice);
  return entries.slice(0, LISTED_FILES).map((e) => ({
    path: e.path.slice(0, LISTED_PATH),
    change: e.change,
    before: e.before,
    after: e.after,
    shown: e.shown,
    advice: verdict.get(e.path) ?? null,
  }));
}

function adviceByPath(advice) {
  return new Map((advice?.files ?? []).map((f) => [f.path, { class: f.class, rule_ids: f.rule_ids }]));
}

// `text` cut into pieces of at most `limit` bytes as sent, at line ends where one fits.
function pieces(text, limit) {
  const out = [];
  let rest = text;
  while (rest) {
    let end = rest.length;
    while (end > 1 && encoded(rest.slice(0, end)) > limit) end = Math.floor(end / 2);
    if (end < rest.length) {
      const nl = rest.lastIndexOf("\n", end - 1);
      if (nl > 0) end = nl + 1;
    }
    out.push(rest.slice(0, end));
    rest = rest.slice(end);
  }
  return out.length ? out : [""];
}

/**
 * Every changed file's whole diff as pages, in path order: { path, change,
 * before, after, shown, advice, page, pages, text }, each under PAGE_BYTES as
 * sent. Past `pagedBytes` in all, a file has one page saying it was not sent.
 */
export function changesPages(entries, advice = null, { pageBytes = PAGE_BYTES, pagedBytes = PAGED_BYTES } = {}) {
  const verdict = adviceByPath(advice);
  const out = [];
  let left = pagedBytes;
  for (const e of entries) {
    const meta = { path: e.path, change: e.change, before: e.before, after: e.after, shown: e.shown, advice: verdict.get(e.path) ?? null };
    const size = encoded(e.body);
    const sent = size <= left;
    const texts = sent ? pieces(e.body, pageBytes) : [`not sent: the diffs of this request pass the ${pagedBytes} bytes the approver keeps\n`];
    if (sent) left -= size;
    texts.forEach((text, i) => out.push({ ...meta, page: i + 1, pages: texts.length, text }));
  }
  return out;
}

/**
 * DefenseClaw's advice on what the changes add: { class, severity, rule_ids,
 * reachable, policy_digest, flagged, files, read, unread, truncated }. `files`
 * is its verdict on each file with something added ({ path, class,
 * rule_ids }; class "unread" for one it was not given); `flagged`
 * names up to 8 it found something in; `unread` counts the changed files it
 * could not be given (binary or too large). Null when no consult is configured.
 * For a file that is not a script only DefenseClaw's content rules count,
 * unless `allRules`: a Makefile or package.json runs what it says too.
 */
export async function screenChanges(added, { consult, env = {}, allRules = false }) {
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
      judged.push({ path: f.path, verdict: f.script || allRules ? summary : contentConsult(summary) });
    }
  } catch (e) {
    const files = added.map((f) => ({ path: f.path, class: "unreachable", rule_ids: [] }));
    return { class: "unreachable", severity: null, rule_ids: [], reachable: false, policy_digest: null, flagged: [], files, read: 0, unread, truncated, reason: String(e?.message || e).slice(0, 200) };
  }
  const seen = new Map(judged.map((j) => [j.path, { path: j.path, class: j.verdict.class, rule_ids: j.verdict.rule_ids ?? [] }]));
  const files = added.map((f) => seen.get(f.path) ?? { path: f.path, class: "unread", rule_ids: [] });
  if (!judged.length) return { class: "clean", severity: "NONE", rule_ids: [], reachable: true, policy_digest: null, flagged: [], files, read: 0, unread, truncated };
  const v = combineConsults(judged.map((j) => j.verdict));
  return {
    class: v.class,
    severity: v.severity ?? null,
    rule_ids: v.rule_ids ?? [],
    reachable: v.reachable !== false,
    policy_digest: v.policy_digest ?? null,
    flagged: judged.filter((j) => j.verdict.class !== "clean").map((j) => j.path).slice(0, 8),
    files,
    read: judged.length,
    unread,
    truncated,
  };
}
