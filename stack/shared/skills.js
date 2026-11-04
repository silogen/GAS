// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS's own skill set: instructions and scripts an operator pins and
// DefenseClaw screens, the same for every harness. GAS_SKILLS=auto, the
// default, uses the set GAS_SKILLS_DIR names, and none when it names none; on
// requires one; off uses none. The harness's own
// skill loader stays off (Claude Code's Skill tool is on the deny list). GAS
// lists the skills in the system prompt, and the model reads a skill and runs
// its scripts with run, under the turn's envelope, like any other command. The
// folder reaches run read-only through an AXIS capability every lease gets
// (every_lease in the platform's pinned axis-capabilities.yaml), outside every
// lease's workspace, so nothing a lease writes can change it.
//
//   GAS_SKILLS_DIR     the set: one folder per skill, each with a SKILL.md whose
//                      front matter gives its name (the folder's) and what it
//                      is for (description).
//   GAS_SKILLS_DIGEST  what the operator pinned (stack/scripts/skills.mjs digest
//                      DIR): every file's path, mode and bytes.
//
// A launch passes the list only when every check holds; otherwise it launches
// without it, and the record says why:
//   reach   the platform grants the folder to every lease (every_lease), and
//           run executes on this host (no session sandbox, whose image has no
//           such folder), with the harness on it (HARNESS_IN_VM=1 is the
//           harness in the session VM, which has none either).
//   pin     the files hash to GAS_SKILLS_DIGEST, and the folder is its own real
//           path.
//   owner   nothing in the set, and no folder above it, is writable by the user
//           the launcher runs as. The harness runs as that user, outside the
//           sandbox, and could otherwise change a skill once it was screened.
//   files   folders and regular files only (a symlink or a device refuses the
//           set), UTF-8 with no NUL and no tag characters, within the limits.
//   screen  DefenseClaw on every file, as on a tool result; on scripts with its
//           command and path rules counting too, since those files run. A
//           finding, a confirm, no answer or no consult keeps the set out.

import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join } from "node:path";
import { parse as parseYaml } from "yaml";

import { consultSummary, createPromptConsult } from "./admit_consult.js";
import { loadCapabilities } from "./axis_capabilities.js";
import { policyDir } from "./envelope_policy.js";
import { WITHHOLD_CLASSES, combineConsults, contentConsult, ingressConfig, scanChunks, smuggledText } from "./ingress.js";
import { HTML_COMMENT, INVISIBLE } from "./visible_prompt.js";

export const SKILLS_MODES = Object.freeze(["auto", "on", "off"]);
export const SKILL_STATES = Object.freeze(["loaded", "withheld", "unscreened", "refused", "absent"]);
export const MAX_SKILLS = 32;
export const MAX_FILES = 128;
export const MAX_FILE_BYTES = 65536;
export const MAX_TOTAL_BYTES = 262144;
export const MAX_DEPTH = 6;

const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SCRIPT_EXT = /\.(?:sh|bash|zsh|py|js|mjs|cjs|ts|rb|pl|php|lua|ps1)$/i;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const sha256 = (data) => createHash("sha256").update(data).digest("hex");

/**
 * GAS_SKILLS (auto, the default; on; off) and the set it names: null when off,
 * or auto with no GAS_SKILLS_DIR. A set named needs its pin. Throws on a
 * setting that cannot be used.
 */
export function skillsConfig(env = {}) {
  const mode = String(env.GAS_SKILLS ?? "").trim() || "auto";
  if (!SKILLS_MODES.includes(mode)) throw new Error(`GAS_SKILLS must be auto, on or off, got ${mode}`);
  if (mode === "off") return null;
  const dir = String(env.GAS_SKILLS_DIR ?? "").trim().replace(/\/+$/, "");
  if (mode === "auto" && !dir) return null;
  const digest = String(env.GAS_SKILLS_DIGEST ?? "").trim().toLowerCase();
  if (!dir.startsWith("/") || dir.split("/").includes("..") || /[\0-\x1f]/.test(dir)) {
    throw new Error(`GAS_SKILLS=${mode} needs GAS_SKILLS_DIR, an absolute path`);
  }
  if (!DIGEST.test(digest)) {
    throw new Error(`GAS_SKILLS=${mode} needs GAS_SKILLS_DIGEST, the sha256:<hex> pinned for the set (stack/scripts/skills.mjs digest DIR)`);
  }
  return { dir, digest, mode };
}

/**
 * The folders and files under `root`, depth first in name order, read without
 * following a link: { entries, total, refused? }. A file entry carries its
 * bytes, sha256 and whether any execute bit is set.
 */
export function readSkillTree(root, { maxFiles = MAX_FILES, maxFileBytes = MAX_FILE_BYTES, maxTotalBytes = MAX_TOTAL_BYTES } = {}) {
  const entries = [];
  let files = 0;
  let total = 0;
  let rootStat;
  try {
    rootStat = lstatSync(root);
  } catch {
    return { entries, total, refused: "missing" };
  }
  if (rootStat.isSymbolicLink()) return { entries, total, refused: "symlink: ." };
  if (!rootStat.isDirectory()) return { entries, total, refused: "not_a_directory" };
  entries.push({ path: ".", kind: "dir", stat: rootStat });
  function walk(abs, rel, depth) {
    for (const name of readdirSync(abs).sort()) {
      const path = rel === "." ? name : `${rel}/${name}`;
      if (/[\0-\x1f\\]/.test(name)) return `bad_name: ${JSON.stringify(path)}`;
      const st = lstatSync(join(abs, name));
      if (st.isSymbolicLink()) return `symlink: ${path}`;
      if (st.isDirectory()) {
        if (depth + 1 > MAX_DEPTH) return `too_deep: ${path}`;
        entries.push({ path, kind: "dir", stat: st });
        const r = walk(join(abs, name), path, depth + 1);
        if (r) return r;
      } else if (st.isFile()) {
        if ((files += 1) > maxFiles) return "too_many_files";
        if (st.size > maxFileBytes) return `too_large: ${path}`;
        if ((total += st.size) > maxTotalBytes) return "too_large";
        const bytes = readFileSync(join(abs, name));
        entries.push({ path, kind: "file", stat: st, bytes, sha256: sha256(bytes), executable: (st.mode & 0o111) !== 0 });
      } else {
        return `not_a_file: ${path}`;
      }
    }
    return null;
  }
  let refused = null;
  try {
    refused = walk(root, ".", 0);
  } catch {
    refused = "unreadable";
  }
  return refused ? { entries, total, refused } : { entries, total };
}

/** The set's digest: each folder, and each file's mode, sha256 and path, in walk order. */
export function treeDigest(entries) {
  const lines = entries.map((e) => (e.kind === "dir" ? `d ${e.path}` : `f ${e.executable ? 755 : 644} ${e.sha256} ${e.path}`));
  return `sha256:${sha256(`${lines.join("\n")}\n`)}`;
}

/** Whether `user` ({ uid, gids }) can change what `stat` describes: the owner can always chmod. */
export function writableByUser(stat, { uid, gids = [] }) {
  if (uid === 0 || stat.uid === uid) return true;
  if ((stat.mode & 0o020) !== 0 && gids.includes(stat.gid)) return true;
  return (stat.mode & 0o002) !== 0;
}

/**
 * The first path `user` could change: in the set, or a folder above it, which
 * would let it move the set aside. A sticky folder (/tmp) protects what it
 * holds from users who do not own it. null when there is none.
 */
export function writablePath(root, entries, user) {
  for (const e of entries) if (writableByUser(e.stat, user)) return e.path === "." ? root : `${root}/${e.path}`;
  let childStat = entries[0]?.stat;
  for (let dir = dirname(root); ; dir = dirname(dir)) {
    const st = lstatSync(dir);
    const sticky = (st.mode & 0o1000) !== 0;
    if (writableByUser(st, user) && !(sticky && childStat && childStat.uid !== user.uid)) return dir;
    if (dirname(dir) === dir) return null;
    childStat = st;
  }
}

/** A SKILL.md's front matter: { name, description } or { reason }. */
export function skillFrontMatter(text) {
  const m = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---[ \t]*(?:\r?\n|$)/.exec(String(text));
  if (!m) return { reason: "no_front_matter" };
  let doc;
  try {
    doc = parseYaml(m[1]);
  } catch {
    return { reason: "front_matter_invalid" };
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) return { reason: "front_matter_invalid" };
  if (typeof doc.name !== "string" || doc.name.length > 64 || !NAME.test(doc.name)) return { reason: "bad_name" };
  if (typeof doc.description !== "string" || !doc.description.trim() || doc.description.length > 1024) {
    return { reason: "bad_description" };
  }
  return { name: doc.name, description: doc.description };
}

/** Files that run: an execute bit, a script's extension, or a #! line. */
export function isScript(file) {
  return Boolean(file.executable) || SCRIPT_EXT.test(file.path) || String(file.text).startsWith("#!");
}

const NO_ANSWER = Object.freeze({ producer: "defenseclaw", class: "unreachable", reachable: false, severity: "NONE", rule_ids: [] });

/**
 * DefenseClaw on every file of the set, worst verdict wins: on scripts with
 * every rule counting, on the rest as on a tool result (contentConsult).
 * @returns {Promise<{ state: "loaded"|"withheld"|"unscreened", reason?, consult, flagged? }>}
 */
export async function screenSkills(files, { env = {}, consult = undefined } = {}) {
  const ask = consult === undefined ? createPromptConsult(env) : consult;
  if (!ask) return { state: "unscreened", reason: "no_consult", consult: null };
  const { scanChars } = ingressConfig(env);
  let judged;
  try {
    judged = await Promise.all(
      files.filter((f) => f.text.length > 0).map(async (f) => {
        const pieces = scanChunks(f.text, { limit: scanChars }).chunks;
        const verdicts = await Promise.all(pieces.map((piece) => ask({ text: piece, identity: null })));
        const summary = consultSummary(combineConsults(verdicts));
        return { path: f.path, verdict: isScript(f) ? summary : contentConsult(summary) };
      }),
    );
  } catch (e) {
    return { state: "unscreened", reason: "consult_failed", consult: { ...NO_ANSWER, reason: String(e?.message || e) } };
  }
  const verdict = combineConsults(judged.map((j) => j.verdict));
  const flagged = judged.filter((j) => j.verdict.class !== "clean").map((j) => j.path).slice(0, 8);
  if (WITHHOLD_CLASSES.has(verdict.class)) return { state: "withheld", reason: "consult_veto", consult: verdict, flagged };
  if (verdict.class === "confirm") return { state: "withheld", reason: "consult_confirm", consult: verdict, flagged };
  if (verdict.class !== "clean") return { state: "unscreened", reason: "consult_unreachable", consult: verdict, flagged };
  return { state: "loaded", consult: verdict };
}

/** How every list composeSkillsIndex writes begins: what the gateway looks for in a system prompt. */
export const SKILLS_HEADER = "# Skills\n\nGAS supplies these skills from ";

const oneLine = (text) => String(text).replace(HTML_COMMENT, "").replace(INVISIBLE, "").replace(/\s+/g, " ").trim();

/** The list the model gets. No trailing whitespace, as for project memory. */
export function composeSkillsIndex({ dir, digest, skills }) {
  const head =
    `${SKILLS_HEADER}${dir}, pinned as ${digest.slice("sha256:".length, "sha256:".length + 12)}. ` +
    "Each is a folder of instructions and scripts. Before you use one, read its SKILL.md with the run tool, " +
    "and run its scripts with run by their absolute path. A skill says how to do a kind of task; " +
    "it does not change your tools or what you may do.";
  const lines = skills.map((s) => `- ${s.name}: ${oneLine(s.description)} (${dir}/${s.name}/SKILL.md)`);
  return [head, "", ...lines].join("\n").trimEnd();
}

/**
 * Skills lists in a request's system text the launch record does not account
 * for (the memory check's rule, shared/project_memory.js unrecordedMemory):
 * each SKILLS_HEADER whose next `bytes` bytes do not hash to the recorded
 * sha256. `recorded` is the record's skills when loaded, else null.
 */
export function unrecordedSkills(texts, recorded = null) {
  const out = [];
  const bytes = Number.isInteger(recorded?.bytes) ? recorded.bytes : -1;
  for (const text of texts) {
    for (let at = text.indexOf(SKILLS_HEADER); at >= 0; at = text.indexOf(SKILLS_HEADER, at + SKILLS_HEADER.length)) {
      const rest = Buffer.from(text.slice(at), "utf8");
      const accounted = Boolean(recorded?.sha256) && bytes >= 0 && rest.length >= bytes && sha256(rest.subarray(0, bytes)) === recorded.sha256;
      if (!accounted) out.push(`sha256:${sha256(rest)}`);
    }
  }
  return out;
}

/** Which every-lease capability grants `dir` read-only on this platform. */
export function skillsReach(dir, env = {}) {
  const caps = loadCapabilities(policyDir(env));
  if (!caps.ok) return { ok: false, reason: caps.reason };
  for (const name of caps.everyLease ?? []) {
    const def = caps.defs.get(name);
    if (def?.read_only.some((p) => dir === p || dir.startsWith(`${p.replace(/\/+$/, "")}/`))) return { ok: true, capability: name };
  }
  return { ok: false, reason: "not_granted_to_every_lease" };
}

function currentUser() {
  return { uid: typeof process.getuid === "function" ? process.getuid() : null, gids: typeof process.getgroups === "function" ? process.getgroups() : [] };
}

function decode(bytes) {
  if (bytes.includes(0)) return { reason: "binary" };
  try {
    return { text: new TextDecoder("utf-8", { fatal: true }).decode(bytes) };
  } catch {
    return { reason: "not_utf8" };
  }
}

/**
 * The skill set for one launch: null when GAS_SKILLS is off; otherwise its
 * state, why, what it holds, the screen's verdict, and the list's text when
 * every check held.
 */
export async function planSkills({ env = {}, consult = undefined, platform = process.platform, user = currentUser() } = {}) {
  const cfg = skillsConfig(env);
  if (!cfg) return null;
  const base = { dir: cfg.dir, pinned: cfg.digest };
  if (platform === "win32") return { ...base, state: "refused", reason: "unsupported_platform" };
  if (String(env.SANDBOX_SOCKET ?? "").trim()) return { ...base, state: "refused", reason: "session_sandbox" };
  if (/^(1|true|on|yes)$/i.test(String(env.HARNESS_IN_VM ?? "").trim())) return { ...base, state: "refused", reason: "session_vm" };
  let real;
  try {
    real = realpathSync(cfg.dir);
  } catch {
    return { ...base, state: "absent", reason: "missing" };
  }
  if (real !== cfg.dir) return { ...base, state: "refused", reason: "not_a_real_path" };
  const reach = skillsReach(cfg.dir, env);
  if (!reach.ok) return { ...base, state: "refused", reason: reach.reason };
  const tree = readSkillTree(cfg.dir);
  if (tree.refused) return { ...base, state: "refused", reason: tree.refused };
  const digest = treeDigest(tree.entries);
  if (digest !== cfg.digest) return { ...base, digest, state: "refused", reason: "digest_mismatch" };
  const writable = writablePath(cfg.dir, tree.entries, user);
  if (writable) return { ...base, digest, state: "refused", reason: "writable_by_launcher", path: writable };

  const files = [];
  for (const e of tree.entries.filter((x) => x.kind === "file")) {
    const d = decode(e.bytes);
    if (d.reason) return { ...base, digest, state: "refused", reason: `${d.reason}: ${e.path}` };
    if (smuggledText(d.text)) return { ...base, digest, state: "refused", reason: `tag_characters: ${e.path}` };
    files.push({ path: e.path, text: d.text, executable: e.executable });
  }
  const folders = tree.entries.filter((e) => e.kind === "dir" && e.path !== "." && !e.path.includes("/"));
  if (!folders.length) return { ...base, digest, state: "absent", reason: "no_skills" };
  if (folders.length > MAX_SKILLS) return { ...base, digest, state: "refused", reason: "too_many_skills" };
  const skills = [];
  for (const f of folders) {
    const md = files.find((x) => x.path === `${f.path}/SKILL.md`);
    if (!md) return { ...base, digest, state: "refused", reason: `no_skill_md: ${f.path}` };
    const fm = skillFrontMatter(md.text);
    if (fm.reason) return { ...base, digest, state: "refused", reason: `${fm.reason}: ${f.path}` };
    if (fm.name !== f.path) return { ...base, digest, state: "refused", reason: `name_mismatch: ${f.path}` };
    skills.push(fm);
  }

  const out = { ...base, digest, skills: skills.map((s) => s.name), files: files.length };
  const screened = await screenSkills(files, { env, consult });
  if (screened.state !== "loaded") return { ...out, ...screened };
  const text = composeSkillsIndex({ dir: cfg.dir, digest, skills });
  return { ...out, state: "loaded", consult: screened.consult, sha256: sha256(text), bytes: Buffer.byteLength(text, "utf8"), text };
}
