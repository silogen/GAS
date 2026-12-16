// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The developer's own skills (GAS_DEVELOPER_SKILLS=on): the project's, from
// the repository, and the developer's personal ones, from an allowlist an
// administrator keeps. Claude Code's own skill loader stays off, as for GAS's
// set (shared/skills.js): the launcher reads, checks and screens each skill,
// lists the ones that pass in the system prompt, and the model reads them and
// runs their scripts with run, under the turn's envelope. A skill never
// changes the tools or the envelope; only the skill's files are read-only.
//
//   project   .claude/skills/<name>/ at the commit project memory reads
//             (shared/project_memory.js memoryCommit): GAS_PROJECT_MEMORY_REF
//             when set, else the commit the work started at, pinned beside
//             its conversation. Committed objects only, each checked against
//             its id; never the working tree the agent writes. Repository text
//             nobody named taints the session, as project memory does
//             (shared/harness_launch.js developerSkillsTaint).
//   personal  GAS_PERSONAL_SKILLS_DIR/<name>/ ($HOME/.claude/skills by
//             default), taken only when GAS_DEVELOPER_SKILLS_ALLOWLIST lists
//             the name with that skill's digest (stack/scripts/skills.mjs
//             digest DIR, over the skill's folder). The allowlist is a file
//             the launching user cannot change, as GAS's set is.
//
// Each skill is checked on its own, and one that fails stays out without
// keeping the others out: a SKILL.md whose front matter names the folder,
// folders and regular files only, UTF-8 with no NUL and no tag characters,
// a name GAS's set does not already use, the set's limits, and DefenseClaw on
// every file (scripts with their command and path rules counting).
//
// The skills that pass form one set. The launcher writes it, content
// addressed, to GAS_DEVELOPER_SKILLS_STORE (<AUDIT_DB stem>.developer-skills
// by default) and records its digest. The gateway reads it there when it
// creates the session VM, checks it against the digest, and sends it to the
// helper, which copies it, hashes the copy, and packs it with GAS's set into
// the read-only skills drive, under /skills/.developer. The gateway refuses a
// sandbox that does not show that digest. So the set exists only in the
// session VM: a launch whose calls run on this host, where the harness could
// change the store, gets none.

import { createHash } from "node:crypto";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, parse as parsePath, resolve } from "node:path";

import { smuggledText } from "./ingress.js";
import { memoryCommit, openRepository, writePin } from "./project_memory.js";
import {
  MAX_DEPTH,
  MAX_FILE_BYTES,
  MAX_FILES,
  MAX_SKILLS,
  MAX_TOTAL_BYTES,
  SESSION_VM_SKILLS,
  currentUser,
  decode,
  describeSessionVm,
  readSkillTree,
  screenSkills,
  skillFrontMatter,
  skillsReach,
  treeDigest,
  unrecordedLists,
  writablePath,
} from "./skills.js";
import { HTML_COMMENT, INVISIBLE } from "./visible_prompt.js";

export const DEVELOPER_SKILLS_MODES = Object.freeze(["off", "on"]);
/** The folder of the skills drive that holds the developer's set (the helper's DEVELOPER_DIR). */
export const DEVELOPER_DIR = ".developer";
export const SESSION_VM_DEVELOPER_SKILLS = `${SESSION_VM_SKILLS}/${DEVELOPER_DIR}`;
export const PROJECT_SKILLS_PATH = ".claude/skills";
export const DEVELOPER_SKILLS_STATES = Object.freeze(["loaded", "refused", "absent"]);
export const DEVELOPER_SKILL_STATES = Object.freeze(["loaded", "withheld", "unscreened", "refused", "not_allowed", "name_taken", "set_full"]);
export const SKILL_SOURCES = Object.freeze(["project", "personal"]);
const MAX_ALLOWLIST_BYTES = 65536;

const NAME = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
const flag = (v) => /^(1|true|on|yes)$/i.test(String(v ?? "").trim());

/**
 * GAS_DEVELOPER_SKILLS (off, the default; on), the allowlist and the personal
 * folder. null when off. Throws on a setting that cannot be used.
 */
export function developerSkillsConfig(env = {}) {
  const mode = String(env.GAS_DEVELOPER_SKILLS ?? "").trim() || "off";
  if (!DEVELOPER_SKILLS_MODES.includes(mode)) throw new Error(`GAS_DEVELOPER_SKILLS must be off or on, got ${mode}`);
  if (mode === "off") return null;
  const allowlist = String(env.GAS_DEVELOPER_SKILLS_ALLOWLIST ?? "").trim();
  if (allowlist && (!allowlist.startsWith("/") || allowlist.split("/").includes(".."))) {
    throw new Error("GAS_DEVELOPER_SKILLS_ALLOWLIST must be an absolute path");
  }
  const personal = String(env.GAS_PERSONAL_SKILLS_DIR ?? "").trim() || join(String(env.HOME ?? "").trim() || homedir(), ".claude", "skills");
  return { mode, allowlist: allowlist || null, personal };
}

/** Where the launcher keeps the sets it passed: beside the ledger, outside the state root, so no sandbox sees it. */
export function developerSkillsStore(auditDb, env = {}) {
  const pin = String(env.GAS_DEVELOPER_SKILLS_STORE ?? "").trim();
  if (pin) return resolve(pin);
  const db = parsePath(resolve(auditDb || "./audit.db"));
  return join(db.dir, `${db.name}.developer-skills`);
}

/**
 * The allowlist's text: one `<name> sha256:<hex>` per line, `#` starting a
 * comment. A name may have several digests. { allowed } (name to a Set of
 * digests), or { reason } naming the first line that is neither.
 */
export function parseAllowlist(text) {
  const allowed = new Map();
  const lines = String(text).split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].replace(/#.*$/, "").trim();
    if (!line) continue;
    const [name, digest, ...rest] = line.split(/\s+/);
    if (rest.length || !NAME.test(name ?? "") || !DIGEST.test(String(digest ?? "").toLowerCase())) return { reason: `bad_line: ${i + 1}` };
    if (!allowed.has(name)) allowed.set(name, new Set());
    allowed.get(name).add(digest.toLowerCase());
  }
  return { allowed };
}

/** The allowlist at `path`, read only when it is its own real path, a regular file, and nothing above it is the launcher's to change. */
export function readAllowlist(path, user = currentUser()) {
  let real;
  try {
    real = realpathSync(path);
  } catch {
    return { reason: "missing" };
  }
  if (real !== path) return { reason: "not_a_real_path" };
  const stat = lstatSync(path);
  if (!stat.isFile()) return { reason: "not_a_file" };
  if (stat.size > MAX_ALLOWLIST_BYTES) return { reason: "too_large" };
  if (writablePath(path, [{ path: ".", stat }], user)) return { reason: "writable_by_launcher" };
  const d = decode(readFileSync(path));
  if (d.reason) return { reason: d.reason };
  return parseAllowlist(d.text);
}

/**
 * One committed skill folder (tree `id`), as readSkillTree reads a folder:
 * depth first in name order, without following a link. { entries } or
 * { reason }.
 */
export function committedSkill(repo, id) {
  const entries = [{ path: ".", kind: "dir" }];
  let files = 0;
  let total = 0;
  function walk(treeId, rel, depth) {
    const tree = repo.treeById(treeId);
    if (!tree) return `unreadable: ${rel}`;
    for (const name of [...tree.keys()].sort()) {
      const path = rel === "." ? name : `${rel}/${name}`;
      if (!name || name === "." || name === ".." || /[\0-\x1f\\/]/.test(name)) return `bad_name: ${JSON.stringify(path)}`;
      const e = tree.get(name);
      if (e.mode === "40000") {
        if (depth + 1 > MAX_DEPTH - 1) return `too_deep: ${path}`;
        entries.push({ path, kind: "dir" });
        const r = walk(e.id, path, depth + 1);
        if (r) return r;
      } else if (e.mode === "100644" || e.mode === "100755") {
        const bytes = repo.blob(e.id);
        if (!bytes) return `unreadable: ${path}`;
        if ((files += 1) > MAX_FILES) return "too_many_files";
        if (bytes.length > MAX_FILE_BYTES) return `too_large: ${path}`;
        if ((total += bytes.length) > MAX_TOTAL_BYTES) return "too_large";
        entries.push({ path, kind: "file", bytes, sha256: sha256(bytes), executable: e.mode === "100755" });
      } else {
        return `${e.mode === "120000" ? "symlink" : "not_a_file"}: ${path}`;
      }
    }
    return null;
  }
  const refused = walk(id, ".", 0);
  return refused ? { reason: refused } : { entries };
}

/** The project's skill folders at `commit`: [{ name, source, entries } | { name, source, reason }], or { reason }. */
function projectSkills(repo, commit) {
  const f = repo.folder(commit, PROJECT_SKILLS_PATH);
  if (f.reason === "missing") return { skills: [] };
  if (f.reason) return { reason: f.reason };
  const skills = [];
  for (const name of [...f.entries.keys()].sort()) {
    const e = f.entries.get(name);
    if (e.mode === "120000") skills.push({ name, source: "project", reason: "symlink: ." });
    else if (e.mode === "40000") skills.push({ name, source: "project", ...committedSkill(repo, e.id) });
  }
  return { skills };
}

/** The personal skill folders: [{ name, source, entries } | { name, source, reason }]. A folder that is gone is none. */
function personalSkills(dir) {
  let names;
  try {
    names = readdirSync(dir).sort();
  } catch {
    return [];
  }
  const skills = [];
  for (const name of names) {
    let st;
    try {
      st = lstatSync(join(dir, name));
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) skills.push({ name, source: "personal", reason: "symlink: ." });
    else if (st.isDirectory()) {
      const tree = readSkillTree(join(dir, name), { maxDepth: MAX_DEPTH - 1 });
      skills.push({ name, source: "personal", ...(tree.refused ? { reason: tree.refused } : { entries: tree.entries }) });
    }
  }
  return skills;
}

/** A skill's files as text and its front matter: { files, description } or { reason }. */
export function checkSkill(name, entries) {
  if (!NAME.test(name) || name.length > 64) return { reason: "bad_name" };
  const files = [];
  for (const e of entries.filter((x) => x.kind === "file")) {
    const d = decode(e.bytes);
    if (d.reason) return { reason: `${d.reason}: ${e.path}` };
    if (smuggledText(d.text)) return { reason: `tag_characters: ${e.path}` };
    files.push({ path: e.path, text: d.text, executable: e.executable, bytes: e.bytes.length });
  }
  const md = files.find((f) => f.path === "SKILL.md");
  if (!md) return { reason: "no_skill_md" };
  const fm = skillFrontMatter(md.text);
  if (fm.reason) return { reason: fm.reason };
  if (fm.name !== name) return { reason: "name_mismatch" };
  return { files, description: fm.description };
}

/** The set's entries, as readSkillTree reads the set's folder: each skill's folder under its name, in name order. */
export function setEntries(skills) {
  const out = [{ path: ".", kind: "dir" }];
  for (const s of [...skills].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))) {
    out.push({ path: s.name, kind: "dir" });
    for (const e of s.entries) if (e.path !== ".") out.push({ ...e, path: `${s.name}/${e.path}` });
  }
  return out;
}

/** The set in `dir` when it is the one `digest` names: { entries } or { reason }. */
export function readStagedSet(dir, digest) {
  const tree = readSkillTree(dir);
  if (tree.refused) return { reason: tree.refused };
  return treeDigest(tree.entries) === digest ? { entries: tree.entries } : { reason: "digest_mismatch" };
}

/**
 * Writes the set to `store`/<hex>, unless the set is already there, and
 * checks what is there against `digest`: { dir } or { reason }. A path with
 * an empty, `.` or `..` segment is refused before anything is written.
 */
export function stageSet(store, digest, entries) {
  if (entries.some((e) => e.path !== "." && String(e.path).split("/").some((seg) => !seg || seg === "." || seg === ".." || seg.includes("\\")))) {
    return { reason: "stage_bad_path" };
  }
  try {
    mkdirSync(store, { recursive: true, mode: 0o700 });
    const dir = join(store, digest.slice("sha256:".length));
    if (existsSync(dir)) {
      if (!readStagedSet(dir, digest).reason) return { dir };
      rmSync(dir, { recursive: true, force: true });
    }
    const tmp = mkdtempSync(join(store, ".stage-"));
    for (const e of entries) {
      if (e.path === ".") continue;
      const at = join(tmp, e.path);
      if (e.kind === "dir") {
        mkdirSync(at, { mode: 0o755 });
        chmodSync(at, 0o755);
      } else {
        const mode = e.executable ? 0o755 : 0o644;
        writeFileSync(at, e.bytes, { mode });
        chmodSync(at, mode);
      }
    }
    const check = readStagedSet(tmp, digest);
    if (check.reason) {
      rmSync(tmp, { recursive: true, force: true });
      return { reason: `stage_${check.reason}` };
    }
    try {
      renameSync(tmp, dir);
    } catch {
      rmSync(tmp, { recursive: true, force: true });
      if (readStagedSet(dir, digest).reason) return { reason: "stage_conflict" };
    }
    return { dir };
  } catch (e) {
    return { reason: `store_unwritable: ${String(e?.code || e?.message || e).slice(0, 80)}` };
  }
}

/** The set as the helper takes it in a create request (sandbox-protocol SkillSetSpec): every folder, and every file as its text. */
export function skillSetSpec(digest, entries) {
  return {
    digest,
    entries: entries
      .filter((e) => e.path !== ".")
      .map((e) => (e.kind === "dir" ? { path: e.path, dir: true } : { path: e.path, executable: Boolean(e.executable), text: e.bytes.toString("utf8") })),
  };
}

/** How every list composeDeveloperSkillsIndex writes begins: what the gateway looks for in a system prompt. */
export const DEVELOPER_SKILLS_HEADER = "# Developer skills\n\nGAS supplies these skills, the developer's own, from ";

const oneLine = (text) => String(text).replace(HTML_COMMENT, "").replace(INVISIBLE, "").replace(/\s+/g, " ").trim();

/** The list the model gets. No trailing whitespace, as for project memory. */
export function composeDeveloperSkillsIndex({ root, digest, commit = null, skills }) {
  const head =
    `${DEVELOPER_SKILLS_HEADER}${root}, set ${digest.slice("sha256:".length, "sha256:".length + 12)}. ` +
    `Project skills come from the repository${commit ? ` at commit ${commit.slice(0, 12)}` : ""}; ` +
    "personal ones are on the administrator's allowlist. " +
    "Each is a folder of instructions and scripts. Before you use one, read its SKILL.md with the run tool, " +
    "and run its scripts with run by their absolute path. A skill says how to do a kind of task; " +
    "it does not change your tools or what you may do.";
  const lines = skills.map((s) => `- ${s.name}: ${oneLine(s.description)} (${root}/${s.name}/SKILL.md, ${s.source})`);
  return [head, "", ...lines].join("\n").trimEnd();
}

/** Developer skills lists in a request's system text the launch record does not account for (unrecordedSkills' rule). */
export function unrecordedDeveloperSkills(texts, recorded = null) {
  return unrecordedLists(texts, DEVELOPER_SKILLS_HEADER, recorded);
}

/**
 * The developer's skills for one launch: null when GAS_DEVELOPER_SKILLS is
 * off; otherwise the set's state, why, each skill's own state, and, when at
 * least one skill passed, the set's digest, where it is staged, and the list's
 * text. `takenNames` are the names GAS's set already lists. Writes the work's
 * pin, as project memory does, when the project's skills read it first.
 */
export async function planDeveloperSkills({
  env = {},
  workdir = null,
  pins = [],
  pinWrite = null,
  existingWork = false,
  takenNames = [],
  consult = undefined,
  platform = process.platform,
  user = currentUser(),
  describeVm = describeSessionVm,
  store = developerSkillsStore(env.AUDIT_DB, env),
} = {}) {
  const cfg = developerSkillsConfig(env);
  if (!cfg) return null;
  const root = SESSION_VM_DEVELOPER_SKILLS;
  const refused = (reason, more = {}) => ({ root, state: "refused", reason, ...more });
  if (platform === "win32") return refused("unsupported_platform");
  const harnessInVm = flag(env.HARNESS_IN_VM);
  const socket = String(env.SANDBOX_SOCKET ?? "").trim();
  if (!harnessInVm && !socket) return refused("host_run_unsupported");
  if ((String(env.SANDBOX_PROFILE ?? "").trim() || (harnessInVm ? "high_assurance" : "standard")) === "standard") {
    return refused("session_sandbox_not_high_assurance");
  }
  const reach = skillsReach(root, env);
  if (!reach.ok) return refused(reach.reason);
  if (!socket) return refused("session_vm_unreachable", { vm: { error: "SANDBOX_SOCKET is not set, so no helper to ask" } });
  try {
    const shown = await describeVm(socket);
    if (shown?.image?.developer_skills !== true) return refused("session_vm_has_no_developer_skills");
  } catch (e) {
    return refused("session_vm_unreachable", { vm: { error: String(e?.message || e).slice(0, 160) } });
  }

  const out = { root };
  const found = [];
  const repo = workdir ? openRepository(workdir) : null;
  if (!repo) out.project_reason = "not_a_repository";
  else {
    const at = memoryCommit(repo, { env, pins, existingWork });
    if (at.reason) out.project_reason = at.reason;
    else {
      if (pinWrite && (at.pinned_by === "work_start" || (at.pinned_by === "work" && at.path !== pinWrite))) {
        writePin(pinWrite, { commit: at.commit, repository: repo.root });
      }
      out.commit = at.commit;
      out.pinned_by = at.pinned_by;
      const p = projectSkills(repo, at.commit);
      if (p.reason) out.project_reason = p.reason;
      else found.push(...p.skills);
    }
  }
  let allowed = null;
  if (!cfg.allowlist) out.personal_reason = "no_allowlist";
  else {
    const list = readAllowlist(cfg.allowlist, user);
    if (list.reason) out.personal_reason = `allowlist_${list.reason}`;
    else {
      allowed = list.allowed;
      found.push(...personalSkills(cfg.personal));
    }
  }

  const taken = new Set(takenNames);
  const admitted = [];
  const records = [];
  let files = 0;
  let bytes = 0;
  for (const s of found) {
    const rec = { name: String(s.name).slice(0, 64), source: s.source };
    if (s.reason) {
      records.push({ ...rec, state: "refused", reason: s.reason });
      continue;
    }
    rec.digest = treeDigest(s.entries);
    if (s.source === "personal" && !allowed?.get(s.name)?.has(rec.digest)) {
      records.push({ ...rec, state: "not_allowed" });
      continue;
    }
    if (taken.has(s.name)) {
      records.push({ ...rec, state: "name_taken" });
      continue;
    }
    const checked = checkSkill(s.name, s.entries);
    if (checked.reason) {
      records.push({ ...rec, state: "refused", reason: checked.reason });
      continue;
    }
    const size = checked.files.reduce((n, f) => n + f.bytes, 0);
    if (admitted.length + 1 > MAX_SKILLS || files + checked.files.length > MAX_FILES || bytes + size > MAX_TOTAL_BYTES) {
      records.push({ ...rec, state: "set_full" });
      continue;
    }
    const screened = await screenSkills(checked.files.map((f) => ({ ...f, path: `${s.name}/${f.path}` })), { env, consult });
    if (screened.state !== "loaded") {
      records.push({ ...rec, state: screened.state, reason: screened.reason, flagged: screened.flagged, consult: screened.consult });
      continue;
    }
    taken.add(s.name);
    files += checked.files.length;
    bytes += size;
    admitted.push({ ...s, description: checked.description });
    records.push({ ...rec, state: "loaded", files: checked.files.length, consult: screened.consult });
  }
  out.skills = records;
  if (!admitted.length) return { ...out, state: found.length ? "refused" : "absent", reason: found.length ? "none_admitted" : "no_skills" };
  const entries = setEntries(admitted);
  const digest = treeDigest(entries);
  const staged = stageSet(store, digest, entries);
  if (staged.reason) return { ...out, digest, state: "refused", reason: staged.reason };
  const text = composeDeveloperSkillsIndex({ root, digest, commit: admitted.some((s) => s.source === "project") ? out.commit : null, skills: admitted });
  return { ...out, state: "loaded", digest, dir: staged.dir, files, sha256: sha256(text), bytes: Buffer.byteLength(text, "utf8"), text };
}
