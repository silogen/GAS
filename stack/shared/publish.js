// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Broker-authorized publish. The agent proposes workspace-relative paths.
// M1 does not cover this: freeze is the one extension — the gateway may read a
// writer lease from outside the cone when an admitted export names the files.
// That is not a share and has no recipient lease (no cone check).
// Intent is recorded before copy. Copy-at-freeze hashes the writer's bytes;
// later push re-hashes the gateway copy against that manifest (substitution,
// not a re-read of the live workspace). The grant commit is hash-object +
// private index of those verified bytes — not `git add` of the shared tree.
// Catalog dest.repo is owner/name. Fetch/push build https://github.com/${nwo}.git
// at the git call sites so insteadOf can fire. GATEWAY_PUBLISH_REPO, if set,
// must agree with that nwo (refusal, not a dest rewrite). Git push is
// EffectGrant adapter one: freeze → manifest, dest tip → precondition,
// commit-tree → commit_sha (verification-grade, re-derivable), apply
// CAS-pushes with --force-with-lease=<ref>:<precondition> (explicit expect).
// Approval is permission to move (dest, precondition) → commit_sha. A missing dest ref
// stays an orphan; precondition is zeros (ref must not exist).
// Fetch/auth/unreachable fail closed: no grant, no push.
// Slot consumption is separate: spend the grant row so this object cannot
// fire a different effect. A spent grant is a no-op only when apply landed
// (apply_receipt.status=applied). Stale dest and remote reject both spend
// the slot and do not land; replay of those rows is not "Everything up-to-date".
// (GATEWAY_APPROVER / grant.approval). apply presents a handle and a
// synthetic ticket. Dest pin is misuse control (wrong GitHub repo), not an
// exfil control: it only hashes the frozen bytes. The publish scan
// (publish_scan.js) reads them, at export and again before the grant, and
// refuses known credential shapes and secret files; an encoded secret still
// gets through. Fetch and push share one installation token, so the read leg
// carries contents:write. Q3 isolation (unreachable stamper credential) is not
// this hop.

import { execFileSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, posix, relative, resolve, sep } from "node:path";

import { isPushRefsPattern, pushRefsAllow } from "./catalog.js";
import { interpretDestFetch, interpretPushPorcelain, githubPushForward, injectEgress } from "./egress_inject.js";
import { APPLY_STATUS, EFFECT_TYPE, GITHUB_CREDENTIAL_HANDLE, grantExpired } from "./effect_grant.js";
import { credentialProxyUrl, credentialTicketSock, resolveApplyTicket } from "./credential_proxy.js";
import { ENVELOPE } from "./envelope_policy.js";
import { gitRemoteForCatalogRepo, publishRepoAgrees } from "./github_app_token.js";
import { scanPublish } from "./publish_scan.js";
import { ENVELOPE_CODE, resolveInWorkspace } from "./state_namespace.js";

const SAFE_DEST = /^[A-Za-z0-9._/@:+~-]+$/;
const SAFE_SHA = /^[0-9a-f]{40,64}$/;
const TRAILER_KEY = /^[A-Za-z][A-Za-z0-9-]{0,63}$/;
const TRAILER_VALUE = /^[A-Za-z0-9._:@/+=-]{1,200}$/;
/** Wire old-id when dest does not exist. SHA-1 zeros; SHA-256 dest uses 64 zeros. */
export const ZERO_OID = "0".repeat(40);
const WRITE_ENVELOPES = new Set([ENVELOPE.ExecuteLocal, ENVELOPE.WriteCapable]);

export function expectedOldFromParent(parent) {
  const p = String(parent || "").trim();
  return SAFE_SHA.test(p) ? p : ZERO_OID;
}

export function publishRepoPath(stateRoot, env = process.env) {
  const pin = String(env.GATEWAY_PUBLISH_WORKDIR || "").trim();
  if (pin) return resolve(pin);
  if (!stateRoot) return null;
  return join(resolve(stateRoot), "..", "publish-repo");
}

export function githubEgressItem(egress) {
  if (!Array.isArray(egress)) return null;
  return egress.find((item) => item && item.audience === "github") || null;
}

/** Catalog dest. GATEWAY_PUBLISH_REPO, if set, must agree; it is not a dest source.
 *  The row's `refs` pattern rides along, unless GATEWAY_PUBLISH_REF pins one ref. */
export function publishDestFrom(lease, env = process.env) {
  const item = githubEgressItem(lease?.egress);
  const catalogRepo = String(item?.repo || "").trim();
  const envRepo = String(env.GATEWAY_PUBLISH_REPO || "").trim();
  if (!publishRepoAgrees(catalogRepo, envRepo)) {
    return { ok: false, reason: "publish_repo_mismatch", repo: "", remote: "", ref: "" };
  }
  const repo = catalogRepo;
  const remote = String(env.GATEWAY_PUBLISH_REMOTE || item?.remote || "").trim();
  const envRef = String(env.GATEWAY_PUBLISH_REF || "").trim();
  const ref = envRef || String(item?.ref || "").trim();
  const refs = envRef || item?.refs == null ? "" : item.refs;
  if (!repo || !remote || !ref) {
    return { ok: false, reason: "no_dest", repo: "", remote: "", ref: "" };
  }
  if (!SAFE_DEST.test(remote) || !SAFE_DEST.test(ref) || remote.startsWith("-") || ref.startsWith("-")) {
    return { ok: false, reason: "bad_dest", repo: "", remote: "", ref: "" };
  }
  if (refs !== "" && !isPushRefsPattern(refs)) {
    return { ok: false, reason: "bad_dest", repo: "", remote: "", ref: "" };
  }
  return { ok: true, reason: null, repo, remote, ref, ...(refs ? { refs } : {}) };
}

/** Where a `git push` lands: the catalog's ref, or the branch the push names
 *  when the row's `refs` pattern allows it. Such a branch, if new, starts
 *  from the catalog's ref (`base`). Anything else is left for
 *  argvMatchesGrant to refuse. */
export function pushDestFor(dest, parsed) {
  if (!dest?.ok || !dest.refs || parsed?.argvRef !== true || parsed.ref === dest.ref) return dest;
  if (!pushRefsAllow(dest.refs, parsed.ref)) return dest;
  return { ...dest, ref: parsed.ref, base: dest.ref };
}

/** Agent `git push` may omit dest. If it names remote/ref they must equal the grant. */
export function argvMatchesGrant(parsed, grant) {
  if (!parsed || !grant) return false;
  const remoteGiven = parsed.argvRemote === true;
  const refGiven = parsed.argvRef === true;
  if (remoteGiven && parsed.remote !== grant.remote) return false;
  if (refGiven && parsed.ref !== grant.ref) return false;
  return true;
}

export function grantMatches(grant, { publishLease, dest } = {}) {
  if (!grant || !publishLease?.lease_id || !dest?.ok) return false;
  const publishId = grant.publish_lease_id || grant.lease_id;
  return (
    publishId === publishLease.lease_id &&
    Boolean(grant.writer_lease_id) &&
    grant.writer_lease_id !== publishId &&
    grant.repo === dest.repo &&
    grant.remote === dest.remote &&
    grant.ref === dest.ref &&
    grant.approval === "approved" &&
    grant.credential_handle === GITHUB_CREDENTIAL_HANDLE &&
    (grant.effect_type || EFFECT_TYPE.gitPush) === EFFECT_TYPE.gitPush &&
    SAFE_SHA.test(String(grant.commit_sha || "")) &&
    SAFE_SHA.test(String(grant.precondition || ""))
  );
}

/**
 * Freeze paths, not shell `export FOO`. `./MARKER`, `a/b`, `notes.txt`, and
 * a relative file like `c` are paths. Bare POSIX env names (`FOO`, `PATH`,
 * `MARKER`) are not — those need `./MARKER`.
 */
export function isPathShapedToken(token) {
  const t = String(token || "");
  if (!t || t.includes("=") || t.startsWith("-")) return false;
  if (t.includes("/") || t.includes(".")) return true;
  return !/^[A-Z_][A-Z0-9_]*$/.test(t);
}

export function parseWorkspaceExport(command) {
  if (typeof command !== "string") return null;
  const m = command.match(/^\s*export\s+(\S+(?:\s+\S+)*)\s*$/);
  if (!m) return null;
  const parts = m[1].split(/\s+/).filter(Boolean);
  if (parts.length === 0) return null;
  if (parts.some((p) => !isPathShapedToken(p))) return null;
  return { paths: parts };
}

function skippedRel(entry) {
  const s = String(entry || "");
  const cut = s.indexOf(" (");
  return (cut === -1 ? s : s.slice(0, cut)).replaceAll("\\", "/").replace(/^\.\//, "");
}

/** Pack skip record (and extract labels) vs a named freeze path. */
export function skippedCoversPath(rel, skipped) {
  const n = String(rel || "").replaceAll("\\", "/").replace(/^\.\//, "");
  if (!n) return false;
  for (const entry of skipped || []) {
    const k = skippedRel(entry);
    if (!k) continue;
    if (n === k || n.startsWith(`${k}/`) || k.startsWith(`${n}/`)) return true;
  }
  return false;
}

function pathHasSymlinkComponent(workspace, abs) {
  const root = resolve(workspace);
  const full = resolve(abs);
  const rel = relative(root, full);
  if (!rel || rel.startsWith("..")) return true;
  let cur = root;
  for (const part of rel.split(sep)) {
    if (!part || part === ".") continue;
    cur = join(cur, part);
    let st;
    try {
      st = lstatSync(cur);
    } catch {
      return false;
    }
    if (st.isSymbolicLink()) return true;
  }
  return false;
}

function readFileNoFollow(abs) {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW || 0);
  const fd = openSync(abs, flags);
  try {
    return readFileSync(fd);
  } finally {
    closeSync(fd);
  }
}

export function canExportFromLease(lease) {
  if (!lease?.lease_id) return false;
  if (githubEgressItem(lease.egress)) return false;
  return WRITE_ENVELOPES.has(lease.envelope);
}

export function relExportPath(workspace, relPath) {
  const named = resolveInWorkspace(workspace, relPath);
  if (!named.ok) return { ok: false, reason: "not_nameable", abs: null, rel: null };
  const root = resolve(workspace);
  const rel = relative(root, named.path);
  if (!rel || rel.startsWith("..") || rel.split(sep).includes("..")) {
    return { ok: false, reason: "not_nameable", abs: null, rel: null };
  }
  const posixRel = rel.split(sep).join(posix.sep);
  if (posixRel.startsWith("/") || posixRel.includes("\\")) {
    return { ok: false, reason: "not_nameable", abs: null, rel: null };
  }
  const parts = posixRel.split(posix.sep).filter(Boolean);
  if (parts.some((p) => p.toLowerCase() === ".git")) {
    return { ok: false, reason: "not_nameable", abs: null, rel: null };
  }
  return { ok: true, reason: null, abs: named.path, rel: posixRel };
}

function sha256Of(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

export function hashFile(abs) {
  return sha256Of(readFileNoFollow(abs));
}

function gitProcessEnv(extraEnv = {}) {
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: "gas-publish",
    GIT_AUTHOR_EMAIL: "gas-publish@local",
    GIT_COMMITTER_NAME: "gas-publish",
    GIT_COMMITTER_EMAIL: "gas-publish@local",
    ...extraEnv,
  };
  delete env.GITHUB_PAT;
  delete env.EGRESS_GITHUB_TOKEN;
  delete env.GITHUB_TOKEN;
  delete env.GH_TOKEN;
  delete env.EGRESS_ASKPASS_TOKEN;
  return env;
}

function git(repo, args, { input, extraEnv } = {}) {
  return execFileSync(
    "git",
    [
      "-C",
      repo,
      "-c",
      "commit.gpgsign=false",
      "-c",
      "user.email=gas-publish@local",
      "-c",
      "user.name=gas-publish",
      ...args,
    ],
    {
      encoding: "utf8",
      input,
      stdio: input != null ? ["pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"],
      env: gitProcessEnv(extraEnv),
    },
  );
}

export function ensurePublishRepo(repoDir, { repoUrl, remote } = {}) {
  if (!repoDir) return { ok: false, reason: "no_repo_dir" };
  mkdirSync(repoDir, { recursive: true });
  if (!existsSync(join(repoDir, ".git"))) {
    git(repoDir, ["init"]);
    git(repoDir, ["config", "user.email", "gas-publish@local"]);
    git(repoDir, ["config", "user.name", "gas-publish"]);
  }
  if (repoUrl && remote) {
    try {
      git(repoDir, ["remote", "remove", remote]);
    } catch {
      /* no such remote */
    }
    git(repoDir, ["remote", "add", remote, repoUrl]);
  }
  return { ok: true, reason: null };
}

/** Nameable writer files. No copy yet. `skipped` is the pack skip record. */
export function nameExportPaths({ workspace, paths, skipped = [] }) {
  const named = [];
  for (const raw of paths || []) {
    const n = relExportPath(workspace, raw);
    if (!n.ok) return { ok: false, reason: n.reason, path: String(raw), named };
    const path = n.rel;
    if (skippedCoversPath(n.rel, skipped)) {
      return { ok: false, reason: "export_symlink", path, named };
    }
    if (pathHasSymlinkComponent(workspace, n.abs)) {
      return { ok: false, reason: "export_symlink", path, named };
    }
    let st;
    try {
      st = lstatSync(n.abs);
    } catch {
      return { ok: false, reason: "missing_path", path, named };
    }
    if (st.isSymbolicLink()) return { ok: false, reason: "export_symlink", path, named };
    if (!st.isFile()) return { ok: false, reason: "not_a_file", path, named };
    named.push({ path: n.rel, abs: n.abs });
  }
  if (!named.length) return { ok: false, reason: "no_paths", named };
  return { ok: true, reason: null, named };
}

/** Read every named writer file once and scan those bytes. Nothing is copied
 *  or recorded, so a refused export leaves no intent behind. */
export function readExportFiles({ workspace, paths, skipped = [] }) {
  const named = nameExportPaths({ workspace, paths, skipped });
  if (!named.ok) return { ok: false, reason: named.reason, path: named.path ?? null, files: [], scan: null };
  const files = named.named.map((n) => ({ path: n.path, bytes: readFileNoFollow(n.abs) }));
  const scan = scanPublish(files);
  if (scan.findings_total > 0) return { ok: false, reason: "publish_content", files: [], scan };
  return { ok: true, reason: null, files, scan };
}

/** Copy-at-freeze of the bytes readExportFiles read: hash, copy, confirm dest
 *  matches. The workspace is not read again. No git commit. */
export function writeExportFiles({ repoDir, files }) {
  const copied = [];
  for (const { path, bytes } of files || []) {
    const hash = sha256Of(bytes);
    const dest = join(repoDir, path.split(posix.sep).join(sep));
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, bytes);
    if (hashFile(dest) !== hash) return { ok: false, reason: "copy_mismatch", copied };
    copied.push({ path, hash });
  }
  if (!copied.length) return { ok: false, reason: "no_paths", copied };
  return { ok: true, reason: null, copied };
}

/** readExportFiles, then writeExportFiles. A scan finding copies nothing. */
export function copyExportPaths({ workspace, paths, repoDir, skipped = [] }) {
  const read = readExportFiles({ workspace, paths, skipped });
  if (!read.ok) return { ok: false, reason: read.reason, copied: [], scan: read.scan };
  return { ...writeExportFiles({ repoDir, files: read.files }), scan: read.scan };
}

/** Gateway copy vs freeze hashes (what was taken). Does not re-read the writer. */
function readFrozenManifest(repoDir, manifest) {
  if (!repoDir || !Array.isArray(manifest) || manifest.length === 0) {
    return { ok: false, reason: "no_manifest", files: [] };
  }
  const files = [];
  for (const item of manifest) {
    const rel = String(item?.path || "");
    const want = String(item?.hash || "");
    if (!rel || !want) return { ok: false, reason: "bad_manifest", files: [] };
    let bytes;
    try {
      bytes = readFileNoFollow(join(repoDir, rel.split(posix.sep).join(sep)));
    } catch {
      return { ok: false, reason: "missing_frozen", files: [] };
    }
    if (sha256Of(bytes) !== want) return { ok: false, reason: "hash_mismatch", files: [] };
    files.push({ path: rel, bytes });
  }
  return { ok: true, reason: null, files };
}

export function verifyFrozenManifest(repoDir, manifest) {
  const read = readFrozenManifest(repoDir, manifest);
  return { ok: read.ok, reason: read.reason };
}

/** verifyFrozenManifest, then the publish scan over the bytes it verified:
 *  those are the bytes the publish commit is built from. */
export function scanFrozenManifest(repoDir, manifest) {
  const read = readFrozenManifest(repoDir, manifest);
  if (!read.ok) return { ok: false, reason: read.reason, scan: null };
  const scan = scanPublish(read.files);
  if (scan.findings_total > 0) return { ok: false, reason: "publish_content", scan };
  return { ok: true, reason: null, scan };
}

const DEST_TIP_REF = "refs/gas-dest/tip";

/**
 * Grant dest only. Missing remote ref → orphan (parent null).
 * Auth / unreachable dest → fail closed. Does not read argv.
 */
export function destTipRef(command_id) {
  const id = String(command_id || "").replace(/[^A-Za-z0-9._-]/g, "");
  return id ? `refs/gas-dest/${id}` : DEST_TIP_REF;
}

export function destParentAfterFetch(repoDir, fetchResult, { tipRef = DEST_TIP_REF } = {}) {
  const parsed = interpretDestFetch(fetchResult);
  if (!parsed.ok) return { ok: false, reason: "dest_fetch", parent: null };
  if (parsed.missing) return { ok: true, reason: null, parent: null };
  if (!repoDir) return { ok: false, reason: "dest_fetch", parent: null };
  try {
    const sha = git(repoDir, ["rev-parse", "--verify", `${tipRef}^{commit}`]).trim();
    if (!SAFE_SHA.test(sha)) return { ok: false, reason: "dest_fetch", parent: null };
    return { ok: true, reason: null, parent: sha };
  } catch {
    return { ok: false, reason: "dest_fetch", parent: null };
  }
}

/** `publish <command_id>`, then a trailer per entry, so the commit on the dest
 *  names the ledger rows that authorized it. A value that is not a plain
 *  id is dropped rather than escaped. */
export function publishCommitMessage(command_id, trailers = null) {
  const subject = `publish ${command_id || ""}`.trim();
  const lines = Object.entries(trailers || {})
    .filter(([key, value]) => TRAILER_KEY.test(key) && value != null && TRAILER_VALUE.test(String(value)))
    .map(([key, value]) => `${key}: ${value}`);
  return lines.length ? `${subject}\n\n${lines.join("\n")}` : subject;
}

/** The mode an exported `rel` keeps on the dest, from the parent's tree read
 *  into `idx`: the file's own (100644 or 100755), 100644 for a new path, and
 *  null where the dest has a symlink or a submodule at `rel`, or anything but
 *  a directory at one of its parents. */
function destMode(repoDir, rel, idx) {
  const parts = rel.split("/");
  const parents = parts.slice(0, -1).map((_, i) => parts.slice(0, i + 1).join("/"));
  const out = git(repoDir, ["--literal-pathspecs", "ls-files", "--stage", "-z", "--", rel, ...parents], idx);
  let mode = "100644";
  for (const entry of out.split("\0")) {
    const tab = entry.indexOf("\t");
    if (tab < 0) continue;
    const path = entry.slice(tab + 1);
    if (parents.includes(path)) return null;
    if (path !== rel) continue;
    const own = entry.slice(0, entry.indexOf(" "));
    if (own !== "100644" && own !== "100755") return null;
    mode = own;
  }
  return mode;
}

/** Build the publish commit from freeze hashes + those bytes, via a private
 *  index. Does not `git add` the shared working tree. With a parent, the
 *  commit is the parent's tree with the exported paths written over it, so
 *  every other path on the dest stays as it was, and an exported path keeps
 *  its mode there. */
export function commitManifest(repoDir, { command_id, paths, parent = null, trailers = null } = {}) {
  const items = (paths || [])
    .map((p) => (typeof p === "string" ? { path: p, hash: null } : { path: p?.path, hash: p?.hash || null }))
    .filter((p) => p.path);
  if (!items.length) return { ok: false, reason: "no_paths", sha: null };
  const parentSha = parent ? String(parent).trim() : "";
  if (parentSha && !SAFE_SHA.test(parentSha)) {
    return { ok: false, reason: "bad_parent", sha: null };
  }
  if (parentSha) {
    try {
      git(repoDir, ["cat-file", "-e", `${parentSha}^{commit}`]);
    } catch {
      return { ok: false, reason: "bad_parent", sha: null };
    }
  }
  const indexFile = join(tmpdir(), `gas-publish-index-${randomUUID()}`);
  const idx = { extraEnv: { GIT_INDEX_FILE: indexFile } };
  try {
    if (parentSha) git(repoDir, ["read-tree", `${parentSha}^{tree}`], idx);
    for (const item of items) {
      const named = relExportPath(repoDir, item.path);
      if (!named.ok) return { ok: false, reason: named.reason || "not_nameable", sha: null };
      let bytes;
      try {
        bytes = readFileNoFollow(named.abs);
      } catch {
        return { ok: false, reason: "missing_frozen", sha: null };
      }
      const got = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
      if (item.hash && got !== item.hash) {
        return { ok: false, reason: "hash_mismatch", sha: null };
      }
      let blob;
      try {
        blob = git(repoDir, ["hash-object", "-w", "--stdin"], { input: bytes }).trim();
      } catch {
        return { ok: false, reason: "commit_failed", sha: null };
      }
      if (!SAFE_SHA.test(blob)) return { ok: false, reason: "commit_failed", sha: null };
      const mode = parentSha ? destMode(repoDir, named.rel, idx) : "100644";
      if (!mode) return { ok: false, reason: "dest_not_file", sha: null };
      git(repoDir, ["update-index", "--add", "--cacheinfo", `${mode},${blob},${named.rel}`], idx);
    }
    const tree = git(repoDir, ["write-tree"], idx).trim();
    const msg = publishCommitMessage(command_id, trailers);
    const args = parentSha
      ? ["commit-tree", tree, "-p", parentSha, "-m", msg]
      : ["commit-tree", tree, "-m", msg];
    const sha = git(repoDir, args).trim();
    if (!SAFE_SHA.test(sha)) return { ok: false, reason: "no_sha", sha: null };
    git(repoDir, ["update-ref", "HEAD", sha]);
    return { ok: true, reason: null, sha };
  } catch {
    return { ok: false, reason: "commit_failed", sha: null };
  } finally {
    try {
      unlinkSync(indexFile);
    } catch {
      /* temp index */
    }
  }
}

/** Fetch catalog dest, parent that tip, commit freeze tree. No grant, no push.
 *  A missing dest with a `base` (pushDestFor) is parented on the base's tip,
 *  which must exist; the precondition stays "dest must not exist". */
export async function buildPublishCommit({
  repoDir,
  dest,
  command_id,
  paths,
  fetchDest,
  trailers = null,
} = {}) {
  if (!repoDir || !dest?.ok || typeof fetchDest !== "function") {
    return { ok: false, reason: "dest_fetch", sha: null, parent: null, precondition: null };
  }
  ensurePublishRepo(repoDir);
  const tipRef = destTipRef(command_id);
  const fetched = await fetchDest({
    cwd: repoDir,
    remote: gitRemoteForCatalogRepo(dest.repo),
    ref: dest.ref,
    tipRef,
  });
  const parented = destParentAfterFetch(repoDir, fetched, { tipRef });
  if (!parented.ok) {
    return { ok: false, reason: "dest_fetch", sha: null, parent: null, precondition: null };
  }
  const precondition = expectedOldFromParent(parented.parent);
  let parent = parented.parent;
  if (parent === null && dest.base && dest.base !== dest.ref) {
    const baseTipRef = `${tipRef}-base`;
    const fetchedBase = await fetchDest({
      cwd: repoDir,
      remote: gitRemoteForCatalogRepo(dest.repo),
      ref: dest.base,
      tipRef: baseTipRef,
    });
    const based = destParentAfterFetch(repoDir, fetchedBase, { tipRef: baseTipRef });
    if (!based.ok || based.parent === null) {
      return { ok: false, reason: "dest_fetch", sha: null, parent: null, precondition: null };
    }
    parent = based.parent;
  }
  const built = commitManifest(repoDir, {
    command_id,
    paths,
    parent,
    trailers,
  });
  if (!built.ok) {
    return {
      ok: false,
      reason: built.reason,
      sha: null,
      parent,
      expected_old: precondition,
      precondition,
    };
  }
  return {
    ok: true,
    reason: null,
    sha: built.sha,
    parent,
    expected_old: precondition,
    precondition,
  };
}

function upToDateResult() {
  return {
    code: 0,
    stdout: "Everything up-to-date\n",
    stderr: "",
    stdoutRaw: "Everything up-to-date\n",
    stderrRaw: "",
    timedOut: false,
    durationMs: 0,
  };
}

/** Verify recorded grant, CAS-push that SHA, spend the slot. Does not mint a grant. */
export async function pushGrantedSha({
  grant,
  publishLease,
  dest,
  builtSha,
  lease,
  audience,
  request_id,
  env,
  repoDir,
  egressForward,
  consumeGrant,
  issueTicket,
  testSeam = false,
} = {}) {
  if (!grantMatches(grant, { publishLease, dest }) || grant.commit_sha !== builtSha) {
    return { ok: false, reason: "grant_mismatch", result: null };
  }
  if (typeof consumeGrant !== "function") {
    return { ok: false, reason: "grant_mismatch", result: null };
  }
  // Spent slot: replay is a Git no-op only if apply landed. Stale dest and
  // remote reject did not land; do not report up-to-date. Missing receipt fail-closed.
  if (grant.consumed_at) {
    const status = grant.apply_receipt?.status;
    if (status === APPLY_STATUS.applied) {
      return { ok: true, reason: "replay", result: upToDateResult() };
    }
    if (status === APPLY_STATUS.stale) {
      return { ok: false, reason: "stale_dest", result: null };
    }
    if (status === APPLY_STATUS.rejected) {
      return { ok: false, reason: "dest_rejected", result: null };
    }
    return { ok: false, reason: "already_consumed", result: null };
  }
  if (grantExpired(grant)) {
    return { ok: false, reason: "grant_expired", result: null };
  }
  // Push only, held by the proxy to this grant's ref update.
  const issued = await resolveApplyTicket(grant.credential_handle, env, {
    issueTicket,
    testSeam: testSeam || Boolean(egressForward),
    scope: { purpose: "push", command_id: grant.command_id },
  });
  if (!issued.ok) {
    return { ok: false, reason: issued.reason || "no_proxy", result: null };
  }
  const proxyUrl = credentialProxyUrl(env) || undefined;
  const ticketSock = credentialTicketSock(env) || undefined;
  const injected = await injectEgress({
    lease,
    audience,
    request_id,
    approvalSatisfied: grant.approval === "approved",
    unwrap: () => issued.ticket,
    forward: (ticket) =>
      (egressForward || githubPushForward)(ticket, {
        cwd: repoDir,
        remote: gitRemoteForCatalogRepo(grant.repo),
        ref: grant.ref,
        sha: grant.commit_sha,
        expected_old: grant.precondition,
        proxyUrl,
        ticketSock,
      }),
  });
  if (!injected.ok) {
    return { ok: false, reason: injected.reason || "push_failed", result: null };
  }
  const result = injected.result;
  const verdict = interpretPushPorcelain(result, grant.ref);
  // Applied, stale, and rejected spend the slot: this object cannot land on
  // the reviewed tip. Network/auth failure leaves the row reusable.
  const status = verdict.ok
    ? APPLY_STATUS.applied
    : verdict.stale
      ? APPLY_STATUS.stale
      : verdict.rejected
        ? APPLY_STATUS.rejected
        : null;
  if (status) {
    const spent = consumeGrant(grant.command_id, {
      status,
      summary: verdict.summary,
    });
    if (
      verdict.ok &&
      spent?.ok === false &&
      spent?.reason !== "already_consumed" &&
      spent?.reason !== "replay"
    ) {
      return { ok: false, reason: spent?.reason || "consume_failed", result };
    }
  }
  if (!verdict.ok) {
    const reason = verdict.stale
      ? "stale_dest"
      : verdict.rejected
        ? "dest_rejected"
        : "push_failed";
    return { ok: false, reason, result };
  }
  return { ok: true, reason: null, result };
}

export { ENVELOPE_CODE, WRITE_ENVELOPES, SAFE_SHA };
