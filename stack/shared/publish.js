// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Broker-authorized publish. The agent proposes workspace-relative paths.
// M1 does not cover this: freeze is the one extension — the gateway may read a
// writer lease from outside the cone when an admitted export names the files.
// That is not a share and has no recipient lease (no cone check).
// Intent is recorded before copy. Copy-at-freeze hashes the writer's bytes;
// later push re-hashes the gateway copy against that manifest (substitution,
// not a re-read of the live workspace). Git push is EffectGrant adapter one:
// freeze → manifest, dest tip → precondition, commit-tree → commit_sha
// (verification-grade, re-derivable), apply CAS-pushes with
// --force-with-lease=<ref>:<precondition> (explicit expect). Approval is
// permission to move (dest, precondition) → commit_sha. A missing dest ref
// stays an orphan; precondition is zeros (ref must not exist).
// Fetch/auth/unreachable fail closed: no grant, no push.
// Slot consumption is separate: spend the grant row so this object cannot
// fire a different effect. A spent grant is a no-op only when apply landed
// (apply_receipt.status=applied). Stale dest spends the slot and does not
// land; replay of that row is not "Everything up-to-date".
// (GATEWAY_APPROVER / grant.approval). apply presents a handle and a
// synthetic ticket; the standing PAT is not in this process. Q3 isolation
// (unreachable stamper credential) is not this hop.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, posix, relative, resolve, sep } from "node:path";

import { interpretDestFetch, githubPushForward, injectEgress } from "./egress_inject.js";
import { APPLY_STATUS, EFFECT_TYPE, GITHUB_CREDENTIAL_HANDLE, grantExpired } from "./effect_grant.js";
import { credentialProxyUrl, resolveApplyTicket } from "./credential_proxy.js";
import { ENVELOPE } from "./envelope_policy.js";
import { ENVELOPE_CODE, resolveInWorkspace } from "./state_namespace.js";

const SAFE_DEST = /^[A-Za-z0-9._/@:+~-]+$/;
const SAFE_SHA = /^[0-9a-f]{40,64}$/;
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

/** Catalog/operator dest. Empty field → fail closed. */
export function publishDestFrom(lease, env = process.env) {
  const item = githubEgressItem(lease?.egress);
  const repo = String(env.GATEWAY_PUBLISH_REPO || item?.repo || "").trim();
  const remote = String(env.GATEWAY_PUBLISH_REMOTE || item?.remote || "").trim();
  const ref = String(env.GATEWAY_PUBLISH_REF || item?.ref || "").trim();
  if (!repo || !remote || !ref) {
    return { ok: false, reason: "no_dest", repo: "", remote: "", ref: "" };
  }
  if (!SAFE_DEST.test(remote) || !SAFE_DEST.test(ref) || remote.startsWith("-") || ref.startsWith("-")) {
    return { ok: false, reason: "bad_dest", repo: "", remote: "", ref: "" };
  }
  return { ok: true, reason: null, repo, remote, ref };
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
  return { ok: true, reason: null, abs: named.path, rel: posixRel };
}

export function hashFile(abs) {
  return `sha256:${createHash("sha256").update(readFileNoFollow(abs)).digest("hex")}`;
}

function gitProcessEnv() {
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: "gas-publish",
    GIT_AUTHOR_EMAIL: "gas-publish@local",
    GIT_COMMITTER_NAME: "gas-publish",
    GIT_COMMITTER_EMAIL: "gas-publish@local",
  };
  delete env.GITHUB_PAT;
  delete env.EGRESS_GITHUB_TOKEN;
  delete env.GITHUB_TOKEN;
  delete env.GH_TOKEN;
  delete env.EGRESS_ASKPASS_TOKEN;
  return env;
}

function git(repo, args) {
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
      stdio: ["ignore", "pipe", "pipe"],
      env: gitProcessEnv(),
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
    if (!n.ok) return { ok: false, reason: n.reason, named };
    if (skippedCoversPath(n.rel, skipped)) {
      return { ok: false, reason: "export_symlink", named };
    }
    if (pathHasSymlinkComponent(workspace, n.abs)) {
      return { ok: false, reason: "export_symlink", named };
    }
    let st;
    try {
      st = lstatSync(n.abs);
    } catch {
      return { ok: false, reason: "missing_path", named };
    }
    if (st.isSymbolicLink()) return { ok: false, reason: "export_symlink", named };
    if (!st.isFile()) return { ok: false, reason: "not_a_file", named };
    named.push({ path: n.rel, abs: n.abs });
  }
  if (!named.length) return { ok: false, reason: "no_paths", named };
  return { ok: true, reason: null, named };
}

/** Copy-at-freeze: hash writer bytes, copy, confirm dest matches. No git commit. */
export function copyExportPaths({ workspace, paths, repoDir, skipped = [] }) {
  const named = nameExportPaths({ workspace, paths, skipped });
  if (!named.ok) return { ok: false, reason: named.reason, copied: [] };
  const copied = [];
  for (const n of named.named) {
    const bytes = readFileNoFollow(n.abs);
    const hash = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
    const dest = join(repoDir, n.path.split(posix.sep).join(sep));
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, bytes);
    if (hashFile(dest) !== hash) return { ok: false, reason: "copy_mismatch", copied };
    copied.push({ path: n.path, hash });
  }
  return { ok: true, reason: null, copied };
}

export function verifyFrozenManifest(repoDir, manifest) {
  // Gateway copy vs freeze hashes (what was taken). Does not re-read the writer.
  if (!repoDir || !Array.isArray(manifest) || manifest.length === 0) {
    return { ok: false, reason: "no_manifest" };
  }
  for (const item of manifest) {
    const rel = String(item?.path || "");
    const want = String(item?.hash || "");
    if (!rel || !want) return { ok: false, reason: "bad_manifest" };
    const abs = join(repoDir, rel.split(posix.sep).join(sep));
    let got;
    try {
      got = hashFile(abs);
    } catch {
      return { ok: false, reason: "missing_frozen" };
    }
    if (got !== want) return { ok: false, reason: "hash_mismatch" };
  }
  return { ok: true, reason: null };
}

const DEST_TIP_REF = "refs/gas-dest/tip";

/**
 * Grant dest only. Missing remote ref → orphan (parent null).
 * Auth / unreachable dest → fail closed. Does not read argv.
 */
export function destParentAfterFetch(repoDir, fetchResult) {
  const parsed = interpretDestFetch(fetchResult);
  if (!parsed.ok) return { ok: false, reason: "dest_fetch", parent: null };
  if (parsed.missing) return { ok: true, reason: null, parent: null };
  if (!repoDir) return { ok: false, reason: "dest_fetch", parent: null };
  try {
    const sha = git(repoDir, ["rev-parse", "--verify", `${DEST_TIP_REF}^{commit}`]).trim();
    if (!SAFE_SHA.test(sha)) return { ok: false, reason: "dest_fetch", parent: null };
    return { ok: true, reason: null, parent: sha };
  } catch {
    return { ok: false, reason: "dest_fetch", parent: null };
  }
}

/** Build the publish commit from frozen copies. Returns the SHA the grant stores.
 *  `parent` is dest tip only. Index/tree are freeze paths, never dest contents. */
export function commitManifest(repoDir, { command_id, paths, parent = null } = {}) {
  const list = (paths || []).map((p) => (typeof p === "string" ? p : p.path)).filter(Boolean);
  if (!list.length) return { ok: false, reason: "no_paths", sha: null };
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
  try {
    git(repoDir, ["rm", "-r", "--cached", "-f", "--ignore-unmatch", "."]);
  } catch {
    /* empty tree */
  }
  git(repoDir, ["add", "--", ...list]);
  let tree;
  try {
    tree = git(repoDir, ["write-tree"]).trim();
  } catch {
    return { ok: false, reason: "commit_failed", sha: null };
  }
  const msg = `publish ${command_id || ""}`.trim();
  const args = parentSha
    ? ["commit-tree", tree, "-p", parentSha, "-m", msg]
    : ["commit-tree", tree, "-m", msg];
  let sha;
  try {
    sha = git(repoDir, args).trim();
  } catch {
    return { ok: false, reason: "commit_failed", sha: null };
  }
  if (!SAFE_SHA.test(sha)) return { ok: false, reason: "no_sha", sha: null };
  try {
    git(repoDir, ["update-ref", "HEAD", sha]);
  } catch {
    return { ok: false, reason: "commit_failed", sha: null };
  }
  return { ok: true, reason: null, sha };
}

/** Fetch catalog dest, parent that tip, commit freeze tree. No grant, no push. */
export async function buildPublishCommit({
  repoDir,
  dest,
  command_id,
  paths,
  fetchDest,
} = {}) {
  if (!repoDir || !dest?.ok || typeof fetchDest !== "function") {
    return { ok: false, reason: "dest_fetch", sha: null, parent: null, precondition: null };
  }
  ensurePublishRepo(repoDir, { repoUrl: dest.repo, remote: dest.remote });
  const fetched = await fetchDest({
    cwd: repoDir,
    remote: dest.remote,
    ref: dest.ref,
  });
  const parented = destParentAfterFetch(repoDir, fetched);
  if (!parented.ok) {
    return { ok: false, reason: "dest_fetch", sha: null, parent: null, precondition: null };
  }
  const built = commitManifest(repoDir, {
    command_id,
    paths,
    parent: parented.parent,
  });
  if (!built.ok) {
    return {
      ok: false,
      reason: built.reason,
      sha: null,
      parent: parented.parent,
      expected_old: expectedOldFromParent(parented.parent),
      precondition: expectedOldFromParent(parented.parent),
    };
  }
  return {
    ok: true,
    reason: null,
    sha: built.sha,
    parent: parented.parent,
    expected_old: expectedOldFromParent(parented.parent),
    precondition: expectedOldFromParent(parented.parent),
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

function pushText(result) {
  return `${result?.stderr || ""}\n${result?.stdout || ""}`;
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
  // Spent slot: replay is a Git no-op only if apply landed. A stale spend
  // did not move dest; do not report up-to-date. Missing receipt fail-closed.
  if (grant.consumed_at) {
    const status = grant.apply_receipt?.status;
    if (status === APPLY_STATUS.applied) {
      return { ok: true, reason: "replay", result: upToDateResult() };
    }
    if (status === APPLY_STATUS.stale) {
      return { ok: false, reason: "stale_dest", result: null };
    }
    return { ok: false, reason: "already_consumed", result: null };
  }
  if (grantExpired(grant)) {
    return { ok: false, reason: "grant_expired", result: null };
  }
  const issued = await resolveApplyTicket(grant.credential_handle, env, {
    issueTicket,
    testSeam: testSeam || Boolean(egressForward),
  });
  if (!issued.ok) {
    return { ok: false, reason: issued.reason || "no_proxy", result: null };
  }
  const proxyUrl = credentialProxyUrl(env) || undefined;
  const injected = await injectEgress({
    lease,
    audience,
    request_id,
    approvalSatisfied: grant.approval === "approved",
    unwrap: () => issued.ticket,
    forward: (ticket) =>
      (egressForward || githubPushForward)(ticket, {
        cwd: repoDir,
        remote: grant.remote,
        ref: grant.ref,
        sha: grant.commit_sha,
        expected_old: grant.precondition,
        proxyUrl,
      }),
  });
  if (!injected.ok) {
    return { ok: false, reason: injected.reason || "push_failed", result: null };
  }
  const result = injected.result;
  const code = result?.code ?? 1;
  const stale = /stale info/i.test(pushText(result));
  // Success and stale both spend the slot: dest moved means this object cannot
  // land on the reviewed tip. Network/auth failure leaves the row reusable.
  if (code === 0 || stale) {
    const spent = consumeGrant(grant.command_id, {
      status: stale ? APPLY_STATUS.stale : APPLY_STATUS.applied,
    });
    if (code === 0 && spent?.ok === false && spent?.reason !== "already_consumed") {
      return { ok: false, reason: spent?.reason || "consume_failed", result };
    }
  }
  if (code !== 0) {
    return { ok: false, reason: stale ? "stale_dest" : "push_failed", result };
  }
  return { ok: true, reason: null, result };
}

export { ENVELOPE_CODE, WRITE_ENVELOPES, SAFE_SHA };
