// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Broker-authorized publish. The agent proposes workspace-relative paths.
// M1 does not cover this: freeze is the one extension — the gateway may read a
// writer lease from outside the cone when an admitted export names the files.
// That is not a share and has no recipient lease (no cone check).
// Intent is recorded before copy. Copy-at-freeze hashes the writer's bytes;
// later push re-hashes the gateway copy against that manifest (substitution,
// not a re-read of the live workspace). PublishGrant then binds writer +
// Publish leases, dest, approval, manifest, and commit SHA. Push only that SHA.
// Dest is catalog/operator, not argv. AXIS_APPROVER is not grant approval
// (GATEWAY_APPROVER / grant.approval). Host inject still unwraps the PAT in
// the gateway process — Q3, interim; deskside target is helper + microVM.

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, posix, relative, resolve, sep } from "node:path";

import { ENVELOPE } from "./envelope_policy.js";
import { ENVELOPE_CODE, resolveInWorkspace } from "./state_namespace.js";

const SAFE_DEST = /^[A-Za-z0-9._/@:+~-]+$/;
const SAFE_SHA = /^[0-9a-f]{40,64}$/;
const WRITE_ENVELOPES = new Set([ENVELOPE.ExecuteLocal, ENVELOPE.WriteCapable]);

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
    SAFE_SHA.test(String(grant.commit_sha || ""))
  );
}

export function parseWorkspaceExport(command) {
  if (typeof command !== "string") return null;
  const m = command.match(/^\s*export\s+(\S+(?:\s+\S+)*)\s*$/);
  if (!m) return null;
  const parts = m[1].split(/\s+/).filter(Boolean);
  if (parts.length === 0) return null;
  if (parts.some((p) => p.includes("=") || p.startsWith("-"))) return null;
  return { paths: parts };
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
  return `sha256:${createHash("sha256").update(readFileSync(abs)).digest("hex")}`;
}

function git(repo, args) {
  return execFileSync("git", ["-C", repo, "-c", "commit.gpgsign=false", ...args], {
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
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

/** Nameable writer files. No copy yet. */
export function nameExportPaths({ workspace, paths }) {
  const named = [];
  for (const raw of paths || []) {
    const n = relExportPath(workspace, raw);
    if (!n.ok) return { ok: false, reason: n.reason, named };
    let st;
    try {
      st = statSync(n.abs);
    } catch {
      return { ok: false, reason: "missing_path", named };
    }
    if (!st.isFile()) return { ok: false, reason: "not_a_file", named };
    named.push({ path: n.rel, abs: n.abs });
  }
  if (!named.length) return { ok: false, reason: "no_paths", named };
  return { ok: true, reason: null, named };
}

/** Copy-at-freeze: hash writer bytes, copy, confirm dest matches. No git commit. */
export function copyExportPaths({ workspace, paths, repoDir }) {
  const named = nameExportPaths({ workspace, paths });
  if (!named.ok) return { ok: false, reason: named.reason, copied: [] };
  const copied = [];
  for (const n of named.named) {
    const hash = hashFile(n.abs);
    const dest = join(repoDir, n.path.split(posix.sep).join(sep));
    mkdirSync(dirname(dest), { recursive: true });
    copyFileSync(n.abs, dest);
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

/** Build the publish commit from frozen copies. Returns the SHA the grant stores. */
export function commitManifest(repoDir, { command_id, paths } = {}) {
  const list = (paths || []).map((p) => (typeof p === "string" ? p : p.path)).filter(Boolean);
  if (!list.length) return { ok: false, reason: "no_paths", sha: null };
  try {
    git(repoDir, ["rm", "-r", "--cached", "-f", "--ignore-unmatch", "."]);
  } catch {
    /* empty tree */
  }
  git(repoDir, ["add", "--", ...list]);
  try {
    git(repoDir, ["commit", "-m", `publish ${command_id || ""}`.trim()]);
  } catch (e) {
    const msg = String(e?.stderr || e?.message || e);
    if (!/nothing to commit/i.test(msg)) return { ok: false, reason: "commit_failed", sha: null };
  }
  const sha = git(repoDir, ["rev-parse", "HEAD"]).trim();
  if (!SAFE_SHA.test(sha)) return { ok: false, reason: "no_sha", sha: null };
  return { ok: true, reason: null, sha };
}

export { ENVELOPE_CODE, WRITE_ENVELOPES, SAFE_SHA };
