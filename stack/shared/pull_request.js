// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One pull request, opened on the catalog's github dest by the credential
// proxy once an approver approved exactly it. Base is the row's `ref`; head
// is a branch under the row's `refs` pattern, where a push may land, at the
// commit `head_sha`. The digest binds repo, base, head, head_sha, title and
// body: the approver approves it, the broker spends it once, and the proxy
// opens only the request it names, and only while the branch is at that commit.

import { createHash } from "node:crypto";
import { isPushRefsPattern, parseRepositoryId, pushRefsAllow } from "./catalog.js";

/** The github egress scope that lets a row's work open pull requests. */
export const PULL_REQUEST_SCOPE = "repo.pull_request";

export const PULL_REQUEST_LIMITS = Object.freeze({ title_chars: 256, body_chars: 16_000 });

const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const TITLE_CONTROL = /[\u0000-\u001f\u007f]/;
const HEAD_SHA = /^[0-9a-f]{40}$/;

/** A full commit id as GitHub names one: 40 lowercase hex. */
export function isHeadSha(value) {
  return typeof value === "string" && HEAD_SHA.test(value);
}

/** True when `item`, a github egress item, grants opening pull requests. */
export function grantsPullRequests(item) {
  return item?.audience === "github" && Array.isArray(item.scopes) && item.scopes.includes(PULL_REQUEST_SCOPE);
}

/** True when a row of `catalog` grants opening pull requests. */
export function catalogGrantsPullRequests(catalog) {
  return (catalog?.rows ?? []).some((row) => (row.egress ?? []).some(grantsPullRequests));
}

/** Where a pull request may go, from the github item a lease holds: the
 *  named repo and id, base its `ref`, heads under its `refs`. */
export function pullRequestDest(item) {
  if (!grantsPullRequests(item)) return { ok: false, reason: "no_pull_request_scope" };
  const repo = String(item.repo || "").trim();
  const base = String(item.ref || "").trim();
  const repository_id = parseRepositoryId(item.repository_id);
  if (!repo || !base || !String(item.remote || "").trim() || repository_id == null) return { ok: false, reason: "dest_not_named" };
  if (!isPushRefsPattern(item.refs)) return { ok: false, reason: "no_head_pattern" };
  return { ok: true, reason: null, repo, base, refs: item.refs, repository_id };
}

/** Why a pull request from `head` into `base` does not fit `dest`, or null:
 *  what a row decides before any commit. */
export function pullRequestBranchRefusal(dest, { head, base } = {}) {
  if (!dest?.ok) return dest?.reason || "no_pull_request_scope";
  if (base !== dest.base) return "base_not_allowed";
  if (head === dest.base || !pushRefsAllow(dest.refs, head)) return "head_not_allowed";
  return null;
}

/** Why `ask` ({head, head_sha, base, title, body}) does not fit `dest`, or null. */
export function pullRequestRefusal(dest, ask) {
  const branch = pullRequestBranchRefusal(dest, ask);
  if (branch) return branch;
  if (!isHeadSha(ask.head_sha)) return "bad_head_sha";
  return pullRequestTextRefusal(ask);
}

/** Why a title or body may not be sent, or null: a title is one line. */
export function pullRequestTextRefusal({ title, body }) {
  if (typeof title !== "string" || !title.trim() || title.length > PULL_REQUEST_LIMITS.title_chars || TITLE_CONTROL.test(title)) return "bad_title";
  if (body != null && typeof body !== "string") return "bad_body";
  if (String(body ?? "").length > PULL_REQUEST_LIMITS.body_chars || CONTROL.test(String(body ?? ""))) return "bad_body";
  return null;
}

/** `sha256:` of the canonical JSON of what the pull request will say. */
export function pullRequestDigest({ repo, base, head, head_sha, title, body }) {
  const canonical = JSON.stringify([String(repo), String(base), String(head), String(head_sha), String(title), String(body ?? "")]);
  return `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
}

const DIGEST = /^sha256:[0-9a-f]{64}$/;

export function isPullRequestDigest(value) {
  return typeof value === "string" && DIGEST.test(value);
}
