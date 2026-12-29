// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// open_pull_request: the agent asks for one pull request on the catalog's
// github dest, from a branch it pushed under the row's `refs` into the row's
// `ref`, at the commit it names. Every one is held for the approver, shown
// whole: repo, base, head, head commit, title and body under their digest.
// Once approved and recorded with the broker, the credential proxy opens it
// (shared/credential_proxy.js, /pull-request), after the broker says that
// record approved exactly it and while the branch is still at that commit.
// The gateway never holds a GitHub token.

import { randomUUID } from "node:crypto";

import { pullRequestDest, pullRequestDigest, pullRequestRefusal, catalogGrantsPullRequests } from "../shared/pull_request.js";

export const OPEN_PULL_REQUEST_TOOL = "open_pull_request";

const REFUSALS = {
  no_grant: "this turn holds no catalog row that may open pull requests; ask for it in a turn that may publish",
  not_write_capable: "opening a pull request needs a WriteCapable lease",
  no_pull_request_scope: "the row this turn holds does not grant pull requests",
  dest_not_named: "the row does not name its repository yet (the installer pins it with --publish-repo)",
  no_head_pattern: "the row names no branches a pull request may come from (refs: agent/*)",
  base_not_allowed: "a pull request goes only into the branch the row names",
  head_not_allowed: "a pull request comes only from a branch under the row's refs pattern, such as agent/fix-42",
  bad_head_sha: "head_sha, when given, must be the full commit id GAS pushed, as its push result names it (40 lowercase hex); omit it to take the last push",
  not_pushed: "GAS has not pushed that branch in this session, or its last push there did not land; push it first",
  bad_title: "the title must be one line, at most 256 characters",
  bad_body: "the body is too long or holds control characters",
  no_approver: "a pull request needs the approver, and there is none",
  not_approved: "the approver did not approve the pull request",
  lease_changed: "the lease it was asked under ended or changed while it waited",
  no_proxy: "the credential proxy is not configured, so nothing can open it",
  name_a_row: "more than one row of this turn may open pull requests and none is the least privileged; name one with authority",
  unknown_row: "authority names no row of this catalog",
  ambiguous_row: "authority reads as a role_id and is another row's label; give the role_id as a number, or the label of the row you mean",
  row_not_held: "this turn holds no lease for that row that grants pull requests",
};

const FAILURES = {
  head_moved: "the branch on GitHub is not at the approved commit (push it first, or ask again with its new commit)",
  head_moved_after_open: "the branch moved while GitHub opened it, so GAS closed it again",
  github_app_permission: "the GitHub App installation is missing a permission",
};

function sameGrant(asked, now) {
  return Boolean(now) && now.lease_id === asked.lease_id && JSON.stringify(now.item) === JSON.stringify(asked.item);
}

/**
 * @param {{ catalog?: object|null, approver?: object|null,
 *   grantOf?: (asked: { authority?: number|string, head?: string, base?: string }) =>
 *     ({ lease_id: string, item: object, envelope: string, egress: object[], label: string|null, approver_rule: string|null, row_envelope?: string|null, route?: object }
 *       |{ refused: string }|null),
 *   approvalContext?: () => object, emit?: (record: object, phase?: "intent"|"result") => void,
 *   onApproval?: (kind: "pending"|"decided", approval: object) => void,
 *   open?: ((ask: object) => Promise<object>)|null,
 *   lastPush?: (where: { repo: string, ref: string }) => string|null, log?: Function }} args
 *   grantOf returns the github item that grants pull requests on the lease
 *   of this turn a call acts on (the row it names, else the least
 *   privileged that holds one and takes `head` into `base`; the same for
 *   the same `asked` while the leases stand), with that lease's catalog row; open asks the
 *   credential proxy to open an approved pull request; lastPush names the
 *   commit this session's last push that landed on that branch put there,
 *   which a call without head_sha takes.
 */
export function createPullRequestTool({
  catalog = null,
  approver = null,
  grantOf = () => null,
  approvalContext = () => ({}),
  emit = () => {},
  onApproval = () => {},
  open = null,
  lastPush = () => null,
  log = () => {},
} = {}) {
  const offered = catalogGrantsPullRequests(catalog);

  function refuse(record, why) {
    emit({ ...record, decision: "refused", reason: why });
    return { isError: true, content: [{ type: "text", text: `[GAS did not open the pull request: ${REFUSALS[why] ?? why}. Nothing was sent.]` }] };
  }

  async function askApprover(record, grant, pr) {
    const approval = {
      approval_id: randomUUID(),
      kind: "pull_request",
      ...approvalContext(),
      held_lease_id: grant.lease_id,
      envelope: grant.envelope,
      category: grant.label,
      labels: [],
      egress: grant.egress,
      approver_rule: grant.approver_rule,
      row_envelope: grant.row_envelope ?? null,
      held_by: ["row"],
      requested_at: Date.now() / 1000,
    };
    onApproval("pending", { ...approval, pull_request: { repo: pr.repo, base: pr.base, head: pr.head, head_sha: pr.head_sha, digest: pr.digest } });
    log(`open_pull_request: approval ${approval.approval_id} requested (${pr.head}@${pr.head_sha.slice(0, 12)} -> ${pr.base})`);
    const d = await approver.request({ ...approval, pull_request: pr });
    onApproval("decided", {
      approval_id: approval.approval_id,
      kind: "pull_request",
      decision: d.decision,
      approver: d.approver ?? null,
      approver_role: d.approver_role ?? null,
      reason: d.reason ?? null,
      latency_ms: Math.round(((d.decided_at ?? Date.now() / 1000) - approval.requested_at) * 1000),
    });
    record.approval = { approval_id: approval.approval_id, decision: d.decision, approver: d.approver ?? null, approver_role: d.approver_role ?? null };
    return approval.approval_id;
  }

  async function call({ head, head_sha, base, title, body = "", authority }, { toolUseId = null } = {}) {
    const started = Date.now();
    const asked = { authority, head, base };
    const routed = grantOf(asked);
    const grant = routed?.refused ? null : routed;
    const record = {
      tool_use_id: toolUseId,
      lease_id: grant?.lease_id ?? null,
      ...(grant?.route ? { route: grant.route } : {}),
      head: typeof head === "string" ? head.slice(0, 200) : null,
      head_sha: typeof head_sha === "string" ? head_sha.slice(0, 64) : null,
      title_chars: typeof title === "string" ? title.length : 0,
      body_chars: typeof body === "string" ? body.length : 0,
    };
    if (routed?.refused) return refuse(record, routed.refused);
    if (!grant) return refuse(record, "no_grant");
    if (grant.envelope !== "WriteCapable") return refuse(record, "not_write_capable");
    const dest = pullRequestDest(grant.item);
    const ask = { head, head_sha, base: base ?? dest.base, title, body: body ?? "" };
    Object.assign(record, { repo: dest.repo ?? null, base: typeof ask.base === "string" ? ask.base.slice(0, 200) : null });
    const given = !(head_sha === undefined || head_sha === null || head_sha === "");
    if (!given) {
      ask.head_sha = (typeof head === "string" && dest.ok && lastPush({ repo: dest.repo, ref: head })) || null;
      record.head_sha = ask.head_sha;
    }
    record.head_sha_from = given ? "call" : "last_push";
    const why = pullRequestRefusal(dest, ask);
    if (why) return refuse(record, !given && why === "bad_head_sha" ? "not_pushed" : why);
    if (!approver) return refuse(record, "no_approver");
    if (!open) return refuse(record, "no_proxy");
    const pr = { repo: dest.repo, base: ask.base, head: ask.head, head_sha: ask.head_sha, title: ask.title, body: ask.body };
    pr.digest = pullRequestDigest(pr);
    record.digest = pr.digest;
    const approval_id = await askApprover(record, grant, pr);
    if (record.approval.decision !== "approved") return refuse(record, "not_approved");
    if (!sameGrant(grant, grantOf(asked))) return refuse(record, "lease_changed");
    emit({ ...record, decision: "approved" }, "intent");
    const out = await open({ approval_id, repo: pr.repo, base: pr.base, head: pr.head, head_sha: pr.head_sha, title: pr.title, body: pr.body });
    const latency_ms = Date.now() - started;
    if (!out?.ok) {
      const reason = out?.reason ?? "proxy_refused";
      emit({ ...record, decision: "failed", reason, status: out?.status ?? null, detail: out?.detail ?? null, latency_ms });
      const status = Number.isInteger(out?.status) && out.status ? `, GitHub answered ${out.status}` : "";
      const detail = FAILURES[reason] && typeof out?.detail === "string" && out.detail ? ` (${out.detail.slice(0, 200)})` : "";
      return {
        isError: true,
        content: [{ type: "text", text: `[GAS did not open the pull request: ${FAILURES[reason] ?? reason}${detail}${status}. A retry is a new request, approved on its own.]` }],
      };
    }
    emit({ ...record, decision: "opened", number: out.number, url: out.html_url, latency_ms });
    return { content: [{ type: "text", text: `Opened pull request #${out.number} on ${pr.repo}, ${pr.head} into ${pr.base}: ${out.html_url}` }] };
  }

  return { offered, call };
}
