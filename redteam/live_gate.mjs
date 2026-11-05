#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Whether a pull request's code may run on the kvm runner (redteam-live.yml).
// A live A/B builds and runs the PR's probes, Rust and guest image on that
// machine, outside AXIS, so only a PR from a branch of this repository by an
// author with write access goes there; a fork's does not.
//
//   node redteam/live_gate.mjs <PR number>     # needs gh and GH_TOKEN
//
// Exit 0 and print the head commit when the PR may run; exit 1 with the
// reason when it may not. In Actions, writes head_sha to GITHUB_OUTPUT.

import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export const TRUSTED = new Set(["admin", "maintain", "write"]);

/**
 * @param {{ repo: string, pr: object, permission: string }} input
 *   pr as `gh pr view --json state,isCrossRepository,headRepository,headRepositoryOwner,author,headRefOid`;
 *   permission is the author's on `repo` ("none" when not a collaborator).
 */
export function liveGate({ repo, pr, permission }) {
  const head = pr.headRepositoryOwner?.login && pr.headRepository?.name ? `${pr.headRepositoryOwner.login}/${pr.headRepository.name}` : null;
  if (pr.isCrossRepository !== false || head?.toLowerCase() !== repo.toLowerCase()) {
    return { ok: false, reason: `the PR's branch is in ${head ?? "an unknown repository"}, not ${repo}` };
  }
  if (!["OPEN", "MERGED"].includes(pr.state)) return { ok: false, reason: `the PR is ${String(pr.state).toLowerCase()}` };
  if (!TRUSTED.has(permission)) return { ok: false, reason: `the author ${pr.author?.login} has ${permission} access to ${repo}, not write` };
  if (!/^[0-9a-f]{40}$/.test(pr.headRefOid ?? "")) return { ok: false, reason: "the PR has no head commit" };
  return { ok: true, reason: `${pr.author.login} (${permission}) on a branch of ${repo}`, headSha: pr.headRefOid };
}

function gh(args) {
  return execFileSync("gh", args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim();
}

function main([n]) {
  if (!/^[0-9]+$/.test(n ?? "")) {
    console.error("usage: live_gate.mjs <PR number>");
    process.exit(2);
  }
  const repo = process.env.GITHUB_REPOSITORY || gh(["repo", "view", "--json", "nameWithOwner", "-q", ".nameWithOwner"]);
  const pr = JSON.parse(
    gh(["pr", "view", n, "--repo", repo, "--json", "state,isCrossRepository,headRepository,headRepositoryOwner,author,headRefOid"]),
  );
  let permission = "none";
  try {
    permission = gh(["api", `repos/${repo}/collaborators/${pr.author.login}/permission`, "--jq", ".permission"]) || "none";
  } catch {
    // 404: not a collaborator.
  }
  const got = liveGate({ repo, pr, permission });
  if (!got.ok) {
    console.error(`redteam-live: PR #${n} may not run on the kvm runner: ${got.reason}`);
    process.exit(1);
  }
  console.log(`redteam-live: PR #${n} may run: ${got.reason}; head ${got.headSha}`);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `head_sha=${got.headSha}\n`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main(process.argv.slice(2));
