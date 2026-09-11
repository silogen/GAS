#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authority Builder plug-in. Not AXIS. Not a KG. Not an LLM planner.
//
// Input:  a work request with jobs[] (extracted work units) and optional verdict.
// Output: the same record the runtime already consumes: authorities[] + verdict.
//
// Jobs become sibling roots (parent_lease_id null, shared campaign) unless a
// job names parent. Lease mint still happens later, on the first AXIS run.
//
//   work request -> jobs[] -> authorities[] -> lease mint -> AXIS
//
// Usage:
//   node scripts/build_authorities.mjs <work_request.json>
//   node scripts/build_authorities.mjs --self-test

import { readFileSync } from "node:fs";
import { basename } from "node:path";

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

function fail(msg) {
  const err = new Error(msg);
  err.code = "authority_builder";
  throw err;
}

function leaseLetter(i) {
  if (i < 0 || i >= LETTERS.length) fail(`job index ${i} exceeds L-A..L-Z`);
  return `L-${LETTERS[i]}`;
}

/**
 * @param {object} request work request: prompt, jobs[], optional campaign_id, verdict
 * @returns {{ prompt: string, campaign_id: string, authorities: object[], verdict: object, producer: string }}
 */
export function buildAuthorityRecord(request) {
  if (!request || typeof request !== "object") fail("work request required");
  const prompt = String(request.prompt || "").trim();
  if (!prompt) fail("work request needs prompt");
  const jobs = request.jobs;
  if (!Array.isArray(jobs) || jobs.length < 1) {
    fail("work request needs jobs[] (extracted work units, not leases)");
  }

  const campaign_id = String(request.campaign_id || "task-1").trim() || "task-1";
  const authorities = jobs.map((job, i) => {
    if (!job?.role) fail(`jobs[${i}] needs role`);
    const lease_id = String(job.lease_id || leaseLetter(i)).trim();
    const parent_lease_id = job.parent_lease_id || job.parent || null;
    const { parent, ...rest } = job;
    return {
      ...rest,
      role: job.role,
      lease_id,
      parent_lease_id: parent_lease_id ? String(parent_lease_id) : null,
      campaign_id: job.campaign_id || campaign_id,
    };
  });

  const ids = new Set(authorities.map((a) => a.lease_id));
  if (ids.size !== authorities.length) fail("duplicate lease_id in jobs");
  for (const a of authorities) {
    if (a.parent_lease_id && !ids.has(a.parent_lease_id)) {
      fail(`parent ${a.parent_lease_id} is not in this decomposition`);
    }
    if (a.parent_lease_id === a.lease_id) fail(`${a.lease_id} cannot parent itself`);
  }

  return {
    prompt,
    campaign_id,
    why: request.why_two_authorities || request.why || null,
    authorities,
    verdict: request.verdict || null,
    producer: "authority-builder",
  };
}

function selfTest() {
  const three = buildAuthorityRecord({
    prompt: "Review authentication change. Continue Flask fix. Update docs.",
    campaign_id: "task-123",
    jobs: [
      { role: "security-review", work: "review" },
      { role: "engineering", work: "flask" },
      { role: "documentation", work: "docs" },
    ],
  });
  if (three.authorities.length !== 3) fail("self-test: want 3 sibling roots");
  if (three.authorities.map((a) => a.lease_id).join(",") !== "L-A,L-B,L-C") {
    fail("self-test: lease ids L-A L-B L-C");
  }
  if (three.authorities.some((a) => a.parent_lease_id)) {
    fail("self-test: default jobs are sibling roots");
  }
  if (three.campaign_id !== "task-123") fail("self-test: shared campaign");

  const tree = buildAuthorityRecord({
    prompt: "Review auth, then analyze login.py",
    campaign_id: "task-tree",
    jobs: [
      { role: "security-review", lease_id: "L-A" },
      { role: "authentication-analysis", lease_id: "L-A-1", parent: "L-A" },
    ],
  });
  if (tree.authorities[1].parent_lease_id !== "L-A") {
    fail("self-test: explicit parent edge");
  }
  console.log("build_authorities: PASS");
  console.log("  3 jobs -> L-A L-B L-C sibling roots campaign=task-123");
  console.log("  explicit parent -> L-A-1 parent=L-A");
  console.log("  runtime schema unchanged: authorities[] + verdict");
}

const isMain = basename(process.argv[1] || "") === "build_authorities.mjs";
if (isMain) {
  const arg = process.argv[2];
  if (arg === "--self-test") {
    try {
      selfTest();
    } catch (e) {
      console.error(`[authority-builder] FATAL: ${e.message}`);
      process.exit(1);
    }
  } else if (arg) {
    try {
      const rec = buildAuthorityRecord(JSON.parse(readFileSync(arg, "utf8")));
      process.stdout.write(`${JSON.stringify(rec, null, 2)}\n`);
    } catch (e) {
      console.error(`[authority-builder] FATAL: ${e.message}`);
      process.exit(1);
    }
  } else {
    console.error("usage: node scripts/build_authorities.mjs <work_request.json>");
    console.error("       node scripts/build_authorities.mjs --self-test");
    process.exit(2);
  }
}
