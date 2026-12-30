// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Whether the output of a call that ran under another row's lease than the
// turn's own may come back to the model. The conversation is the turn's, and
// every row of the turn acts on what it says: output that carries what the
// turn's own lease could not read would let one row pass it to another. It
// carries nothing more when that lease reads nothing the turn's lease cannot,
// apart from the paths its AXIS capabilities declare public, has no egress,
// keeps its network blocked, and works on the same project. Then it is shown,
// as any result is; else, or when either lease's policy cannot be read, the
// model gets exit and digests only (tool_plane/axis.js formatToolResult).

import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";

import { loadCapabilities } from "./axis_capabilities.js";
import { policyDir, selectPolicyForLease } from "./envelope_policy.js";

/** What an AXIS policy lets its sandbox read: { reads, deny, network }. A
 *  read-only workspace is read as `{workspace}`, as a writable one is. */
export function readScope(policy) {
  const fs = policy?.filesystem ?? {};
  const reads = new Set([...(fs.read_only ?? []), ...(fs.read_write ?? [])].map(String));
  if (fs.workspace_read_only === true) reads.add("{workspace}");
  return { reads, deny: new Set((fs.deny ?? []).map(String)), network: policy?.network?.mode ?? null };
}

const within = (path, dir) => path === dir || (dir.startsWith("/") && path.startsWith(`${dir.replace(/\/+$/, "")}/`));

/**
 * Pure. `turn`, `row`: readScope of the turn's lease and of the lease the call
 * ran under. `publicPaths`: the row's capability paths declared public.
 * { to_model: "shown", by: "read_scope" } or { to_model: "hidden", reason }.
 */
export function outputMayShow({ turn, row, publicPaths = [], egress = [], sameProject = true }) {
  if (egress.length) return { to_model: "hidden", reason: "egress" };
  if (row.network !== "block") return { to_model: "hidden", reason: "network" };
  if (!sameProject) return { to_model: "hidden", reason: "project" };
  for (const d of turn.deny) if (!row.deny.has(d)) return { to_model: "hidden", reason: "reads_more" };
  for (const p of row.reads) {
    if (publicPaths.some((dir) => within(p, dir))) continue;
    if (![...turn.reads].some((dir) => within(p, dir))) return { to_model: "hidden", reason: "reads_more" };
  }
  return { to_model: "shown", by: "read_scope" };
}

function leaseScope(lineage, env) {
  const sel = selectPolicyForLease(lineage, env);
  if (!sel.verified || !sel.policy) return null;
  return { scope: readScope(parseYaml(readFileSync(sel.policy, "utf8"))), axis: sel.axis ?? [] };
}

/**
 * The decision for a call bound to another row's lease: `turnLineage` before
 * the bind, `rowLineage` after it, and the catalog `project` of each row.
 * Fails closed: a policy that does not verify or parse hides the output.
 */
export function outputFlow({ turnLineage, rowLineage, turnProject = null, rowProject = null }, env = process.env) {
  try {
    const turn = leaseScope(turnLineage, env);
    const row = leaseScope(rowLineage, env);
    if (!turn || !row) return { to_model: "hidden", reason: "policy_unverified" };
    const caps = loadCapabilities(policyDir(env), env);
    const publicPaths = caps.ok
      ? row.axis.flatMap((name) => (caps.defs.get(name)?.public ? caps.defs.get(name).read_only : []))
      : [];
    return outputMayShow({
      turn: turn.scope,
      row: row.scope,
      publicPaths,
      egress: Array.isArray(rowLineage?.egress) ? rowLineage.egress : [],
      sameProject: (turnProject ?? "local") === (rowProject ?? "local"),
    });
  } catch {
    return { to_model: "hidden", reason: "policy_unverified" };
  }
}
