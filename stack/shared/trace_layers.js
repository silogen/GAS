// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Which layer of the record an event belongs to (TELEMETRY_CONTRACT.md §8.3):
//   work       what the agent did: sessions, turns, model requests, calls,
//              results, subagents, and the effects that landed
//   authority  what it was allowed to do and every change to that: approvals,
//              lease revocation and carrying, admission and lineage checks,
//              policy changes, taint, refused model calls and starts
//   ledger     the record's own integrity: checkpoints, witness, audits
//
// A row of one layer links only to rows of its own layer or of the work layer
// (an approval to the turn it was for, a revoke to the turn it ended), never
// work to authority, so the work rows alone are a whole graph and a copy
// may leave the other layers out (ledger_shipper.js `layers`).
// An event no rule names has no layer: a copy that leaves a layer out leaves
// it out too, so a new kind of row is never shipped by omission.

export const LAYERS = Object.freeze(["work", "authority", "ledger"]);

const EXACT = new Map([
  ["axis.session_start", "work"],
  ["axis.session_end", "work"],
  ["axis.toolcall", "work"],
  ["axis.toolcall.intent", "work"],
  ["axis.harness.intent", "work"],
  ["axis.harness.conversation", "work"],
  ["axis.service.intent", "work"],
  ["axis.workspace_seed", "work"],
  ["axis.plan", "work"],
  ["axis.registry_call", "work"],
  ["axis.gateway.layout", "work"],
  ["claude_code.pretooluse", "work"],
  ["axis.turn_end", "authority"],
  ["axis.turn_lease_kept", "authority"],
  ["axis.taint", "authority"],
  ["axis.catalog.admit", "authority"],
  ["axis.model_auth_denied", "authority"],
  ["axis.session_door", "authority"],
  ["axis.publish_grant", "authority"],
  ["axis.ticket.checked", "authority"],
  ["axis.receipt.redeemed", "authority"],
  ["axis.harness.redeemed", "authority"],
  ["axis.service.redeemed", "authority"],
  ["axis.terminal.attach", "authority"],
  ["axis.terminal.detach", "authority"],
  ["axis.desk_mcp", "authority"],
  ["broker.authority_manifest", "ledger"],
  ["broker.attestation.measured", "ledger"],
  ["broker.attestation.unattested", "ledger"],
]);

const PREFIX = [
  ["llm.", "work"],
  ["axis.outside_", "work"],
  ["axis.fetch", "work"],
  ["axis.search", "work"],
  ["axis.pull_request", "work"],
  ["axis.service_", "work"],
  ["axis.subagent.", "work"],
  ["axis.project_", "work"],
  ["axis.sandbox_", "work"],
  ["axis.staging.", "work"],
  ["axis.approval.", "authority"],
  ["axis.authority.", "authority"],
  ["axis.row.", "authority"],
  ["axis.lineage.", "authority"],
  ["axis.policy", "authority"],
  ["axis.ledger.", "ledger"],
];

/** The layer of an event name, or null when no rule names it. */
export function layerOf(event) {
  const name = String(event ?? "");
  if (EXACT.has(name)) return EXACT.get(name);
  for (const [prefix, layer] of PREFIX) if (name.startsWith(prefix)) return layer;
  return null;
}

/** The layers a comma-separated setting names; throws on any other word. */
export function parseLayers(value) {
  const words = String(value ?? "").split(",").map((w) => w.trim()).filter(Boolean);
  if (!words.length || words.includes("all")) return new Set(LAYERS);
  const bad = words.filter((w) => !LAYERS.includes(w));
  if (bad.length) throw new Error(`unknown layer ${bad.join(", ")}: name some of ${LAYERS.join(", ")}, or all`);
  return new Set(words);
}
