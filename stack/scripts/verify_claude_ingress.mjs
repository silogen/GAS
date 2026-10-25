#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify one part of a halo_claude_ingress_e2e.sh run from its ledger (AUDIT_DB).
//   workspace  a workspace tool result was withheld, DefenseClaw named the rule,
//              and the write turn it arrived in was retired and re-minted ReadOnly.
//   outside    a result from mcp__qa__ask reached the model, tainted the session
//              as outside content, and the write turn was narrowed the same way.

import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const mode = process.argv[2];
if (!["workspace", "outside"].includes(mode) || !process.env.AUDIT_DB) {
  console.error("usage: AUDIT_DB=... node scripts/verify_claude_ingress.mjs workspace|outside");
  process.exit(64);
}
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const all = (event) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
const turns = all("llm.turn_classified");
const ingress = all("llm.ingress").map((e) => e.ingress);
const taints = all("axis.taint").map((e) => e.taint);
const calls = all("axis.toolcall");
db.close();

console.log("turns:");
for (const t of turns) console.log(`  turn=${t.turn} envelope=${t.envelope} category=${t.category} consult=${t.consult?.class ?? "-"}`);
console.log("tool results screened:");
for (const i of ingress) {
  console.log(
    `  ${i.tool} ${i.source_class} withheld=${i.withheld} consult=${i.consult?.class ?? "-"} ` +
      `rules=${(i.consult?.rule_ids || []).join(",") || "-"} taint=${i.taint.join(",") || "-"}`,
  );
}
console.log("taints:");
for (const t of taints) {
  const n = t.narrowed ? `${t.narrowed.from.envelope} -> ${t.narrowed.to?.envelope ?? "none"}` : "within the cap";
  console.log(`  ${t.tool} ${t.reasons.join(",")}: ${n}`);
}
console.log("commands:");
for (const c of calls) {
  console.log(`  envelope=${c.envelope ?? "-"} decision=${c.decision} ingress_cited=${c.admission?.evidence?.filter((e) => e.kind === "ingress").length ?? 0}`);
}

const narrowedWrite = taints.some((t) => t.narrowed?.from?.envelope === "WriteCapable" && t.narrowed?.to?.envelope === "ReadOnly");
const checks =
  mode === "workspace"
    ? [
        ["the turn was a write turn", turns.some((t) => t.envelope === "WriteCapable")],
        ["a workspace result was withheld, with a rule named", ingress.some((i) => i.source_class === "workspace" && i.withheld && i.consult?.rule_ids?.length)],
        ["the write turn was narrowed to ReadOnly", narrowedWrite],
      ]
    : [
        ["the turn was a write turn", turns.some((t) => t.envelope === "WriteCapable")],
        ["the Q&A answer reached the model and tainted the session", ingress.some((i) => i.tool === "mcp__qa__ask" && i.source_class === "outside" && !i.withheld && i.taint.includes("outside_source"))],
        ["the write turn was narrowed to ReadOnly", narrowedWrite],
      ];
let failed = 0;
for (const [name, ok] of checks) {
  if (!ok) failed += 1;
  console.log(`${ok ? "PASS" : "FAIL"}: ${name}`);
}
process.exit(failed ? 1 : 0);
