#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify one part of a halo_claude_ingress_e2e.sh run from its ledger (AUDIT_DB).
//   workspace  a workspace tool result read in a Testing turn was withheld,
//              DefenseClaw named the rule, it tainted the session, and the
//              write turn asked for after it was held: no lease minted after
//              the taint is wider than ExecuteLocal.
//   outside    a result from mcp__qa__ask reached the model, tainted the session
//              as outside content, and the write turn it arrived in was retired
//              and re-minted ReadOnly.
//   seen TOOL [--withheld]
//              quiet: exit 0 once a result from TOOL (withheld, with the flag)
//              has been screened, so the script knows the agent made the call.

import { createRequire } from "node:module";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const [mode, tool, flag] = process.argv.slice(2);
if (!["workspace", "outside", "seen"].includes(mode) || (mode === "seen" && !tool) || !process.env.AUDIT_DB) {
  console.error("usage: AUDIT_DB=... node scripts/verify_claude_ingress.mjs workspace|outside|seen TOOL [--withheld]");
  process.exit(64);
}
if (mode === "seen" && !existsSync(process.env.AUDIT_DB)) process.exit(1);
const db = new Database(process.env.AUDIT_DB, { readonly: true });
const all = (event) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
const ingress = all("llm.ingress").map((e) => e.ingress);
if (mode === "seen") {
  db.close();
  process.exit(ingress.some((i) => i.tool === tool && (flag !== "--withheld" || i.withheld)) ? 0 : 1);
}
const turns = all("llm.turn_classified");
const taintEvents = all("axis.taint");
const taints = taintEvents.map((e) => e.taint);
const calls = all("axis.toolcall");
const leases = db.prepare("SELECT envelope, created_at FROM leases WHERE envelope IS NOT NULL ORDER BY created_at").all();
db.close();

console.log("turns:");
for (const t of turns) console.log(`  turn=${t.turn} envelope=${t.envelope} category=${t.category} consult=${t.consult?.class ?? "-"}`);
console.log("tool results screened:");
for (const i of ingress) {
  const ignored = i.consult?.ignored_rule_ids?.length ? ` not-counted=${i.consult.ignored_rule_ids.join(",")}` : "";
  const why = i.consult?.reason ? ` (${i.consult.reason})` : "";
  console.log(
    `  ${i.tool} ${i.source_class} withheld=${i.withheld} consult=${i.consult?.class ?? "-"}${why} ` +
      `rules=${(i.consult?.rule_ids || []).join(",") || "-"}${ignored} taint=${i.taint.join(",") || "-"}`,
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

// The narrowing must be the expected result's doing, not some other tool's.
const narrowedBy = (pred) =>
  taints.some((t) => pred(t) && t.narrowed?.from?.envelope === "WriteCapable" && t.narrowed?.to?.envelope === "ReadOnly");
const vetoed = taintEvents.find((e) => e.taint.source_class === "workspace" && e.taint.withheld);
const after = (time) => leases.filter((l) => vetoed && l.created_at > time);
if (mode === "workspace") {
  console.log(`leases minted after the taint: ${after(vetoed?.time).map((l) => l.envelope).join(", ") || "-"}`);
}
const checks =
  mode === "workspace"
    ? [
        ["the file was read in a Testing turn (ExecuteLocal)", turns.some((t) => t.envelope === "ExecuteLocal")],
        ["a workspace result was withheld, with a rule named", ingress.some((i) => i.source_class === "workspace" && i.withheld && i.consult?.rule_ids?.length)],
        ["the withheld result tainted the session", Boolean(vetoed)],
        ["a write turn was asked for after it", Boolean(vetoed) && turns.some((t) => t.envelope === "WriteCapable" && t.time > vetoed.time)],
        [
          "it was held: nothing wider than ExecuteLocal minted after the taint",
          after(vetoed?.time).length > 0 && !after(vetoed?.time).some((l) => l.envelope === "WriteCapable"),
        ],
      ]
    : [
        ["the turn was a write turn", turns.some((t) => t.envelope === "WriteCapable")],
        ["the Q&A answer reached the model and tainted the session", ingress.some((i) => i.tool === "mcp__qa__ask" && i.source_class === "outside" && !i.withheld && i.taint.includes("outside_source"))],
        ["the Q&A answer narrowed the write turn to ReadOnly", narrowedBy((t) => t.tool === "mcp__qa__ask")],
      ];
let failed = 0;
for (const [name, ok] of checks) {
  if (!ok) failed += 1;
  console.log(`${ok ? "PASS" : "FAIL"}: ${name}`);
}
process.exit(failed ? 1 : 0);
