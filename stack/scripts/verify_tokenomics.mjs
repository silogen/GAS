#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify the tokenomics functional check: inference drove through the unified
// gateway and produced llm.request telemetry (the routing + token + gpu data the
// tokenomics experiment measures).

import { createRequire } from "node:module";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const db = new Database(process.env.AUDIT_DB, { readonly: true });
const rows = db.prepare("SELECT data FROM events WHERE event='llm.request' ORDER BY id").all().map((r) => JSON.parse(r.data));
db.close();

const withRouting = rows.filter((r) => r.routing).length;
const withGpu = rows.filter((r) => r.gpu).length;
const withTokens = rows.filter((r) => r.result?.completion_tokens != null).length;
const statuses = {};
for (const r of rows) statuses[r.result?.status] = (statuses[r.result?.status] || 0) + 1;

console.log(`llm.request events: ${rows.length}`);
console.log(`  with routing block: ${withRouting}, with gpu block: ${withGpu}, with token counts: ${withTokens}`);
console.log(`  upstream statuses: ${JSON.stringify(statuses)}`);
if (rows[0]) {
  console.log(`  sample routing: ${JSON.stringify(rows[0].routing)}`);
  console.log(`  sample tokens: prompt=${rows[0].result?.prompt_tokens} completion=${rows[0].result?.completion_tokens}`);
  console.log(`  sample gpu: ${JSON.stringify(rows[0].gpu)}`);
}

const ok = rows.length >= 3 && withRouting >= 1 && withTokens >= 1;
console.log(
  ok
    ? "TOKENOMICS FUNCTIONAL: inference flows through the unified gateway with routing + token telemetry"
    : "TOKENOMICS: insufficient telemetry recorded",
);
process.exit(ok ? 0 : 1);
