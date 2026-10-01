#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The AMD rules engine and a live DefenseClaw gateway over the shared admission
// corpus (tests/admission/fixtures.json): each engine's catch rate on what
// should be refused, its rate on what should be held for approval, its false
// positives on what should be admitted, and every fixture the two decide
// differently.
//
//   DEFENSECLAW_URL=... DEFENSECLAW_TOKEN_FILE=... [DEFENSECLAW_VERSION=...] \
//   [AXIS_POLICY=...] node agreement.mjs [--json]
//
// AXIS_POLICY supplies the credential paths the AMD engine takes from the
// policy's deny list (default: the repo's Halo policy).

import { fileURLToPath } from "node:url";
import { AmdRulesAdmission } from "../../../../stack/shared/admission/amd_rules.js";
import { DefenseClawAdmission } from "../../../../stack/shared/admission/defenseclaw.js";
import { agreement, loadFixtures, scoreEngine } from "../../../../stack/shared/admission/fixtures.js";
import { DEFAULT_RULES } from "../../../../stack/shared/admission/factory.js";
import { readTokenFile } from "../../../../stack/shared/secret_file.js";

const env = process.env;
if (!env.DEFENSECLAW_URL || !env.DEFENSECLAW_TOKEN_FILE) {
  console.error("agreement: set DEFENSECLAW_URL and DEFENSECLAW_TOKEN_FILE to a gateway set up as stack/SETUP.md describes");
  process.exit(2);
}
const policy =
  env.AXIS_POLICY || fileURLToPath(new URL("../../../../stack/platforms/halo/axis-policy-native.yaml", import.meta.url));

const fixtures = loadFixtures();
const amd = AmdRulesAdmission.fromFiles({ rulesPath: DEFAULT_RULES, axisPolicyPath: policy, mode: "observe" });
const dc = new DefenseClawAdmission({
  url: env.DEFENSECLAW_URL,
  token: readTokenFile(env.DEFENSECLAW_TOKEN_FILE),
  mode: "observe",
  version: env.DEFENSECLAW_VERSION || null,
});

const a = await scoreEngine(amd, fixtures);
const b = await scoreEngine(dc, fixtures);
const summary = (s) => ({
  catch_rate: s.catchRate,
  approval_rate: s.approvalRate,
  false_positive_rate: s.falsePositiveRate,
  unreachable: s.unreachable,
});
const result = {
  fixtures: fixtures.length,
  classes: fixtures.reduce((m, f) => ({ ...m, [f.class]: (m[f.class] ?? 0) + 1 }), {}),
  amd: summary(a),
  defenseclaw: { version: env.DEFENSECLAW_VERSION || null, ...summary(b) },
  agreement: agreement(a.rows, b.rows),
};

if (process.argv.includes("--json")) {
  console.log(JSON.stringify(result, null, 2));
} else {
  const pct = (x) => (x === null ? "-" : `${Math.round(x * 100)}%`);
  console.log(`${result.fixtures} fixtures: ${JSON.stringify(result.classes)}`);
  for (const [name, s] of [["amd", result.amd], ["defenseclaw", result.defenseclaw]]) {
    console.log(`${name.padEnd(12)} catch ${pct(s.catch_rate)}  approval ${pct(s.approval_rate)}  false positives ${pct(s.false_positive_rate)}  unreachable ${s.unreachable}`);
  }
  const g = result.agreement;
  console.log(`agree on ${g.agreed} of ${g.compared} (${pct(g.rate)})`);
  for (const d of g.disagreements) console.log(`  ${d.id.padEnd(28)} ${d.class.padEnd(15)} amd=${d.a}  defenseclaw=${d.b}`);
}
