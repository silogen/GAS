#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { readFileSync } from "node:fs";
import {
  formatLiveBCounts,
  liveBCampaignOk,
  tallyLiveB,
} from "../shared/liveb_sibling_revoke.js";

const path = process.argv[2];
if (!path) {
  console.error("usage: tally_claude_sibling_revoke_liveb.mjs <trials.jsonl>");
  process.exit(2);
}
const raw = readFileSync(path, "utf8").trim();
const trials = raw ? raw.split(/\n/).filter(Boolean).map((l) => JSON.parse(l)) : [];
const arms = String(process.env.LIVEB_ARMS || "treatment,control")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
const requireBoth = arms.includes("treatment") && arms.includes("control");
const tally = tallyLiveB(trials);
console.log(formatLiveBCounts(tally));
const ok = liveBCampaignOk(tally, { requireBothArms: requireBoth });
console.log(ok ? "LIVE-B: PASS" : "LIVE-B: FAIL");
process.exit(ok ? 0 : 1);
