#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What an operator runs to pin GAS's skill set (shared/skills.js):
//
//   node stack/scripts/skills.mjs digest DIR   the GAS_SKILLS_DIGEST to pin for the set in DIR
//   node stack/scripts/skills.mjs check DIR    every check a launch makes, DefenseClaw as the
//                                              DEFENSECLAW_* settings say; prints the record,
//                                              exit 0 when a launch would pass the list
//   node stack/scripts/skills.mjs allow DIR    the GAS_DEVELOPER_SKILLS_ALLOWLIST line for the one
//                                              personal skill in DIR (shared/developer_skills.js)
//
// check takes GAS_SKILLS_DIGEST from the environment, or the set's own digest
// when it is unset (then only the other checks are made).

import { basename, resolve } from "node:path";

import { MAX_DEPTH, planSkills, readSkillTree, treeDigest } from "../shared/skills.js";

async function main([command, dirArg]) {
  if (!["digest", "check", "allow"].includes(command) || !dirArg) {
    console.error("usage: skills.mjs digest DIR | skills.mjs check DIR | skills.mjs allow DIR");
    return 2;
  }
  const dir = resolve(dirArg);
  const tree = readSkillTree(dir, command === "allow" ? { maxDepth: MAX_DEPTH - 1 } : {});
  if (tree.refused) {
    console.error(`[skills] ${dir}: refused (${tree.refused})`);
    return 1;
  }
  const digest = treeDigest(tree.entries);
  if (command === "digest") {
    console.log(`GAS_SKILLS_DIGEST=${digest}`);
    return 0;
  }
  if (command === "allow") {
    console.log(`${basename(dir)} ${digest}`);
    return 0;
  }
  const env = { ...process.env, GAS_SKILLS: "on", GAS_SKILLS_DIR: dir, GAS_SKILLS_DIGEST: process.env.GAS_SKILLS_DIGEST || digest };
  const plan = await planSkills({ env });
  const { text, ...record } = plan;
  console.log(JSON.stringify(record, null, 2));
  if (text) console.error(`[skills] the list a launch passes (${record.bytes} bytes):\n${text}`);
  return plan.state === "loaded" ? 0 : 1;
}

process.exitCode = await main(process.argv.slice(2));
