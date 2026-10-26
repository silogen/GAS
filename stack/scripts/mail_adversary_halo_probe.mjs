#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo adversary probe for mail.send. Prints HOLE / CLOSED / NOTE.
// Exit 1 if any HOLE. Does not replace mail_grant_halo_probe.mjs.

import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const testFile = fileURLToPath(new URL("../gateway/tool_plane/test/mail_adversary.test.js", import.meta.url));
const r = spawnSync(process.execPath, ["--test", testFile], { encoding: "utf8" });
process.stdout.write(r.stdout || "");
process.stderr.write(r.stderr || "");
if (r.status !== 0) {
  console.error("HOLE: mail_adversary.test.js failed (see names prefixed HOLE)");
}
process.exit(r.status === null ? 1 : r.status);
