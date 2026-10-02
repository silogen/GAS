#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Verify a halo_gaia_unified_e2e.sh run: gaia's governed tool call landed as an
// allowed axis.toolcall in the unified gateway's audit DB.

import { createRequire } from "node:module";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(join(dirname(fileURLToPath(import.meta.url)), "../package.json"));
const Database = require("better-sqlite3");

const db = new Database(process.env.AUDIT_DB, { readonly: true });
const calls = db
  .prepare(
    `SELECT json_extract(data,'$.decision') AS d,
            json_extract(data,'$.outcome')  AS o
       FROM events WHERE event='axis.toolcall'`,
  )
  .all();
db.close();

console.log("toolcalls:", JSON.stringify(calls));
const ok = calls.some((c) => c.d === "allow");
console.log(ok ? "  OK   gaia's tool call was a governed, allowed axis.toolcall" : "  FAIL no governed toolcall");
process.exit(ok ? 0 : 1);
