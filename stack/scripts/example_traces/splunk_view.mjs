// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ship a ledger through the real ledger shipper into a local fake HEC and write
// what Splunk would receive, one HEC envelope per line.
//
//   node splunk_view.mjs <ledger.db> <out.ndjson>
import { rmSync, writeFileSync } from "node:fs";
import { startFakeHec } from "../../shared/testing/fake_hec.js";
import { shipLedger } from "../../shared/ledger_shipper.js";

const [db, out] = process.argv.slice(2);
const token = "fake-hec-token";
const hec = await startFakeHec({ tokens: { [token]: { indexes: ["axis"] } } });
const statePath = `${out}.watermark`;
const r = await shipLedger({ dbPath: db, statePath, splunk: { url: hec.url, token, index: "axis", ack: false } });
rmSync(statePath, { force: true });
const envelopes = hec.envelopes();
writeFileSync(out, envelopes.map((e) => JSON.stringify(e)).join("\n") + "\n");
await hec.close();
if (r.error) {
  console.error(`ship failed: ${r.error}`);
  process.exit(1);
}
console.log(`${envelopes.length} envelopes`);
