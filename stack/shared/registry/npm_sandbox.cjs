// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Copied into the turn lease's inbox by the npm hop (npm_hop.js) and run in
// the sandbox, with no network, by the Node release the catalog pins:
//   seed <drop>            the metadata documents the host fetched, into npm's
//                          HTTP cache ($npm_config_cache/_cacache), as npm
//                          would have stored them, so npm ci reads them offline
//   report <drop> <dir>    what npm ci installed in <dir>, against the sha512s
//                          the hop delivered: one GAS-INSTALLED line
"use strict";

const fs = require("fs");
const path = require("path");

const [mode, drop, dir] = process.argv.slice(2);
const npmDir = path.join(path.dirname(process.execPath), "..", "lib", "node_modules", "npm");
const readJson = (p) => JSON.parse(fs.readFileSync(p, "utf8"));

async function seed() {
  const cacache = require(require.resolve("cacache", { paths: [npmDir] }));
  const cache = path.join(process.env.npm_config_cache, "_cacache");
  for (const d of readJson(path.join(drop, "metadata.json"))) {
    // npm matches a cached response by the accept header it was asked with,
    // and the document npm asks for depends on its version, so each form is kept.
    await cacache.put(cache, `make-fetch-happen:request-cache:${d.url}`, fs.readFileSync(path.join(drop, "metadata", d.file)), {
      metadata: {
        time: Date.now(),
        url: d.url,
        reqHeaders: { accept: d.accept },
        resHeaders: { "content-type": d.type, vary: "accept-encoding, accept" },
        options: { compress: true },
      },
    });
  }
}

function report() {
  const delivered = new Set(readJson(path.join(drop, "delivered.json")));
  const hidden = readJson(path.join(dir, "node_modules", ".package-lock.json"));
  let installed = 0;
  const unexpected = [];
  for (const [key, e] of Object.entries(hidden.packages || {})) {
    if (!key.includes("node_modules/") || e.link || e.inBundle) continue;
    installed++;
    const sha512 = /(?:^|\s)sha512-(\S+)/.exec(e.integrity || "");
    if (!sha512 || !delivered.has(sha512[1])) unexpected.push(key);
  }
  console.log(`GAS-INSTALLED ${JSON.stringify({ installed, unexpected: unexpected.slice(0, 20), unexpected_count: unexpected.length })}`);
}

(async () => {
  if (mode === "seed") await seed();
  else if (mode === "report") report();
  else throw new Error(`usage: node npm_sandbox.cjs seed|report <drop> [dir]`);
})().catch((e) => {
  console.error(`npm_sandbox: ${e.message}`);
  process.exit(1);
});
