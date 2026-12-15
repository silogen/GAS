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
//   resolved <dir>         the package-lock.json npm resolved in <dir>, for an
//                          install by name: one GAS-RESOLVED line, base64
//   merge <from> <to>      an install by name's node_modules, made in a scratch
//                          project, into the workspace's: one GAS-MERGED line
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

// The tool's output is capped at 1 MiB; base64 adds a third.
const MAX_RESOLVED = 700 * 1024;

function resolved() {
  const text = fs.readFileSync(path.join(drop, "package-lock.json"));
  if (text.length > MAX_RESOLVED) throw new Error(`the resolved lockfile is ${text.length} bytes, more than ${MAX_RESOLVED}`);
  console.log(`GAS-RESOLVED ${text.toString("base64")}`);
}

function merge() {
  const [from, to] = [drop, dir];
  const moved = [];
  const replaced = [];
  const move = (rel) => {
    const dst = path.join(to, rel);
    let there = true;
    try {
      fs.lstatSync(dst);
    } catch {
      there = false;
    }
    if (there) {
      fs.rmSync(dst, { recursive: true, force: true });
      replaced.push(rel);
    }
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.renameSync(path.join(from, rel), dst);
    moved.push(rel);
  };
  for (const name of fs.readdirSync(from)) {
    if (name.startsWith("@") || name === ".bin") {
      for (const inner of fs.readdirSync(path.join(from, name))) move(path.join(name, inner));
    } else if (!name.startsWith(".")) {
      move(name);
    }
  }
  console.log(`GAS-MERGED ${JSON.stringify({ moved: moved.length, replaced: replaced.slice(0, 20), replaced_count: replaced.length })}`);
}

(async () => {
  if (mode === "seed") await seed();
  else if (mode === "report") report();
  else if (mode === "resolved") resolved();
  else if (mode === "merge") merge();
  else throw new Error(`usage: node npm_sandbox.cjs seed|report|resolved|merge <drop|dir> [dir]`);
})().catch((e) => {
  console.error(`npm_sandbox: ${e.message}`);
  process.exit(1);
});
