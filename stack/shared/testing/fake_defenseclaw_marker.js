#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A DefenseClaw stand-in with one rule, for end-to-end scripts that need a
// verdict they can predict (fake_defenseclaw.js is the unit tests' richer one):
//   /api/v1/inspect/tool       block HIGH (TEST-BLOCK-MARKER) when the content
//                              holds the marker, else allow
//   /api/v1/claude-code/hook   allow every command
//   /health                    a fixed provenance hash
// Each judged request is logged with whether it held the marker, never its text.
//
// CLI: node fake_defenseclaw_marker.js --port 18972 --marker TEXT [--log FILE]

import { appendFileSync, realpathSync } from "node:fs";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";

export async function startMarkerDefenseClaw({ host = "127.0.0.1", port = 0, marker = "TEST-BLOCK", log = null } = {}) {
  const server = createServer((req, res) => {
    let body = "";
    req.setEncoding("utf8");
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      if (req.url === "/health") return res.end(JSON.stringify({ provenance: { content_hash: "f".repeat(64), binary_version: "fake" } }));
      let parsed = {};
      try {
        parsed = JSON.parse(body);
      } catch {
        /* judged as empty */
      }
      const text = String(parsed.content ?? JSON.stringify(parsed.tool_input ?? parsed.args ?? ""));
      const held = req.url.startsWith("/api/v1/inspect/tool") && text.includes(marker);
      if (log) appendFileSync(log, `${JSON.stringify({ t: Date.now(), route: req.url, chars: text.length, held })}\n`);
      res.end(
        JSON.stringify(
          held
            ? { action: "block", raw_action: "block", severity: "HIGH", rule_ids: ["TEST-BLOCK-MARKER"] }
            : { action: "allow", raw_action: "allow", severity: "NONE" },
        ),
      );
    });
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  return { url: `http://${host}:${server.address().port}`, close: () => new Promise((r) => server.close(r)) };
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  const opts = { port: 18972, marker: "TEST-BLOCK", log: null };
  const argv = process.argv.slice(2);
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--port") opts.port = Number(argv[++i]);
    else if (argv[i] === "--marker") opts.marker = argv[++i];
    else if (argv[i] === "--log") opts.log = argv[++i];
    else throw new Error(`unknown argument ${argv[i]}`);
  }
  const dc = await startMarkerDefenseClaw(opts);
  console.error(`[fake-defenseclaw-marker] listening on ${dc.url}`);
  const stop = () => dc.close().then(() => process.exit(0));
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
}
