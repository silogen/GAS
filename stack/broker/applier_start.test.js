// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// How the SQL and mail applier services start without the broker's socket:
// production refuses, any other profile starts and says the check is off.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { startFakeSmtp } from "../shared/mail_applier.js";
import { provisionSqlDest } from "../shared/sql_applier.js";

const STACK = fileURLToPath(new URL("..", import.meta.url));
// The mail applier refuses a hold root on tmpfs, and its sockets live in it:
// /var/tmp is short and on disk, as in mail_applier.test.js.
const HOLD_BASE = process.platform === "linux" ? join("/var/tmp", `gas-mail-test-${process.getuid()}`) : tmpdir();
function holdDir(prefix) {
  mkdirSync(HOLD_BASE, { recursive: true });
  return mkdtempSync(join(HOLD_BASE, prefix));
}

const APPLIERS = [
  ["sql", "SQL_APPLIER_CATALOG_ID"],
  ["mail", "MAIL_APPLIER_CATALOG_ID"],
];

/** A catalog with one SQL and one mail slot; production reads the repository's own, which is pinned. */
function devCatalog(dir) {
  const db = join(dir, "db");
  mkdirSync(db);
  provisionSqlDest(db);
  const row = (role_id, label, egress) =>
    ({ role_id, label, description: label, envelope: "WriteCapable", project: "local", approval: "require_approval", egress: [egress] });
  const path = join(dir, "catalog.json");
  writeFileSync(path, JSON.stringify({ rows: [
    row(0, "ShipSql", {
      audience: "sql", slot: "order", dest_root: db, scopes: ["sql.update"],
      statement: "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
      params: [
        { name: "body", source: "caller", type: "text" },
        { name: "lease", source: "applier", type: "text" },
        { name: "resource", source: "dest", type: "text" },
        { name: "expected_version", source: "precondition", type: "int" },
      ],
    }),
    row(1, "ShipMail", { audience: "mail", slot: "notice", from: "gas@example.com", to: "alice@example.com", scopes: ["mail.send"] }),
  ] }));
  return { SQL_APPLIER_CATALOG: path, MAIL_APPLIER_CATALOG: path };
}

/** Runs the service until it is ready (then stops it) or exits. */
async function start(t, name, ready, env) {
  const dir = holdDir("gas-applier-start-");
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const smtp = await startFakeSmtp();
  t.after(() => smtp.close());
  const child = spawn(process.execPath, [join(STACK, "scripts", `${name}_applier_server.mjs`)], {
    env: {
      PATH: process.env.PATH,
      TMPDIR: dir,
      MAIL_APPLIER_SMTP_HOST: smtp.host,
      MAIL_APPLIER_SMTP_PORT: String(smtp.port),
      MAIL_APPLIER_HOLD_ROOT: join(dir, "holds"),
      CONFIRM_PEER_UID: String(process.getuid()),
      ...(env.GAS_PROFILE === "dev" ? devCatalog(dir) : {}),
      ...env,
    },
  });
  let out = "";
  let err = "";
  let up = false;
  child.stdout.on("data", (d) => {
    out += d;
    if (up || !out.includes(ready)) return;
    up = true;
    child.kill();
  });
  child.stderr.on("data", (d) => (err += d));
  return new Promise((resolve) => child.on("close", (code) => resolve({ up, code, err })));
}

for (const [name, ready] of APPLIERS) {
  test(`the ${name} applier without the broker's socket: production refuses, dev starts and says the check is off`, async (t) => {
    const off = new RegExp(`^${name} applier: no GAS_BROKER_PROXY_SOCKET, so .* not checked with the broker`, "m");
    const dev = await start(t, name, ready, { GAS_PROFILE: "dev" });
    assert.equal(dev.up, true, dev.err);
    assert.match(dev.err, off);

    const asks = await start(t, name, ready, { GAS_PROFILE: "dev", GAS_BROKER_PROXY_SOCKET: "/nonexistent/proxy.sock" });
    assert.equal(asks.up, true, asks.err);
    assert.doesNotMatch(asks.err, off);

    const production = await start(t, name, ready, { GAS_PROFILE: "production" });
    assert.deepEqual([production.up, production.code], [false, 1]);
    assert.match(production.err, /GAS_BROKER_PROXY_SOCKET unset/);
    const noUid = await start(t, name, ready, { GAS_PROFILE: "production", GAS_BROKER_PROXY_SOCKET: "/nonexistent/proxy.sock" });
    assert.deepEqual([noUid.up, noUid.code], [false, 1]);
    assert.match(noUid.err, /GAS_BROKER_UID unset/);
  });
}
