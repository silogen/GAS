// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The system layout's checks against a described host: an install as
// install_service_accounts.sh makes it, then one thing the desk user could
// change at a time.

import { test } from "node:test";
import assert from "node:assert/strict";

import { LAYOUT_FIX, enforceLayout, layoutMode, systemLayoutProblems } from "./gas_layout.js";
import { productionGuard } from "./gas_profile.js";

const GAS = 990;
const DESK = 1000;

const dir = (uid = 0, mode = 0o755) => ({ type: "dir", uid, mode });
const file = (uid = 0, mode = 0o644) => ({ type: "file", uid, mode });
const link = (target, uid = 0) => ({ type: "link", uid, mode: 0o777, target });

function installed() {
  return {
    "/": dir(),
    "/opt": dir(),
    "/opt/gas": dir(),
    "/opt/gas/bin": dir(),
    "/opt/gas/bin/node": file(0, 0o755),
    "/opt/gas/stack": dir(),
    "/opt/gas/stack/gateway": dir(),
    "/opt/gas/stack/gateway/unified_server.js": file(),
    "/opt/gas/stack/node_modules": dir(),
    "/opt/gas/stack/node_modules/.bin": dir(),
    "/opt/gas/stack/node_modules/.bin/tool": link("/opt/gas/stack/node_modules/tool/cli.js"),
    "/opt/gas/stack/node_modules/tool": dir(),
    "/opt/gas/stack/node_modules/tool/cli.js": file(0, 0o755),
    "/etc": dir(),
    "/etc/gas": dir(),
    "/etc/gas/ledger-key.auth": file(GAS, 0o600),
    "/etc/gas/ledger-key.pub.pem": file(),
    "/etc/gas/defenseclaw.token": file(0, 0o640),
    "/var": dir(),
    "/var/lib": dir(),
    "/var/lib/gas": dir(GAS, 0o700),
    "/var/lib/gas/audit.db": file(GAS, 0o600),
    "/var/lib/gas/audit.db-wal": file(GAS, 0o600),
    "/var/lib/gas/audit.state": dir(GAS, 0o700),
    "/run": dir(),
    "/run/gas-sandbox": dir(GAS, 0o755),
    "/run/gas-approver": dir(980, 0o755),
    "/home": dir(),
    "/home/test": dir(DESK, 0o750),
  };
}

const ENV = {
  AUDIT_DB: "/var/lib/gas/audit.db",
  SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock",
  APPROVER_GATEWAY_SOCKET: "/run/gas-approver/gateway.sock",
  LEDGER_TPM_AUTH_FILE: "/etc/gas/ledger-key.auth",
  LEDGER_TPM_PUBKEY_FILE: "/etc/gas/ledger-key.pub.pem",
  DEFENSECLAW_TOKEN_FILE: "/etc/gas/defenseclaw.token",
  AXIS_POLICY_DIR: "/opt/gas/stack/platforms/halo",
};

const PASSWD = [
  "root:x:0:0:root:/root:/bin/bash",
  "gas-approver:x:980:980::/nonexistent:/usr/sbin/nologin",
  "gas:x:990:990::/var/lib/gas:/usr/sbin/nologin",
  "test:x:1000:1000::/home/test:/bin/bash",
].join("\n");

function host({ files = installed(), uid = GAS, execPath = "/opt/gas/bin/node", platform = "linux" } = {}) {
  const entries = new Map(Object.entries(files));
  const stat = (e) => ({ uid: e.uid, mode: e.mode, isDirectory: () => e.type === "dir", isSymbolicLink: () => e.type === "link" });
  return {
    platform,
    uid,
    execPath,
    codeRoot: "/opt/gas/stack",
    uidMin: 1000,
    lstat: (p) => (entries.has(p) ? stat(entries.get(p)) : null),
    readdir(p) {
      if (entries.get(p)?.type !== "dir") return null;
      const prefix = p === "/" ? "/" : `${p}/`;
      return [...entries.keys()].filter((k) => k.startsWith(prefix) && k !== p && !k.slice(prefix.length).includes("/")).map((k) => k.slice(prefix.length));
    },
    realpath: (p) => (entries.get(p)?.type === "link" ? entries.get(p).target : entries.has(p) ? p : null),
    passwd: () => PASSWD,
    stateRoot: (db, env) => env.AXIS_STATE_ROOT || db.replace(/\.db$/, ".state"),
  };
}

function problems(change = () => {}, { env = ENV, ...opts } = {}) {
  const files = installed();
  change(files);
  return systemLayoutProblems(env, host({ files, ...opts }));
}

const some = (list, re) => assert.ok(list.some((p) => re.test(p)), `expected ${re} in ${JSON.stringify(list, null, 2)}`);

test("GAS_LAYOUT is system unless it says user; anything else is refused", () => {
  assert.equal(layoutMode({}), "system");
  assert.equal(layoutMode({ GAS_LAYOUT: "system" }), "system");
  assert.equal(layoutMode({ GAS_LAYOUT: "user" }), "user");
  assert.equal(layoutMode({ GAS_LAYOUT: "off" }), null);
});

test("the installed layout has nothing the desk user could change", () => {
  assert.deepEqual(problems(), []);
});

test("a login account or root is refused as the gateway's account", () => {
  some(problems(() => {}, { uid: DESK }), /running as test, a login account/);
  some(problems(() => {}, { uid: 0 }), /running as root/);
});

test("code, Node and links the desk user could change are found", () => {
  some(problems((f) => { f["/opt/gas/stack/node_modules/tool/cli.js"] = file(DESK); }), /cli\.js is owned by uid 1000/);
  some(problems((f) => { f["/opt/gas/stack/gateway"] = dir(0, 0o775); }), /gateway is writable by group or others/);
  some(problems((f) => { f["/opt"] = dir(DESK); }), /code: \/opt is owned by uid 1000/);
  some(
    problems((f) => {
      f["/opt/gas/stack/node_modules/evil"] = link("/home/test/evil.js");
      f["/home/test/evil.js"] = file(DESK);
    }),
    /\/home\/test\/evil\.js is owned by uid 1000/,
  );
  some(
    problems(
      (f) => {
        f["/home/test/.nvm"] = dir(DESK);
        f["/home/test/.nvm/node"] = file(DESK, 0o755);
      },
      { execPath: "/home/test/.nvm/node" },
    ),
    /node: \/home\/test\/\.nvm\/node is owned by uid 1000/,
  );
});

test("the ledger, its WAL and its state tree belong to the gateway's account alone", () => {
  some(problems((f) => { f["/var/lib/gas"] = dir(GAS, 0o750); }), /\/var\/lib\/gas is open to group or others/);
  some(problems((f) => { f["/var/lib/gas/audit.db"] = file(GAS, 0o644); }), /audit\.db is open to group or others/);
  some(problems((f) => { f["/var/lib/gas/audit.db-wal"] = file(DESK, 0o600); }), /audit\.db-wal is owned by uid 1000/);
  some(
    problems((f) => { f["/home/test/state"] = dir(DESK, 0o700); }, { env: { ...ENV, AXIS_STATE_ROOT: "/home/test/state" } }),
    /state tree: \/home\/test\/state is owned by uid 1000/,
  );
});

test("secrets the gateway reads cannot be read by anyone else", () => {
  some(problems((f) => { f["/etc/gas/defenseclaw.token"] = file(0, 0o644); }), /DEFENSECLAW_TOKEN_FILE: .* open to others/);
  some(problems((f) => { f["/etc/gas/ledger-key.auth"] = file(DESK, 0o600); }), /LEDGER_TPM_AUTH_FILE: .* owned by uid 1000/);
});

test("tool commands run in the microVM, through a socket only services could plant", () => {
  some(problems(() => {}, { env: { ...ENV, SANDBOX_SOCKET: "" } }), /SANDBOX_SOCKET unset/);
  some(problems((f) => { f["/run/gas-sandbox"] = dir(DESK, 0o755); }), /SANDBOX_SOCKET: \/run\/gas-sandbox is owned by login uid 1000/);
});

test("the system layout is Linux only", () => {
  assert.deepEqual(problems(() => {}, { platform: "darwin" }), ["the system layout is Linux only (this is darwin)"]);
});

test("at start: user warns and runs, an unprotected system layout refuses with the fix", () => {
  const lines = [];
  const user = enforceLayout({ env: { GAS_LAYOUT: "user" }, io: host({ uid: DESK }), log: (m) => lines.push(m) });
  assert.equal(user.layout, "user");
  assert.match(lines.join("\n"), /unprotected\. Anything running as test can change GAS code/);

  assert.equal(enforceLayout({ env: ENV, io: host(), log: () => {} }).layout, "system");
  assert.throws(() => enforceLayout({ env: ENV, io: host({ uid: DESK }) }), (e) => e.message.includes(LAYOUT_FIX));
  assert.throws(() => enforceLayout({ env: { GAS_LAYOUT: "maybe" }, io: host() }), /GAS_LAYOUT must be system or user/);
});

test("entry points that run as the desk user start only with GAS_LAYOUT=user", () => {
  assert.throws(() => enforceLayout({ env: ENV, io: host(), userOnly: true }), /only GAS_LAYOUT=user/);
  assert.equal(enforceLayout({ env: { GAS_LAYOUT: "user" }, io: host(), userOnly: true, log: () => {} }).layout, "user");
});

test("production refuses GAS_LAYOUT=user", () => {
  const g = productionGuard({ GAS_PROFILE: "production", GAS_LAYOUT: "user" });
  some(g.reasons, /GAS_LAYOUT=user/);
  assert.ok(!productionGuard({ GAS_PROFILE: "production" }).reasons.some((r) => /GAS_LAYOUT/.test(r)));
});
