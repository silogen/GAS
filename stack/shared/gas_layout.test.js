// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The system layout's checks against a described host: an install as
// install_service_accounts.sh makes it, then one thing the desk user could
// change at a time.

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  LAYOUT_FIX,
  brokerLayoutProblems,
  credentialProxyLayoutProblems,
  enforceLayout,
  layoutMode,
  systemLayoutProblems,
} from "./gas_layout.js";
import { productionGuard } from "./gas_profile.js";

const GAS = 990;
const CRED = 985;
const SANDBOX = 975;
const BROKER = 970;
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
    "/opt/gas/bin/sandbox-helper": file(0, 0o755),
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
    "/etc/gas/defenseclaw.token": file(GAS, 0o600),
    "/etc/gas/github-app.pem": file(CRED, 0o600),
    "/etc/gas/catalog.json": file(),
    "/var": dir(),
    "/var/lib": dir(),
    "/var/lib/gas": dir(GAS, 0o700),
    "/var/lib/gas/audit.db": file(GAS, 0o600),
    "/var/lib/gas/audit.db-wal": file(GAS, 0o600),
    "/var/lib/gas/audit.state": dir(GAS, 0o700),
    "/var/lib/gas-broker": dir(BROKER, 0o700),
    "/var/lib/gas-broker/audit.db": file(BROKER, 0o600),
    "/run": dir(),
    "/run/gas-broker": dir(BROKER, 0o755),
    "/run/gas-broker/gateway.sock": file(BROKER, 0o660),
    "/run/gas-broker/helper.sock": file(BROKER, 0o660),
    "/run/gas-broker/proxy.sock": file(BROKER, 0o660),
    "/run/gas-sandbox": dir(SANDBOX, 0o711),
    "/run/gas-approver": dir(980, 0o755),
    "/run/gas-cred": dir(CRED, 0o711),
    "/run/gas-cred/ticket.sock": file(CRED, 0o660),
    "/home": dir(),
    "/home/test": dir(DESK, 0o750),
  };
}

const ENV = {
  AUDIT_DB: "/var/lib/gas/audit.db",
  SANDBOX_SOCKET: "/run/gas-sandbox/helper.sock",
  SANDBOX_TREE_BIN: "/opt/gas/bin/sandbox-helper",
  APPROVER_GATEWAY_SOCKET: "/run/gas-approver/gateway.sock",
  LEDGER_TPM_AUTH_FILE: "/etc/gas/ledger-key.auth",
  LEDGER_TPM_PUBKEY_FILE: "/etc/gas/ledger-key.pub.pem",
  DEFENSECLAW_TOKEN_FILE: "/etc/gas/defenseclaw.token",
  AXIS_POLICY_DIR: "/opt/gas/stack/platforms/halo",
};

const PASSWD = [
  "root:x:0:0:root:/root:/bin/bash",
  "gas-broker:x:970:970::/var/lib/gas-broker:/usr/sbin/nologin",
  "gas-sandbox:x:975:975::/var/lib/gas-sandbox:/usr/sbin/nologin",
  "gas-approver:x:980:980::/nonexistent:/usr/sbin/nologin",
  "gas-cred:x:985:985::/nonexistent:/usr/sbin/nologin",
  "gas:x:990:990::/var/lib/gas:/usr/sbin/nologin",
  "test:x:1000:1000::/home/test:/bin/bash",
].join("\n");

// One group per socket: its server and its one client (install_service_accounts.sh).
const GROUP = [
  "root:x:0:",
  "gas-ticket-socket:x:960:gas-cred,gas",
  "gas-broker-gateway:x:961:gas-broker,gas",
  "gas-broker-helper:x:962:gas-broker,gas-sandbox",
  "gas-broker-proxy:x:963:gas-broker,gas-cred",
  "gas-helper-socket:x:964:gas-sandbox,gas",
  "gas-broker-approver:x:965:gas-broker,gas-approver",
  "gas-broker:x:970:",
  "gas-sandbox:x:975:",
  "gas-approver:x:980:",
  "gas-cred:x:985:",
  "gas:x:990:",
  "test:x:1000:",
].join("\n");

const PROXY_ENV = {
  GATEWAY_UID: String(GAS),
  CREDENTIAL_TICKET_SOCK: "/run/gas-cred/ticket.sock",
  CREDENTIAL_TICKET_GID: "960",
  GITHUB_APP_PRIVATE_KEY_FILE: "/etc/gas/github-app.pem",
  CATALOG_PATH: "/etc/gas/catalog.json",
};

function host({ files = installed(), uid = GAS, execPath = "/opt/gas/bin/node", platform = "linux", group = GROUP } = {}) {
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
    group: () => group,
    stateRoot: (db, env) => env.AXIS_STATE_ROOT || db.replace(/\.db$/, ".state"),
  };
}

function problems(change = () => {}, { env = ENV, ...opts } = {}) {
  const files = installed();
  change(files);
  return systemLayoutProblems(env, host({ files, ...opts }));
}

function proxyProblems(change = () => {}, { env = PROXY_ENV, uid = CRED, ...opts } = {}) {
  const files = installed();
  change(files);
  return credentialProxyLayoutProblems(env, host({ files, uid, ...opts }));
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
  some(problems((f) => { f["/etc/gas/defenseclaw.token"] = file(0, 0o644); }), /DEFENSECLAW_TOKEN_FILE: .* open to group or others/);
  some(problems((f) => { f["/etc/gas/defenseclaw.token"] = file(GAS, 0o640); }), /DEFENSECLAW_TOKEN_FILE: .* open to group or others \(0?640\)/);
  some(problems((f) => { f["/etc/gas/defenseclaw.token"] = file(0, 0o640); }), /DEFENSECLAW_TOKEN_FILE: .* open to group or others/);
  some(problems((f) => { f["/etc/gas/ledger-key.auth"] = file(DESK, 0o600); }), /LEDGER_TPM_AUTH_FILE: .* owned by uid 1000/);
});

test("tool commands run in the microVM, through a socket only services could plant", () => {
  some(problems(() => {}, { env: { ...ENV, SANDBOX_SOCKET: "" } }), /SANDBOX_SOCKET unset/);
  some(problems((f) => { f["/run/gas-sandbox"] = dir(DESK, 0o755); }), /SANDBOX_SOCKET: \/run\/gas-sandbox is owned by login uid 1000/);
  some(problems((f) => { delete f["/run/gas-sandbox"]; }), /SANDBOX_SOCKET: \/run\/gas-sandbox is missing/);
});

test("the sandbox helper is another account, and the gateway does the state tree's file work itself", () => {
  some(problems((f) => { f["/run/gas-sandbox"] = dir(GAS, 0o700); }), /SANDBOX_SOCKET: \/run\/gas-sandbox is this gateway's own/);
  some(problems(() => {}, { env: { ...ENV, SANDBOX_TREE_BIN: "" } }), /SANDBOX_TREE_BIN unset/);
  some(problems((f) => { f["/opt/gas/bin/sandbox-helper"] = file(DESK, 0o755); }), /SANDBOX_TREE_BIN: .* owned by uid 1000/);
  some(
    problems(
      (f) => {
        f["/home/test/sandbox-helper"] = file(DESK, 0o755);
      },
      { env: { ...ENV, SANDBOX_TREE_BIN: "/home/test/sandbox-helper" } },
    ),
    /SANDBOX_TREE_BIN: \/home\/test is owned by uid 1000/,
  );
});

test("the session door is the gateway's own socket, and the helper that reads its caller is root's", () => {
  const env = { ...ENV, GATEWAY_SESSION_DOOR: "/run/gas-session/door.sock", GAS_PEERCRED_BIN: "/opt/gas/bin/gas-peercred" };
  const withDoor = (change = () => {}) => (f) => {
    f["/run/gas-session"] = dir(GAS, 0o711);
    f["/opt/gas/bin/gas-peercred"] = file(0, 0o755);
    change(f);
  };
  assert.deepEqual(problems(withDoor(), { env }), []);
  some(problems(withDoor(), { env: { ...env, GAS_PEERCRED_BIN: "" } }), /GAS_PEERCRED_BIN unset/);
  some(problems(withDoor((f) => { f["/opt/gas/bin/gas-peercred"] = file(GAS, 0o755); }), { env }), /GAS_PEERCRED_BIN: .* owned by uid 990, not root/);
  some(problems(withDoor((f) => { f["/run/gas-session"] = dir(DESK, 0o711); }), { env }), /GATEWAY_SESSION_DOOR: \/run\/gas-session is owned by uid 1000/);
  some(problems(withDoor((f) => { f["/run/gas-session"] = dir(GAS, 0o733); }), { env }), /GATEWAY_SESSION_DOOR: \/run\/gas-session is writable by group or others/);
});

test("a managed DefenseClaw's hook socket is another service's", () => {
  const env = { ...ENV, DEFENSECLAW_HOOK_SOCKET: "/run/defenseclaw-hook/hook.sock" };
  assert.deepEqual(problems((f) => { f["/run/defenseclaw-hook"] = dir(0, 0o755); }, { env }), []);
  some(problems((f) => { f["/run/defenseclaw-hook"] = dir(GAS, 0o755); }, { env }), /DEFENSECLAW_HOOK_SOCKET: .* this gateway's own/);
  some(problems((f) => { f["/run/defenseclaw-hook"] = dir(DESK, 0o755); }, { env }), /DEFENSECLAW_HOOK_SOCKET: .* login uid 1000/);
});

test("the gateway refuses a ticket socket its own account owns; a proxy not running yet is fine", () => {
  const env = { ...ENV, GATEWAY_CREDENTIAL_PROXY: "http://127.0.0.1:13410", GATEWAY_CREDENTIAL_TICKET_SOCK: "/run/gas-cred/ticket.sock" };
  assert.deepEqual(problems(() => {}, { env }), []);
  some(problems((f) => { f["/run/gas-cred"] = dir(GAS, 0o711); }, { env }), /\/run\/gas-cred is this gateway's own/);
  some(problems((f) => { f["/run/gas-cred/ticket.sock"] = file(GAS, 0o660); }, { env }), /ticket\.sock is this gateway's own/);
  some(problems((f) => { f["/run/gas-cred"] = dir(DESK, 0o755); }, { env }), /owned by login uid 1000/);
  assert.deepEqual(
    problems((f) => {
      delete f["/run/gas-cred"];
      delete f["/run/gas-cred/ticket.sock"];
    }, { env }),
    [],
  );
});

test("the installed credential proxy: its own key and socket, and a ticket group of the gateway alone", () => {
  assert.deepEqual(proxyProblems(), []);
});

test("the credential proxy refuses the gateway's account and a login account", () => {
  some(proxyProblems(() => {}, { uid: GAS }), /running as the gateway's account \(uid 990\)/);
  some(proxyProblems(() => {}, { uid: DESK }), /running as test, a login account/);
  some(proxyProblems(() => {}, { env: { ...PROXY_ENV, GATEWAY_UID: "" } }), /GATEWAY_UID unset/);
});

test("the credential proxy refuses an App key or catalog another account could read or change", () => {
  some(proxyProblems((f) => { f["/etc/gas/github-app.pem"] = file(GAS, 0o600); }), /GITHUB_APP_PRIVATE_KEY_FILE: .* owned by uid 990, not this account/);
  some(proxyProblems((f) => { f["/etc/gas/github-app.pem"] = file(CRED, 0o640); }), /GITHUB_APP_PRIVATE_KEY_FILE: .* open to group or others/);
  some(proxyProblems((f) => { f["/etc/gas/github-app.pem"] = link("/home/test/app.pem", CRED); }), /github-app\.pem is a link/);
  some(proxyProblems((f) => { f["/etc/gas"] = dir(DESK); }), /GITHUB_APP_PRIVATE_KEY_FILE: \/etc\/gas is owned by uid 1000/);
  some(proxyProblems((f) => { f["/etc/gas/catalog.json"] = file(DESK); }), /CATALOG_PATH: .* owned by uid 1000/);
});

test("the credential proxy refuses a socket directory others could change, and a ticket group wider than the gateway", () => {
  some(proxyProblems((f) => { f["/run/gas-cred"] = dir(DESK, 0o755); }), /CREDENTIAL_TICKET_SOCK: \/run\/gas-cred is owned by uid 1000/);
  some(proxyProblems((f) => { f["/run/gas-cred"] = dir(CRED, 0o733); }), /CREDENTIAL_TICKET_SOCK: .* writable by group or others/);
  some(proxyProblems(() => {}, { env: { ...PROXY_ENV, CREDENTIAL_TICKET_SOCK: "" } }), /CREDENTIAL_TICKET_SOCK unset/);
  const ticketGroup = "gas-ticket-socket:x:960:gas-cred,gas";
  some(proxyProblems(() => {}, { group: GROUP.replace(ticketGroup, `${ticketGroup},test`) }), /test is in group gas-ticket-socket, so it could ask for tickets/);
  some(
    proxyProblems(() => {}, { group: GROUP.replace(ticketGroup, `${ticketGroup},gas-sandbox`) }),
    /gas-sandbox is in group gas-ticket-socket, so it could ask for tickets/,
  );
  some(proxyProblems(() => {}, { env: { ...PROXY_ENV, CREDENTIAL_TICKET_GID: "1000" } }), /test is in group test/);
  some(proxyProblems(() => {}, { env: { ...PROXY_ENV, CREDENTIAL_TICKET_GID: "" } }), /CREDENTIAL_TICKET_GID unset/);
});

const PERSON_ENV = {
  GAS_MCP_SERVERS: "/etc/gas/mcp-servers.json",
  CREDENTIAL_PERSON_STORE: "/var/lib/gas-cred/person-tokens.json",
  CREDENTIAL_SIGNIN_SOCK: "/run/gas-cred/signin.sock",
  GAS_PEERCRED_BIN: "/opt/gas/bin/gas-peercred",
};

function withPerson(f) {
  f["/etc/gas/mcp-servers.json"] = file();
  f["/opt/gas/bin/gas-peercred"] = file(0, 0o755);
  f["/var/lib/gas-cred"] = dir(CRED, 0o700);
  f["/var/lib/gas-cred/person-tokens.json"] = file(CRED, 0o600);
}

test("the credential proxy holding people's tokens: its own store, a sign-in socket, and a server list and helper only root could change; no App key needed", () => {
  const { GITHUB_APP_PRIVATE_KEY_FILE, CATALOG_PATH, ...noApp } = PROXY_ENV;
  assert.deepEqual(proxyProblems(withPerson, { env: { ...PROXY_ENV, ...PERSON_ENV } }), [], "beside the App");
  assert.deepEqual(proxyProblems(withPerson, { env: { ...noApp, ...PERSON_ENV } }), [], "for sign-in alone");
  some(proxyProblems(withPerson, { env: noApp }), /GITHUB_APP_PRIVATE_KEY_FILE unset/);
  const person = (change, env = {}) => proxyProblems((f) => { withPerson(f); change(f); }, { env: { ...noApp, ...PERSON_ENV, ...env } });
  some(person((f) => { f["/var/lib/gas-cred"] = dir(CRED, 0o750); }), /CREDENTIAL_PERSON_STORE: \/var\/lib\/gas-cred is open to group or others/);
  some(person((f) => { f["/var/lib/gas-cred"] = dir(GAS, 0o700); }), /CREDENTIAL_PERSON_STORE: \/var\/lib\/gas-cred is owned by uid 990/);
  some(person((f) => { f["/var/lib/gas-cred/person-tokens.json"] = file(CRED, 0o640); }), /person-tokens\.json is open to group or others/);
  some(person((f) => { delete f["/var/lib/gas-cred"]; }), /CREDENTIAL_PERSON_STORE: \/var\/lib\/gas-cred is missing/);
  assert.deepEqual(person((f) => { delete f["/var/lib/gas-cred/person-tokens.json"]; }), [], "no store file until someone signs in");
  some(person((f) => { f["/etc/gas/mcp-servers.json"] = file(DESK); }), /GAS_MCP_SERVERS: .* owned by uid 1000/);
  some(person((f) => { f["/opt/gas/bin/gas-peercred"] = file(GAS, 0o755); }), /GAS_PEERCRED_BIN: .* owned by uid 990/);
  some(person(() => {}, { GAS_PEERCRED_BIN: "" }), /GAS_PEERCRED_BIN unset/);
  some(person(() => {}, { CREDENTIAL_SIGNIN_SOCK: "" }), /CREDENTIAL_SIGNIN_SOCK unset/);
  some(person(() => {}, { CREDENTIAL_SIGNIN_SOCK: "/home/test/signin.sock" }), /CREDENTIAL_SIGNIN_SOCK: \/home\/test is owned by uid 1000/);
  some(person(() => {}, { GAS_MCP_SERVERS: "" }), /GAS_MCP_SERVERS unset/);
});

test("the credential proxy under GAS_LAYOUT=user warns about the App key; under system it refuses with the fix", () => {
  const lines = [];
  const proxy = { component: "credential-proxy", checks: credentialProxyLayoutProblems, exposes: "change GAS code and read the GitHub App key" };
  enforceLayout({ ...proxy, env: { GAS_LAYOUT: "user" }, io: host({ uid: DESK }), log: (m) => lines.push(m) });
  assert.match(lines.join("\n"), /\[credential-proxy\] GAS_LAYOUT=user: unprotected\. Anything running as test can change GAS code and read the GitHub App key/);
  assert.equal(enforceLayout({ ...proxy, env: PROXY_ENV, io: host({ uid: CRED }), log: () => {} }).layout, "system");
  assert.throws(() => enforceLayout({ ...proxy, env: PROXY_ENV, io: host({ uid: GAS }) }), (e) => /running as the gateway's account/.test(e.message) && e.message.includes(LAYOUT_FIX));
});

const BROKERED_ENV = (({ LEDGER_TPM_AUTH_FILE, LEDGER_TPM_PUBKEY_FILE, ...rest }) => ({
  ...rest,
  GAS_BROKER_SOCKET: "/run/gas-broker/gateway.sock",
}))(ENV);

/** The gateway once its ledger moved to the broker: the old path holds the tombstone. */
function brokeredGateway(change = () => {}) {
  const files = installed();
  files["/var/lib/gas/audit.db"] = file(0, 0o444);
  delete files["/var/lib/gas/audit.db-wal"];
  change(files);
  return systemLayoutProblems(BROKERED_ENV, host({ files }));
}

const BROKER_ENV = {
  GATEWAY_UID: String(GAS),
  BROKER_AUDIT_DB: "/var/lib/gas-broker/audit.db",
  BROKER_GATEWAY_SOCKET: "/run/gas-broker/gateway.sock",
  BROKER_HELPER_SOCKET: "/run/gas-broker/helper.sock",
  BROKER_PROXY_SOCKET: "/run/gas-broker/proxy.sock",
  BROKER_APPROVER_SOCKET: "/run/gas-broker/approver.sock",
  BROKER_GATEWAY_GID: "961",
  BROKER_HELPER_GID: "962",
  BROKER_PROXY_GID: "963",
  BROKER_APPROVER_GID: "965",
  AXIS_POLICY_DIR: "/opt/gas/stack/platforms/halo",
  LEDGER_TPM_AUTH_FILE: "/etc/gas/ledger-key.auth",
  LEDGER_TPM_PUBKEY_FILE: "/etc/gas/ledger-key.pub.pem",
};

function brokerProblems(change = () => {}, { env = BROKER_ENV, uid = BROKER, ...opts } = {}) {
  const files = installed();
  files["/etc/gas/ledger-key.auth"] = file(BROKER, 0o600);
  change(files);
  return brokerLayoutProblems(env, host({ files, uid, ...opts }));
}

test("a gateway with the broker has no ledger of its own, and a broker socket only the broker could plant", () => {
  assert.deepEqual(brokeredGateway(), []);
  some(brokeredGateway((f) => { f["/run/gas-broker"] = dir(GAS, 0o755); }), /GAS_BROKER_SOCKET: \/run\/gas-broker is this gateway's own/);
  some(brokeredGateway((f) => { delete f["/run/gas-broker"]; }), /GAS_BROKER_SOCKET: \/run\/gas-broker is missing/);
  some(brokeredGateway((f) => { f["/var/lib/gas"] = dir(GAS, 0o750); }), /state: \/var\/lib\/gas is open to group or others/);
});

test("the installed broker: its own ledger, key and sockets", () => {
  assert.deepEqual(brokerProblems(), []);
});

test("the broker refuses the gateway's account, and a ledger or key another account could open", () => {
  some(brokerProblems(() => {}, { uid: GAS }), /running as the gateway's account \(uid 990\)/);
  some(brokerProblems(() => {}, { env: { ...BROKER_ENV, GATEWAY_UID: "" } }), /GATEWAY_UID unset/);
  some(brokerProblems((f) => { f["/var/lib/gas-broker"] = dir(GAS, 0o700); }), /ledger: \/var\/lib\/gas-broker is owned by uid 990/);
  some(brokerProblems((f) => { f["/var/lib/gas-broker/audit.db"] = file(BROKER, 0o640); }), /audit\.db is open to group or others/);
  some(brokerProblems((f) => { f["/etc/gas/ledger-key.auth"] = file(GAS, 0o600); }), /LEDGER_TPM_AUTH_FILE: .* owned by uid 990/);
  const attested = { ...BROKER_ENV, GAS_ATTEST_AK_PUB_FILE: "/etc/gas/attest-ak.pub" };
  assert.deepEqual(brokerProblems((f) => { f["/etc/gas/attest-ak.pub"] = file(); }, { env: attested }), []);
  some(brokerProblems((f) => { f["/etc/gas/attest-ak.pub"] = file(DESK, 0o644); }, { env: attested }), /GAS_ATTEST_AK_PUB_FILE: .*uid 1000/);
});

test("each broker socket is open to its one client; a group two services share is refused", () => {
  const widen = (line, who) => GROUP.replace(line, `${line},${who}`);
  some(
    brokerProblems(() => {}, { group: widen("gas-broker-gateway:x:961:gas-broker,gas", "gas-sandbox") }),
    /gas-sandbox is in group gas-broker-gateway, so it could use that socket/,
  );
  some(
    brokerProblems(() => {}, { group: widen("gas-broker-helper:x:962:gas-broker,gas-sandbox", "gas") }),
    /group gas-broker-helper holds gas-sandbox, gas; it is for one client/,
  );
  some(
    brokerProblems(() => {}, { group: widen("gas-broker-proxy:x:963:gas-broker,gas-cred", "gas-sql") }),
    /group gas-broker-proxy holds gas-cred, gas-sql; it is for one client/,
  );
  some(brokerProblems(() => {}, { env: { ...BROKER_ENV, BROKER_PROXY_GID: "" } }), /BROKER_PROXY_GID unset/);
  some(brokerProblems(() => {}, { env: { ...BROKER_ENV, BROKER_APPROVER_GID: "" } }), /BROKER_APPROVER_GID unset/);
  some(
    brokerProblems(() => {}, { group: widen("gas-broker-approver:x:965:gas-broker,gas-approver", "gas") }),
    /group gas-broker-approver holds gas-approver, gas; it is for one client/,
  );
  some(brokerProblems((f) => { f["/run/gas-broker"] = dir(DESK, 0o755); }), /BROKER_GATEWAY_SOCKET: \/run\/gas-broker is owned by uid 1000/);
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
