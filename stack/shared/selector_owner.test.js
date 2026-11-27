// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { listenerUids, selectorOwnerRefusal, selectorUid } from "./selector_owner.js";

const HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
const row = (local, st, uid) => `   0: ${local} 00000000:0000 ${st} 00000000:00000000 00:00000000 00000000 ${uid} 0 4242 1 0 100 0 0 10 0`;
const LEMONADE_V4 = row("0100007F:33F9", "0A", 999);
const LEMONADE_V6 = row("00000000000000000000000001000000:33F9", "0A", 999);

/** A read over these /proc/net tables; a table left out cannot be read. */
const tables = (byName) => (file) => {
  if (!(file in byName)) throw Object.assign(new Error(`ENOENT ${file}`), { code: "ENOENT" });
  return [HEAD, ...byName[file]].join("\n") + "\n";
};
const URL_ = "http://127.0.0.1:13305";
const env = { AXIS_SELECTOR_UID: "999" };

test("the selector is asked while every listener on its port is the account named", () => {
  const read = tables({ "/proc/net/tcp": [LEMONADE_V4], "/proc/net/tcp6": [LEMONADE_V6] });
  assert.equal(selectorOwnerRefusal(env, URL_, { read }), null);
  assert.deepEqual([...listenerUids(13305, { read })], [999]);
});

test("a port another account also holds is refused, on either table", () => {
  const squatter = row("00000000000000000000000000000000:33F9", "0A", 1000);
  const read = tables({ "/proc/net/tcp": [LEMONADE_V4], "/proc/net/tcp6": [squatter] });
  assert.match(selectorOwnerRefusal(env, URL_, { read }), /port 13305 is held by uid 1000, not AXIS_SELECTOR_UID=999/);
});

test("nothing listening is refused; connections and other ports do not count", () => {
  const read = tables({
    "/proc/net/tcp": [row("0100007F:33F9", "01", 999), row("0100007F:1F90", "0A", 999)],
    "/proc/net/tcp6": [],
  });
  assert.match(selectorOwnerRefusal(env, URL_, { read }), /nothing listens on the selector's port 13305/);
  assert.match(selectorOwnerRefusal(env, "http://[::1]:13305/api/v1", { read }), /port 13305/);
});

test("a client connection from another account on the port is not a listener", () => {
  const read = tables({ "/proc/net/tcp": [LEMONADE_V4, row("0100007F:33F9", "01", 1000)] });
  assert.equal(selectorOwnerRefusal(env, URL_, { read }), null);
});

test("unreadable tables are an error, not an empty port", () => {
  assert.throws(() => selectorOwnerRefusal(env, URL_, { read: tables({}) }), /cannot read \/proc\/net\/tcp/);
  assert.equal(selectorOwnerRefusal(env, URL_, { read: tables({ "/proc/net/tcp6": [LEMONADE_V6] }) }), null);
});

test("unset asks without a check; a value that is not a uid is an error", () => {
  const read = () => assert.fail("no table is read without AXIS_SELECTOR_UID");
  assert.equal(selectorOwnerRefusal({}, URL_, { read }), null);
  assert.equal(selectorUid({ AXIS_SELECTOR_UID: " 0 " }), 0);
  for (const bad of ["lemonade", "-1", "9 9", "1e3"]) {
    assert.throws(() => selectorUid({ AXIS_SELECTOR_UID: bad }), /is not a uid/);
  }
});

test("the default port follows the URL's scheme", () => {
  const read = tables({ "/proc/net/tcp": [row("0100007F:0050", "0A", 999)] });
  assert.equal(selectorOwnerRefusal(env, "http://localhost/", { read }), null);
  assert.match(selectorOwnerRefusal(env, "https://localhost/", { read }), /port 443/);
});
