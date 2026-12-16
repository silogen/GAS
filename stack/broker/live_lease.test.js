// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// liveLease (checks.js): a lease and every ancestor ACTIVE, and with `now`,
// none of them past its expiry, whether or not the sweep has marked it.

import { test } from "node:test";
import assert from "node:assert/strict";

import { liveLease } from "./checks.js";

const NOW = 1_000_000;
const ledger = (rows) => ({ leases: () => new Map(rows.map((r) => [r.lease_id, { state: "ACTIVE", ...r }])) });
const chain = (over = {}) =>
  ledger([
    { lease_id: "root", expiry: NOW + 60, ...over.root },
    { lease_id: "turn", parent_lease_id: "root", expiry: NOW + 60, ...over.turn },
    { lease_id: "sub", parent_lease_id: "turn", expiry: NOW + 60, ...over.sub },
  ]);
const reason = (sink, opts) => liveLease(sink, "sub", opts).reason;

test("a chain inside its deadlines is live, with or without now", () => {
  assert.equal(liveLease(chain(), "sub", { now: NOW }).ok, true);
  assert.equal(liveLease(chain(), "sub").ok, true);
  assert.equal(liveLease(chain({ root: { expiry: null } }), "sub", { now: NOW }).ok, true, "a legacy root with no expiry yet");
});

test("with now, a lease or any ancestor at or past its expiry is refused while still ACTIVE", () => {
  assert.equal(reason(chain({ sub: { expiry: NOW } }), { now: NOW }), "lease_expired");
  assert.equal(reason(chain({ turn: { expiry: NOW - 1 } }), { now: NOW }), "parent_expired");
  assert.equal(reason(chain({ root: { expiry: NOW - 1 } }), { now: NOW }), "parent_expired");
  assert.equal(reason(chain({ root: { expiry: NOW - 1 } })), null, "without now, the state alone decides, as before");
});

test("a state other than ACTIVE is refused before any deadline is read", () => {
  assert.equal(reason(chain({ turn: { state: "REVOKED", expiry: NOW - 1 } }), { now: NOW }), "parent_not_active");
  assert.equal(reason(chain({ sub: { state: "EXPIRED" } }), { now: NOW }), "lease_not_active");
});
