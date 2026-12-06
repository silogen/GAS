// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A services egress item (catalog.js): the row's turns may leave servers
// running in their sandbox for the session's owner. It names nothing else.

import { test } from "node:test";
import assert from "node:assert/strict";

import { egressHasAudience, normalizeEgress } from "./catalog.js";

test("services is an audience on its own, as a name or an item with scopes", () => {
  assert.deepEqual(normalizeEgress(["services"]), [{ audience: "services", scopes: [] }]);
  const [item] = normalizeEgress([{ audience: "services", scopes: ["dev"] }]);
  assert.deepEqual(item, { audience: "services", scopes: ["dev"] });
  assert.deepEqual(normalizeEgress([item]), [item], "normalizing twice changes nothing");
  assert.equal(egressHasAudience([item], "services"), true);
  assert.equal(egressHasAudience(normalizeEgress([]), "services"), false, "a row without it has no services");
});

test("a services item that names a destination, a port or anything else is refused", () => {
  for (const field of ["repo", "remote", "ref", "port", "host", "max"]) {
    assert.throws(() => normalizeEgress([{ audience: "services", [field]: "x" }]), /services egress takes no/, field);
  }
});
