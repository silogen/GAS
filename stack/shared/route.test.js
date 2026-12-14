// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import { leastPrivileged } from "./route.js";

const web = (site) => ({ audience: "web", sites: [site], pages: "allow" });
const lease = (label, grant, turn = false) => ({ label, turn, grant: { project: "local", egress: [], axis: [], ...grant } });

test("leastPrivileged: none fits, none routed", () => {
  assert.equal(leastPrivileged([]), null);
});

test("leastPrivileged: the least privileged by envelope, then project, then egress", () => {
  const dev = lease("Development", { envelope: "ExecuteLocal", egress: [web("https://docs.python.org/3/")] }, true);
  const research = lease("Research", { envelope: "ReadOnly", egress: [web("https://docs.python.org/3/")] });
  assert.equal(leastPrivileged([dev, research]).pick, research, "ReadOnly before ExecuteLocal, though the turn's is ExecuteLocal");

  const publish = lease("Publish", { envelope: "WriteCapable", project: "publish" });
  const write = lease("Write", { envelope: "WriteCapable", project: "local" });
  assert.equal(leastPrivileged([publish, write]).pick, write, "local before publish");

  const one = lease("One", { envelope: "ReadOnly", egress: [web("https://a.test/")] });
  const both = lease("Both", { envelope: "ReadOnly", egress: [web("https://a.test/"), web("https://b.test/")] });
  assert.equal(leastPrivileged([both, one]).pick, one, "a set held in the other is smaller");
});

test("leastPrivileged: leases that grant the same go to the turn's own, else the first", () => {
  const a = lease("A", { envelope: "ReadOnly" });
  const b = lease("B", { envelope: "ReadOnly" });
  const turn = lease("T", { envelope: "ReadOnly" }, true);
  assert.equal(leastPrivileged([a, b, turn]).pick, turn);
  assert.equal(leastPrivileged([a, b]).pick, a);
});

test("leastPrivileged: two leases neither below the other are not routed; the call names a row", () => {
  const a = lease("A", { envelope: "ReadOnly", egress: [web("https://a.test/")] });
  const b = lease("B", { envelope: "ReadOnly", egress: [web("https://b.test/")] });
  assert.deepEqual(leastPrivileged([a, b]), { refused: "name_a_row", labels: ["A", "B"] });
  const below = lease("Below", { envelope: "ReadOnly", egress: [] });
  assert.equal(leastPrivileged([a, b, below]).pick, below, "one below both still routes");
  const unknown = lease("U", { envelope: "Root" });
  assert.equal(leastPrivileged([unknown, below]).refused, "name_a_row", "an envelope the order does not know is not routed");
});
