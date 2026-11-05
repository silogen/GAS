// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";

import { loadOutsideLimits } from "../shared/outside_containment.js";
import { composePolicy, containedEntries, installProblems } from "./install_config.mjs";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "../platforms/halo");
const BASE = readFileSync(join(HALO, "axis-policy-outside-mcp.yaml"), "utf8");
const LIMITS = loadOutsideLimits(HALO);
const qa = { name: "qa", command: "/opt/mcp/qa/bin/node", args: ["/opt/mcp/qa/server.mjs"], read: ["/opt/mcp/qa"] };

test("containedEntries: the stdio entries that do not say contain: false", () => {
  const list = [qa, { ...qa, name: "loose", contain: false }, { name: "docs", url: "https://docs.example/mcp" }];
  assert.deepEqual(containedEntries(list).map((e) => e.name), ["qa"]);
  assert.throws(() => containedEntries({}), /must be a JSON list/);
  assert.throws(() => containedEntries([{ ...qa, read: "/opt" }]), /read must be a list/);
});

test("installProblems: the home, GAS's folders and --protect paths are out of reach; a clean entry has none", () => {
  const entries = containedEntries([qa]);
  assert.deepEqual(installProblems(entries, { home: "/home/alice", limits: LIMITS }), []);
  const home = containedEntries([{ ...qa, command: "/home/alice/mcp/node", read: ["/home/alice/mcp"] }]);
  assert.match(installProblems(home, { home: "/home/alice", limits: LIMITS }).join(), /qa: read: \/home\/alice\/mcp overlaps \/home\/alice/);
  const etc = containedEntries([{ ...qa, command: "/usr/bin/node", read: ["/etc"] }]);
  assert.match(installProblems(etc, { limits: LIMITS }).join(), /overlaps \/etc\/gas/);
  const ledger = containedEntries([{ ...qa, command: "/srv/x/node", read: ["/srv"] }]);
  assert.match(installProblems(ledger, { protect: ["/srv/gw/audit.db"], limits: LIMITS }).join(), /overlaps \/srv\/gw\/audit.db/);
});

test("composePolicy without hosts: the base, its paths, its run folder, its account, and no network", () => {
  const [e] = containedEntries([{ ...qa, read: ["/opt/mcp/qa", "/opt/node-22"] }]);
  const present = new Set(["/usr", "/lib", "/bin", "/etc/ssl", "/etc/passwd", "/etc/ld.so.cache", "/dev/null", "/dev/zero", "/dev/urandom"]);
  const doc = parseYaml(composePolicy(BASE, e, { exists: (p) => present.has(p) }));
  assert.equal(doc.name, "outside-mcp-qa");
  assert.deepEqual(doc.filesystem.read_only, ["/usr", "/lib", "/bin", "/etc/ssl", "/etc/passwd", "/etc/ld.so.cache", "/dev/urandom", "/opt/mcp/qa", "/opt/node-22"]);
  assert.deepEqual(doc.filesystem.read_write, ["/dev/null", "/dev/zero", "/run/gas-mcp/qa"]);
  assert.equal(doc.filesystem.compatibility, "hard_requirement");
  assert.equal(doc.process.run_as_user, "gas-mcp-qa");
  assert.deepEqual(doc.process.blocked_syscalls, ["ptrace", "mount", "bpf", "io_uring_setup"]);
  assert.deepEqual(doc.network, { mode: "block" });
  assert.equal(doc.filesystem.deny, undefined, "nothing is granted that a deny would have to carve out");
});

test("composePolicy with hosts: AXIS's proxy, those hosts its only endpoints", () => {
  const [e] = containedEntries([{ ...qa, hosts: ["api.example.com:443", "10.0.0.5:8443"] }]);
  const doc = parseYaml(composePolicy(BASE, e, { exists: () => true }));
  assert.deepEqual(doc.network, {
    mode: "proxy",
    policies: [{ name: "qa", endpoints: [{ host: "api.example.com", port: 443 }, { host: "10.0.0.5", port: 8443 }] }],
  });
});
