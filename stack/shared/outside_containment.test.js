// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFile, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  SYSTEM_PROTECTED,
  containmentFields,
  containmentProblems,
  effectiveLimits,
  entryDigest,
  loadOutsideLimits,
  overlaps,
  parseHost,
  productionOutsideReasons,
  protectedPaths,
  stdioContainment,
  stdioEntryOf,
} from "./outside_containment.js";
import { digestFile, pinnedDigest } from "./policy_digest.js";

const HALO = join(dirname(fileURLToPath(import.meta.url)), "../platforms/halo");
const LIMITS = loadOutsideLimits(HALO);
const LAUNCHER = { GAS_MCP_LAUNCHER_SOCKET: "/run/gas-mcp/launcher.sock", GAS_MCP_LAUNCHER_TOKEN_FILE: "/etc/gas-mcp/launcher.token" };
const entry = (over = {}) => ({
  name: "qa",
  command: "/opt/mcp/qa/bin/node",
  args: ["/opt/mcp/qa/server.mjs"],
  env: { QA_REGION: "eu" },
  cwd: null,
  contain: true,
  read: ["/opt/mcp/qa"],
  hosts: [],
  limits: null,
  ...over,
});
const problems = (over, opts = {}) => containmentProblems(entry(over), { limits: LIMITS, platform: "linux", ...opts });

test("overlaps: the same path, or one inside the other; a sibling with a longer name is not", () => {
  assert.ok(overlaps("/var/lib/gas", "/var/lib/gas"));
  assert.ok(overlaps("/var/lib/gas/audit.db", "/var/lib/gas"));
  assert.ok(overlaps("/var/lib", "/var/lib/gas/audit.db"));
  assert.ok(overlaps("/", "/opt/mcp"), "the root holds everything");
  assert.ok(overlaps("/opt/mcp/", "/opt/mcp"));
  assert.ok(!overlaps("/var/lib/gas-broker", "/var/lib/gas"));
  assert.ok(!overlaps("/opt/mcp/qa", "/opt/mcp/qb"));
});

test("parseHost: names and addresses with a port; this machine's and link-local addresses are refused", () => {
  assert.deepEqual(parseHost("api.example.com:443"), { host: "api.example.com", port: 443 });
  assert.deepEqual(parseHost("API.Example.com:8443"), { host: "api.example.com", port: 8443 });
  assert.deepEqual(parseHost("10.1.2.3:9000"), { host: "10.1.2.3", port: 9000 });
  assert.deepEqual(parseHost("[2001:db8::1]:443"), { host: "2001:db8::1", port: 443 });
  for (const bad of ["127.0.0.1:13400", "0.0.0.0:80", "169.254.169.254:80", "[::1]:443", "[fe80::1]:22", "localhost:8080", "x.localhost:80", "[::ffff:127.0.0.1]:80", "224.0.0.1:5353"]) {
    assert.ok(parseHost(bad).problem, bad);
  }
  for (const bad of ["example.com", "example.com:0", "example.com:70000", "ex ample.com:80", "300.1.1.1:80", ":443"]) {
    assert.ok(parseHost(bad).problem, bad);
  }
});

test("containmentFields: shape errors throw; an HTTP server takes none of them", () => {
  const f = containmentFields({ name: "qa", command: "/x", read: ["/opt"], hosts: ["a.example:443"], limits: { tasks: 8 } }, 0, "qa");
  assert.deepEqual(f, { contain: true, read: ["/opt"], hosts: ["a.example:443"], limits: { tasks: 8 } });
  assert.equal(containmentFields({ name: "qa", command: "/x", contain: false }, 0, "qa").contain, false);
  assert.throws(() => containmentFields({ command: "/x", contain: "no" }, 0, "qa"), /contain must be true or false/);
  assert.throws(() => containmentFields({ command: "/x", read: "/opt" }, 0, "qa"), /read must be a list of strings/);
  assert.throws(() => containmentFields({ command: "/x", hosts: [443] }, 0, "qa"), /hosts must be a list of strings/);
  assert.throws(() => containmentFields({ command: "/x", limits: { disk: 1 } }, 0, "qa"), /limits has no disk/);
  assert.throws(() => containmentFields({ command: "/x", limits: { tasks: "8" } }, 0, "qa"), /limits.tasks must be a number/);
  assert.equal(containmentFields({ url: "https://x.example/mcp" }, 0, "docs"), null);
  for (const key of ["contain", "read", "hosts", "limits", "env", "cwd", "args"]) {
    assert.throws(() => containmentFields({ url: "https://x.example/mcp", [key]: [] }, 0, "docs"), new RegExp(`${key} is for stdio servers only`));
  }
  for (const key of ["auth", "oauth"]) {
    assert.throws(() => containmentFields({ command: "/x", [key]: "person" }, 0, "qa"), new RegExp(`${key} is for HTTP servers only`));
  }
});

test("a well-formed entry can be contained on Linux, and only there", () => {
  assert.deepEqual(problems({}), []);
  assert.deepEqual(problems({ command: "/usr/bin/python3", read: ["/opt/mcp/qa"] }), [], "a command under the system directories");
  assert.deepEqual(problems({}, { platform: "win32" }), ["only Linux contains a stdio server"]);
});

test("what cannot be contained: a long name, cwd, a relative or unnormalized path, a command outside its paths", () => {
  assert.match(problems({ name: "a".repeat(25) }).join(), /longer than 24 characters/);
  assert.match(problems({ cwd: "/opt/mcp/qa" }).join(), /runs in its state folder/);
  assert.match(problems({ read: ["opt/mcp"] }).join(), /absolute, normalized path/);
  assert.match(problems({ read: ["/opt/mcp/../etc"] }).join(), /absolute, normalized path/);
  assert.match(problems({ command: "node" }).join(), /command must be an absolute/);
  assert.match(problems({ command: "/home/alice/bin/server", read: ["/opt/mcp/qa"] }).join(), /not under its read paths or the system directories/);
});

test("a read path over GAS's state, the home or the kernel's files is refused", () => {
  const protect = ["/srv/gw", "/home/alice", ...SYSTEM_PROTECTED];
  for (const [read, hit] of [
    [["/srv"], "/srv/gw"],
    [["/srv/gw/state"], "/srv/gw"],
    [["/home"], "/home/alice"],
    [["/etc"], "/etc/gas"],
    [["/var/lib/gas"], "/var/lib/gas"],
    [["/run"], "/run/gas-broker"],
    [["/proc"], "/proc"],
    [["/"], "/srv/gw"],
  ]) {
    const p = problems({ read, command: "/usr/bin/node" }, { protect });
    assert.ok(p.some((x) => x.includes(`overlaps ${hit}`)), `${read}: ${p}`);
  }
  assert.deepEqual(problems({ read: ["/var/lib/gas-tools"], command: "/var/lib/gas-tools/server" }, { protect }), []);
});

test("env: names only, and not what GAS or AXIS's proxy sets", () => {
  assert.match(problems({ env: { "BAD-NAME": "x" } }).join(), /not a variable name/);
  for (const k of ["HOME", "TMPDIR", "USER", "HTTPS_PROXY", "http_proxy", "NO_PROXY"]) {
    assert.match(problems({ env: { [k]: "x" } }).join(), /is set by GAS/, k);
  }
  assert.deepEqual(problems({ env: { PATH: "/opt/mcp/qa/bin:/usr/bin", NODE_OPTIONS: "--max-old-space-size=512" } }), []);
});

test("hosts and limits are checked like the rest", () => {
  assert.match(problems({ hosts: ["127.0.0.1:18970"] }).join(), /hosts: 127.0.0.1:18970 is a loopback/);
  assert.deepEqual(problems({ hosts: ["api.example.com:443", "10.0.0.5:8443"] }), []);
  assert.match(problems({ limits: { tasks: LIMITS.max.tasks + 1 } }).join(), /above the maximum/);
  assert.match(problems({ limits: { memory_mb: 0 } }).join(), /memory_mb must be a positive integer/);
  assert.match(containmentProblems(entry(), { limits: { ok: false, reason: "outside_limits_mismatch" }, platform: "linux" }).join(), /outside_limits_mismatch/);
});

test("the platform's limits pass their pin; an entry may lower them, not pass the maximum", async () => {
  assert.equal(LIMITS.ok, true, LIMITS.error);
  assert.deepEqual(effectiveLimits(null, LIMITS).limits, LIMITS.defaults);
  assert.deepEqual(effectiveLimits({ memory_mb: 512 }, LIMITS).limits, { ...LIMITS.defaults, memory_mb: 512 });
  assert.ok(effectiveLimits({ cpus: LIMITS.max.cpus * 2 }, LIMITS).problems);
  const dir = await mkdtemp(join(tmpdir(), "outside-limits-"));
  try {
    assert.equal(loadOutsideLimits(dir).reason, "outside_limits_missing");
    await copyFile(join(HALO, "outside-mcp-limits.yaml"), join(dir, "outside-mcp-limits.yaml"));
    assert.equal(loadOutsideLimits(dir).reason, "outside_limits_skipped", "no pin, no limits");
    await writeFile(join(dir, "outside-mcp-limits.digest"), `sha256:${"0".repeat(64)}\n`);
    assert.equal(loadOutsideLimits(dir).reason, "outside_limits_mismatch");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the base policy passes its pin", () => {
  const base = join(HALO, "axis-policy-outside-mcp.yaml");
  assert.equal(digestFile(base), pinnedDigest(join(HALO, "axis-policy-outside-mcp.digest")));
});

test("protectedPaths: the ledger's folder, every path setting, the server list, the home and GAS's system folders", () => {
  const env = {
    AUDIT_DB: "/srv/gw/audit.db",
    AXIS_STATE_ROOT: "/srv/state",
    AXIS_WORKSPACE: "/srv/work",
    DEFENSECLAW_TOKEN_FILE: "/srv/dc/token",
    GAS_BROKER_SOCKET: "/run/gas-broker/gateway.sock",
    AXIS_CATALOG: "/srv/catalog/c.json",
    GAS_MCP_SERVERS: "/srv/mcp.json",
    LD_LIBRARY_PATH: "/a:/b",
    FRONTIER_AUTH_KEY: "not-a-path",
  };
  const p = protectedPaths(env, { home: "/home/alice", cwd: "/srv/gw" });
  for (const want of ["/srv/gw", "/srv/state", "/srv/work", "/srv/dc/token", "/run/gas-broker/gateway.sock", "/srv/catalog/c.json", "/srv/catalog/c.digest", "/srv/mcp.json", "/home/alice", ...SYSTEM_PROTECTED]) {
    assert.ok(p.includes(want), want);
  }
  assert.ok(!p.some((x) => x.includes(":")), "lists are not paths");
  assert.ok(protectedPaths({ AUDIT_DB: "audit.db" }, { home: "/home/alice", cwd: "/srv/run" }).includes("/srv/run"), "a relative ledger: its folder from the cwd");
});

test("entryDigest: the same entry gives the same digest; what runs and how it is held change it", () => {
  const d = entryDigest(entry());
  assert.match(d, /^sha256:[0-9a-f]{64}$/);
  assert.equal(entryDigest(entry({ env: { QA_REGION: "eu" }, trusted: true })), d, "trust is not containment");
  for (const over of [{ args: [] }, { env: { QA_REGION: "us" } }, { read: ["/opt"] }, { hosts: ["a.example:443"] }, { limits: { tasks: 8 } }, { command: "/opt/mcp/qa/bin/node2" }]) {
    assert.notEqual(entryDigest(entry(over)), d, JSON.stringify(over));
  }
  assert.equal(entryDigest({ ...entry(), env: { B: "2", A: 1 } }), entryDigest({ ...entry(), env: { A: "1", B: "2" } }));
});

test("stdioContainment: contained through the launcher, refused, or beside the gateway when it says so", () => {
  const env = { ...LAUNCHER, AUDIT_DB: "/srv/gw/audit.db", AXIS_POLICY_DIR: HALO };
  const ok = stdioContainment(entry(), env, { platform: "linux", home: "/home/alice", cwd: "/srv/gw" });
  assert.deepEqual([ok.mode, ok.digest, ok.limits], ["launcher", entryDigest(entry()), LIMITS.defaults]);
  assert.deepEqual(stdioContainment(entry({ contain: false }), {}, { platform: "win32" }), { mode: "none" });
  const none = stdioContainment(entry(), { AUDIT_DB: "/srv/gw/audit.db", AXIS_POLICY_DIR: HALO }, { platform: "linux", home: "/home/alice", cwd: "/srv/gw" });
  assert.deepEqual([none.mode, none.problems], ["refused", ["no launcher: GAS_MCP_LAUNCHER_SOCKET is not set"]]);
  const noToken = stdioContainment(entry(), { GAS_MCP_LAUNCHER_SOCKET: "/run/gas-mcp/launcher.sock", AXIS_POLICY_DIR: HALO }, { platform: "linux", home: "/home/alice", cwd: "/srv/gw" });
  assert.match(noToken.problems.join(), /GAS_MCP_LAUNCHER_TOKEN_FILE/);
  const ledger = stdioContainment(entry({ read: ["/srv"], command: "/srv/mcp/server" }), env, { platform: "linux", home: "/home/alice", cwd: "/srv/gw" });
  assert.match(ledger.problems.join(), /overlaps \/srv\/gw/);
});

test("stdioEntryOf: the fields every reader digests the same way", () => {
  const e = stdioEntryOf({ name: "qa", command: "/opt/q/node", args: [1, "x"], env: { A: "1" }, read: ["/opt/q"], trusted: true });
  assert.deepEqual(e, { name: "qa", command: "/opt/q/node", args: ["1", "x"], env: { A: "1" }, cwd: null, contain: true, read: ["/opt/q"], hosts: [], limits: null });
});

test("production: every stdio entry contained, none with contain false; HTTP entries are not its concern", () => {
  const list = (servers) => ({ ...LAUNCHER, AXIS_POLICY_DIR: HALO, AUDIT_DB: "/srv/gw/audit.db", GAS_MCP_SERVERS: JSON.stringify(servers) });
  const qa = { name: "qa", command: "/opt/mcp/qa/bin/node", args: ["/opt/mcp/qa/server.mjs"], read: ["/opt/mcp/qa"] };
  const opts = { platform: "linux", home: "/home/alice", cwd: "/srv/gw" };
  assert.deepEqual(productionOutsideReasons(list([qa, { name: "docs", url: "https://docs.example/mcp" }]), opts), []);
  assert.match(productionOutsideReasons(list([{ ...qa, contain: false }]), opts).join(), /contain is false/);
  assert.match(productionOutsideReasons(list([{ ...qa, cwd: "/tmp" }]), opts).join(), /qa cannot be contained: cwd/);
  assert.match(productionOutsideReasons({ ...list([qa]), GAS_MCP_LAUNCHER_SOCKET: "" }, opts).join(), /no launcher/);
  assert.match(productionOutsideReasons(list([qa]), { ...opts, platform: "win32" }).join(), /only Linux/);
  assert.match(productionOutsideReasons({ GAS_MCP_SERVERS: "{" }, opts).join(), /GAS_MCP_SERVERS:/);
  assert.deepEqual(productionOutsideReasons({}, opts), []);
});
