// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Lease cgroups against a fake cgroup v2 tree: plain directories and files
// where the kernel would have control files.

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  LeaseCgroups,
  hostLeaseSettler,
  leaseCgroupsForProcess,
  leaseLimitsDigest,
  leaseLimitsFor,
  ownCgroupPath,
  runHostLeaseCall,
  runInLeaseCgroup,
} from "../lease_cgroups.js";
import { HostLeaseCalls } from "../axis.js";
import { inSandboxDir } from "../session_sandbox.js";
import { leaseLimitsPath } from "../../../shared/lease_limits.js";
import { tmpPath } from "../../../shared/state_namespace.js";
import { digestFile } from "../../../shared/policy_digest.js";

const PID = 4242;
const SET = { tasks: 256, memory_mb: 8192, cpus: 4 };
const LIMITS = `version: 1
envelopes:
  ReadOnly: { tasks: 256, memory_mb: 8192, cpus: 4 }
  ExecuteLocal: { tasks: 2048, memory_mb: 32768, cpus: 16 }
`;

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "lease-cgroups-"));
  return Promise.resolve(fn(dir)).finally(() => rmSync(dir, { recursive: true, force: true }));
}

function fakeCgroup(root, rel, { controllers = "cpuset cpu io memory pids", procs = [] } = {}) {
  const dir = join(root, rel);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "cgroup.controllers"), `${controllers}\n`);
  writeFileSync(join(dir, "cgroup.procs"), procs.map(String).join("\n"));
  writeFileSync(join(dir, "cgroup.subtree_control"), "");
  return dir;
}

const read = (path) => readFileSync(path, "utf8");

/** A policy dir holding only lease-limits.yaml and its pin. */
function limitsDir(dir, text = LIMITS, { edit = null } = {}) {
  writeFileSync(leaseLimitsPath(dir), text);
  writeFileSync(join(dir, "lease-limits.digest"), `${digestFile(leaseLimitsPath(dir))}\n`);
  if (edit) writeFileSync(leaseLimitsPath(dir), edit(text));
  return dir;
}

test("ownCgroupPath reads the cgroup v2 line, nothing else", () => {
  assert.equal(ownCgroupPath("0::/user.slice/a.scope\n", "/sys/fs/cgroup"), join("/sys/fs/cgroup", "/user.slice/a.scope"));
  assert.equal(ownCgroupPath("12:pids:/user.slice\n1:name=systemd:/x\n"), null);
  assert.equal(ownCgroupPath("0::/user.slice/../../etc\n"), null);
  assert.equal(ownCgroupPath(""), null);
});

test("forProcess takes over its own cgroup when it is delegated to this process alone", () =>
  withDir((root) => {
    const own = fakeCgroup(root, "system.slice/gas-gateway.service", { procs: [PID] });
    const r = LeaseCgroups.forProcess({
      pid: PID,
      root,
      readSelf: () => "0::/system.slice/gas-gateway.service\n",
      scope: () => assert.fail("no user scope needed"),
    });
    assert.equal(r.cgroups.root, own, r.reason);
    assert.equal(read(join(own, "gateway", "cgroup.procs")), String(PID));
    assert.equal(read(join(own, "cgroup.subtree_control")), "+cpu +memory +pids");
  }));

test("forProcess asks for a user scope when its cgroup is shared, and leaves that one alone", () =>
  withDir((root) => {
    const session = fakeCgroup(root, "user.slice/session-3.scope", { procs: [1, PID] });
    const unit = `gas-leases-${PID}-abcdef.scope`;
    let self = "0::/user.slice/session-3.scope\n";
    const r = LeaseCgroups.forProcess({
      pid: PID,
      root,
      readSelf: () => self,
      scope: (pid) => {
        assert.equal(pid, PID);
        fakeCgroup(root, `user.slice/user@1000.service/app.slice/${unit}`, { procs: [PID] });
        self = `0::/user.slice/user@1000.service/app.slice/${unit}\n`;
        return unit;
      },
    });
    assert.equal(r.cgroups.root, join(root, `user.slice/user@1000.service/app.slice/${unit}`), r.reason);
    assert.equal(existsSync(join(session, "gateway")), false);
    assert.equal(read(join(session, "cgroup.subtree_control")), "");
  }));

test("forProcess says why when there is no delegated cgroup to be had", () =>
  withDir((root) => {
    fakeCgroup(root, "user.slice/session-3.scope", { procs: [1, PID] });
    fakeCgroup(root, "user.slice/session-4.scope", { controllers: "cpu pids", procs: [PID] });
    const noBus = () => {
      const e = new Error("Command failed: busctl");
      e.stderr = "Failed to connect to bus: No such file or directory\n";
      throw e;
    };
    const shared = LeaseCgroups.forProcess({ pid: PID, root, readSelf: () => "0::/user.slice/session-3.scope\n", scope: noBus });
    assert.equal(shared.cgroups, null);
    assert.match(shared.reason, /not this process's alone \(2 processes\)/);
    assert.match(shared.reason, /Failed to connect to bus/);
    const noMemory = LeaseCgroups.forProcess({ pid: PID, root, readSelf: () => "0::/user.slice/session-4.scope\n", scope: noBus });
    assert.match(noMemory.reason, /has no memory controller/);
    const noV2 = LeaseCgroups.forProcess({ pid: PID, root, readSelf: () => "1:name=systemd:/\n", scope: noBus });
    assert.match(noV2.reason, /no cgroup v2/);
  }));

test("procsFor makes the lease's cgroup with its limits, and no swap", () =>
  withDir((root) => {
    const cgroups = new LeaseCgroups(root);
    mkdirSync(join(root, "lease-L1"));
    writeFileSync(join(root, "lease-L1", "memory.swap.max"), "max");
    assert.equal(cgroups.procsFor("L1", SET), join(root, "lease-L1", "cgroup.procs"));
    assert.equal(read(join(root, "lease-L1", "pids.max")), "256");
    assert.equal(read(join(root, "lease-L1", "memory.max")), String(8192 * 1024 * 1024));
    assert.equal(read(join(root, "lease-L1", "cpu.max")), "400000 100000");
    assert.equal(read(join(root, "lease-L1", "memory.swap.max")), "0");

    cgroups.procsFor("L2", { tasks: 8, memory_mb: 64, cpus: 1.5 });
    assert.equal(read(join(root, "lease-L2", "cpu.max")), "150000 100000");
    assert.equal(existsSync(join(root, "lease-L2", "memory.swap.max")), false);

    assert.throws(() => cgroups.procsFor("../escape", SET), /lease id/);
  }));

test("release kills what is left in the lease's cgroup, then removes it; close releases every lease", () =>
  withDir(async (root) => {
    const cgroups = new LeaseCgroups(root);
    cgroups.procsFor("L1", SET);
    writeFileSync(join(root, "lease-L1", "cgroup.kill"), "");
    await cgroups.release("L1");
    assert.equal(read(join(root, "lease-L1", "cgroup.kill")), "1");

    const emptied = (id) => {
      cgroups.procsFor(id, SET);
      const dir = join(root, `lease-${id}`);
      for (const f of readdirSync(dir)) rmSync(join(dir, f));
      return dir;
    };
    const l2 = emptied("L2");
    await cgroups.release("L2");
    assert.equal(existsSync(l2), false);

    await cgroups.release("L2");
    await cgroups.release("never-made");
    const l3 = emptied("L3");
    const l4 = emptied("L4");
    await cgroups.close();
    assert.equal(existsSync(l3) || existsSync(l4), false);
  }));

test("release says whether the lease's cgroup emptied, once for every caller; quiet never kills", () =>
  withDir(async (root) => {
    const cgroups = new LeaseCgroups(root);
    const populated = (id, n) => writeFileSync(join(root, `lease-${id}`, "cgroup.events"), `populated ${n}\nfrozen 0\n`);
    cgroups.procsFor("L1", SET);
    populated("L1", 1);
    assert.equal(cgroups.idle("L1"), false);
    assert.equal(await cgroups.quiet("L1"), false);
    assert.equal(existsSync(join(root, "lease-L1", "cgroup.kill")), false);
    populated("L1", 0);
    assert.equal(cgroups.idle("L1"), true);
    assert.equal(cgroups.idle("never-made"), true);
    assert.equal(cgroups.idle("../escape"), false);

    // Its files stay, as a cgroup whose processes outlive the kill does.
    populated("L1", 1);
    const stuck = cgroups.release("L1");
    assert.equal(await cgroups.quiet("L1"), false);
    assert.equal(await stuck, false);
    assert.equal(await cgroups.release("L1"), false);
    // The processes end after the release gave up: quiet follows the cgroup,
    // not the release's first answer, or the work could never run again.
    populated("L1", 0);
    assert.equal(await cgroups.quiet("L1"), true);
    assert.equal(await cgroups.release("L1"), false, "a release still says what it found");

    cgroups.procsFor("L2", SET);
    for (const f of readdirSync(join(root, "lease-L2"))) rmSync(join(root, "lease-L2", f));
    assert.equal(await cgroups.release("L2"), true);
    assert.equal(await cgroups.quiet("L2"), true);
  }));

test("a host lease's leftover .axis-tmp goes once its cgroup empties, and its next call waits for that", () =>
  withDir(async (root) => {
    const tmp = tmpPath(join(root, "state"), "L1");
    const idle = { value: false };
    const cgroups = { procsFor: () => "/cg/lease-L1/cgroup.procs", idle: () => idle.value };
    const calls = new HostLeaseCalls({ graceMs: 5, settleMs: 200, pollMs: 5 });
    const cut = () => {
      mkdirSync(tmp, { recursive: true });
      writeFileSync(join(tmp, "scratch"), "x");
      return { code: 124 };
    };
    const call = (run) => runHostLeaseCall({ calls, leaseCgroups: cgroups, leaseId: "L1", values: SET, tmpdir: tmp, run });

    await call(cut);
    assert.equal(existsSync(tmp), true, "the cut call's command may still run in the cgroup");
    setTimeout(() => (idle.value = true), 30);
    let seen = null;
    await call(() => (seen = existsSync(tmp)));
    assert.equal(seen, false, "the next call starts once the leftover is gone");

    // The leftover of a lease whose cgroup never empties stays: its command still writes there.
    idle.value = false;
    await call(cut);
    await calls.cleared("L1");
    assert.equal(existsSync(tmp), true);
  }));

test("a host call waiting for its lease's leftover .axis-tmp never starts once the lease ended", () =>
  withDir(async (root) => {
    const tmp = tmpPath(join(root, "state"), "L1");
    const made = [];
    const cgroups = { procsFor: (id) => (made.push(id), `/cg/lease-${id}/cgroup.procs`), idle: () => true };
    const calls = new HostLeaseCalls({ graceMs: 30, settleMs: 200, pollMs: 5 });
    const call = (run) => runHostLeaseCall({ calls, leaseCgroups: cgroups, leaseId: "L1", values: SET, tmpdir: tmp, run });

    await call(() => {
      mkdirSync(tmp, { recursive: true });
      return { code: 124 };
    });
    let ran = false;
    const waiting = call(() => ((ran = true), { code: 0 }));
    calls.end("L1");
    const out = await waiting;
    assert.equal(ran, false, "AXIS never starts for the ended lease");
    assert.deepEqual(made, ["L1"], "its cgroup is not made again");
    assert.match(out.stderr, /lease_ended/);
    assert.notEqual(out.code, 0);

    assert.match((await call(() => ({ code: 0 }))).stderr, /lease_ended/, "nor does a later call");
  }));

test("without a cgroup, a host lease's leftover .axis-tmp goes once no call of the lease runs", () =>
  withDir(async (root) => {
    const tmp = tmpPath(join(root, "state"), "L1");
    const calls = new HostLeaseCalls({ graceMs: 5 });
    const call = (run) => runHostLeaseCall({ calls, leaseCgroups: null, leaseId: "L1", values: null, tmpdir: tmp, run });
    let release;
    const running = call(() => {
      mkdirSync(tmp, { recursive: true });
      return new Promise((resolve) => (release = resolve));
    });
    await new Promise((resolve) => setImmediate(resolve));
    // An overlapping call waits for the running one, then for its leftover to go.
    let seen = null;
    const next = call(() => ((seen = existsSync(tmp)), { code: 0 }));
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(seen, null, "it has not started");
    release({ code: 124 });
    await running;
    assert.equal((await next).code, 0);
    assert.equal(seen, false, "it started once the cut call's leftover was gone");

    // A clean stop removes its own; nothing is left to wait for.
    await call(() => ({ code: 0 }));
    assert.equal(existsSync(tmp), false);
  }));

test("hostLeaseSettler: a lease whose commands outlived its release is source_busy", async () => {
  const quiet = { value: false };
  const settler = hostLeaseSettler(() => ({ quiet: async () => quiet.value }));
  assert.deepEqual(await settler.settle("L1"), { current: false, inSandbox: false, error: "source_busy" });
  quiet.value = true;
  assert.deepEqual(await settler.settle("L1"), { current: true, inSandbox: false });
  assert.deepEqual(await hostLeaseSettler(() => null).settle("L1"), { current: true, inSandbox: false });
});

test("hostLeaseSettler without a cgroup: a running call is source_busy, a cut call's leftover is waited for", () =>
  withDir(async (root) => {
    const tmp = tmpPath(join(root, "state"), "L1");
    const calls = new HostLeaseCalls({ graceMs: 30 });
    const settler = hostLeaseSettler(() => null, () => calls);
    const call = (run) => runHostLeaseCall({ calls, leaseCgroups: null, leaseId: "L1", values: null, tmpdir: tmp, run });
    let release;
    const running = call(() => {
      mkdirSync(tmp, { recursive: true });
      return new Promise((resolve) => (release = resolve));
    });
    await new Promise((resolve) => setImmediate(resolve));
    assert.deepEqual(await settler.settle("L1"), { current: false, inSandbox: false, error: "source_busy" });

    release({ code: 124 });
    await running;
    calls.end("L1");
    const started = Date.now();
    const settled = await settler.settle("L1");
    assert.equal(settled.current, true);
    settled.release();
    assert.ok(Date.now() - started >= 25, "the cut call's command had its grace before the copy");
    assert.equal(existsSync(tmp), false);
  }));

test("hostLeaseSettler: a call that waited with the settle on a leftover starts only after the copy is released", () =>
  withDir(async (root) => {
    const tmp = tmpPath(join(root, "state"), "L1");
    const calls = new HostLeaseCalls({ graceMs: 30 });
    const settler = hostLeaseSettler(() => null, () => calls);
    const call = (run) => runHostLeaseCall({ calls, leaseCgroups: null, leaseId: "L1", values: null, tmpdir: tmp, run });
    await call(() => {
      mkdirSync(tmp, { recursive: true });
      return { code: 124 };
    });
    // The settle waits for the leftover first, then a call does: both resume together.
    const settling = settler.settle("L1");
    let ran = false;
    const next = call(() => {
      ran = true;
      return { code: 0 };
    });
    const settled = await settling;
    assert.equal(settled.current, true);
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(ran, false, "no call of the lease starts while its files are copied");
    settled.release();
    assert.equal((await next).code, 0);
    assert.equal(ran, true);
  }));

test("HostLeaseCalls: calls of one lease run one at a time, in the order they came; other leases do not wait", async () => {
  const calls = new HostLeaseCalls();
  const log = [];
  const releases = {};
  const call = (leaseId, name) =>
    calls.run({
      leaseId,
      call: () => (log.push(`start ${name}`), new Promise((resolve) => (releases[name] = () => (log.push(`end ${name}`), resolve(name))))),
      ended: () => "ended",
    });
  const tick = () => new Promise((resolve) => setImmediate(resolve));
  const done = [call("L1", "a"), call("L1", "b"), call("L1", "c"), call("L2", "x")];
  await tick();
  assert.deepEqual(log, ["start a", "start x"]);
  releases.a();
  await tick();
  releases.b();
  await tick();
  releases.c();
  releases.x();
  assert.deepEqual(await Promise.all(done), ["a", "b", "c", "x"]);
  assert.deepEqual(log, ["start a", "start x", "end a", "start b", "end b", "start c", "end c", "end x"]);
});

test("HostLeaseCalls: a call that fails lets the next one run; a lease that ends while calls wait runs none of them", async () => {
  const calls = new HostLeaseCalls();
  let fail;
  const failing = calls.run({ leaseId: "L1", call: () => new Promise((_, reject) => (fail = reject)), ended: () => "ended" });
  const next = calls.run({ leaseId: "L1", call: () => "ran", ended: () => "ended" });
  await new Promise((resolve) => setImmediate(resolve));
  fail(new Error("axis failed"));
  await assert.rejects(failing, /axis failed/);
  assert.equal(await next, "ran");

  let release;
  const running = calls.run({ leaseId: "L1", call: () => new Promise((resolve) => (release = resolve)), ended: () => "ended" });
  let started = 0;
  const waiting = [1, 2].map(() => calls.run({ leaseId: "L1", call: () => (started++, "ran"), ended: () => "ended" }));
  await new Promise((resolve) => setImmediate(resolve));
  calls.end("L1");
  release("first");
  assert.equal(await running, "first");
  assert.deepEqual(await Promise.all(waiting), ["ended", "ended"]);
  assert.equal(started, 0);
});

test("HostLeaseCalls: a held lease's call waits for every hold to be released", async () => {
  const calls = new HostLeaseCalls();
  const first = calls.hold("L1");
  const second = calls.hold("L1");
  let ran = false;
  const next = calls.run({ leaseId: "L1", call: async () => (ran = true), ended: () => "ended" });
  first();
  first();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(ran, false, "one hold is still there");
  second();
  assert.equal(await next, true);
  calls.end("L1");
  const release = calls.hold("L1");
  const ended = calls.run({ leaseId: "L1", call: async () => "ran", ended: () => "ended" });
  release();
  assert.equal(await ended, "ended", "a lease that ended while held starts nothing");
});

test("leaseLimitsFor: an envelope's pinned limits, none where the platform sets none or they are off", () =>
  withDir((dir) => {
    assert.deepEqual(leaseLimitsFor({ AXIS_POLICY_DIR: dir }, "ReadOnly"), { values: null, refused: null });
    const limited = limitsDir(dir);
    for (const envelope of ["ExecuteLocal", "WriteCapable"]) {
      assert.deepEqual(leaseLimitsFor({ AXIS_POLICY_DIR: limited }, envelope), {
        values: { tasks: 2048, memory_mb: 32768, cpus: 16 },
        refused: null,
      });
    }
    assert.deepEqual(leaseLimitsFor({ AXIS_POLICY_DIR: limited, GAS_LEASE_LIMITS: "off" }, "ReadOnly"), { values: null, refused: null });

    const edited = mkdtempSync(join(dir, "edited-"));
    limitsDir(edited, LIMITS, { edit: (t) => t.replace("tasks: 256", "tasks: 99999") });
    const mismatch = leaseLimitsFor({ AXIS_POLICY_DIR: edited }, "ReadOnly");
    assert.equal(mismatch.values, null);
    assert.match(mismatch.refused.stderr, /limits_unavailable.*lease_limits_mismatch/);
  }));

test("leaseLimitsFor: a row's limits lower the platform's for its lease, and the rows above it lower them too", () =>
  withDir((dir) => {
    const env = { AXIS_POLICY_DIR: limitsDir(dir) };
    const build = { label: "Build", envelope: "ExecuteLocal", limits: { cpus: 2, memory_mb: 4096 } };
    assert.deepEqual(leaseLimitsFor(env, "ExecuteLocal", { rows: [build] }), {
      values: { tasks: 2048, memory_mb: 4096, cpus: 2 },
      refused: null,
    });
    assert.deepEqual(
      leaseLimitsFor(env, "ReadOnly", { rows: [build] }).values,
      { tasks: 256, memory_mb: 4096, cpus: 2 },
      "a ReadOnly fallback is lowered by the row too, and never raised",
    );
    const parent = { label: "Work", envelope: "WriteCapable", limits: { tasks: 64, cpus: 8 } };
    assert.deepEqual(leaseLimitsFor(env, "ExecuteLocal", { rows: [build, parent] }).values, { tasks: 64, memory_mb: 4096, cpus: 2 });
    const none = { label: "Plain", envelope: "ExecuteLocal" };
    assert.deepEqual(leaseLimitsFor(env, "ExecuteLocal", { rows: [none] }).values, { tasks: 2048, memory_mb: 32768, cpus: 16 });
  }));

test("leaseLimitsFor refuses a row that asks more than the platform gives its envelope, or limits on a platform with none", () =>
  withDir((dir) => {
    const env = { AXIS_POLICY_DIR: limitsDir(dir) };
    const over = leaseLimitsFor(env, "ExecuteLocal", { rows: [{ label: "Big", envelope: "ExecuteLocal", limits: { memory_mb: 65536 } }] });
    assert.equal(over.values, null);
    assert.match(over.refused.stderr, /limits_unavailable.*catalog Big limits memory_mb 65536 is above this platform's 32768 for ExecuteLocal/);
    const roAsk = leaseLimitsFor(env, "ReadOnly", { rows: [{ label: "Look", envelope: "ReadOnly", limits: { cpus: 8 } }] });
    assert.match(roAsk.refused.stderr, /catalog Look limits cpus 8 is above this platform's 4 for ReadOnly/);
    const parentOver = leaseLimitsFor(env, "ExecuteLocal", {
      rows: [{ label: "Build", envelope: "ExecuteLocal", limits: { cpus: 2 } }, { label: "Work", envelope: "ExecuteLocal", limits: { tasks: 4096 } }],
    });
    assert.match(parentOver.refused.stderr, /catalog Work limits tasks 4096/, "a row above the lease is held to the platform too");

    const bare = mkdtempSync(join(dir, "bare-"));
    const row = { label: "Build", envelope: "ExecuteLocal", limits: { cpus: 2 } };
    const unset = leaseLimitsFor({ AXIS_POLICY_DIR: bare }, "ExecuteLocal", { rows: [row] });
    assert.equal(unset.values, null);
    assert.match(unset.refused.stderr, /limits_unavailable.*catalog Build sets limits and this platform sets none/);
    assert.deepEqual(leaseLimitsFor({ AXIS_POLICY_DIR: bare, GAS_LEASE_LIMITS: "off" }, "ExecuteLocal", { rows: [row] }), { values: null, refused: null });
    assert.deepEqual(leaseLimitsFor({ AXIS_POLICY_DIR: env.AXIS_POLICY_DIR, GAS_LEASE_LIMITS: "off" }, "ExecuteLocal", { rows: [row] }), {
      values: null,
      refused: null,
    });
  }));

test("leaseLimitsDigest: the limits file's digest where leases run under it, else null", () =>
  withDir((dir) => {
    assert.equal(leaseLimitsDigest({ AXIS_POLICY_DIR: dir }), null);
    const limited = limitsDir(dir);
    assert.equal(leaseLimitsDigest({ AXIS_POLICY_DIR: limited }), digestFile(leaseLimitsPath(limited)));
    assert.equal(leaseLimitsDigest({ AXIS_POLICY_DIR: limited, GAS_LEASE_LIMITS: "off" }), null);
  }));

test("runInLeaseCgroup runs the call in its lease's cgroup, or refuses it where it cannot be had", async () => {
  let asked = null;
  const cgroups = {
    procsFor: (leaseId, set) => {
      asked = { leaseId, set };
      return "/cg/lease-L1/cgroup.procs";
    },
  };
  const values = { tasks: 2048, memory_mb: 32768, cpus: 16 };
  assert.equal(await runInLeaseCgroup({ leaseCgroups: cgroups, leaseId: "L1", values, run: (p) => p }), "/cg/lease-L1/cgroup.procs");
  assert.deepEqual(asked, { leaseId: "L1", set: values });
  assert.deepEqual(await runInLeaseCgroup({ leaseCgroups: null, leaseId: "L1", values: null, run: (p) => ({ p }) }), { p: null });

  const never = () => assert.fail("the command ran");
  const noCgroups = await runInLeaseCgroup({ leaseCgroups: null, leaseId: "L1", values, run: never });
  assert.match(noCgroups.stderr, /limits_unavailable/);
  const denied = await runInLeaseCgroup({
    leaseCgroups: {
      procsFor: () => {
        throw Object.assign(new Error("denied"), { code: "EACCES" });
      },
    },
    leaseId: "L1",
    values,
    run: never,
  });
  assert.match(denied.stderr, /limits_unavailable.*EACCES/);
});

test("leaseCgroupsForProcess: needed only where host AXIS runs calls under limits", () =>
  withDir((dir) => {
    const limited = limitsDir(dir);
    let asked = 0;
    const forProcess = () => {
      asked += 1;
      return { cgroups: "cg", reason: "ok" };
    };
    assert.equal(leaseCgroupsForProcess({ AXIS_POLICY_DIR: limited, SANDBOX_SOCKET: "/run/s.sock" }, { forProcess }).required, false);
    assert.equal(leaseCgroupsForProcess({ AXIS_POLICY_DIR: limited, SANDBOX_PROFILE: "high_assurance" }, { forProcess }).required, false);
    assert.equal(leaseCgroupsForProcess({ AXIS_POLICY_DIR: limited, GAS_LEASE_LIMITS: "off" }, { forProcess }).required, false);
    assert.equal(asked, 0);
    assert.deepEqual(leaseCgroupsForProcess({ AXIS_POLICY_DIR: limited }, { forProcess }), { cgroups: "cg", reason: "ok", required: true });
    assert.equal(asked, 1);

    const edited = mkdtempSync(join(dir, "edited-"));
    limitsDir(edited, LIMITS, { edit: (t) => t.replace("cpus: 4", "cpus: 32") });
    const refused = leaseCgroupsForProcess({ AXIS_POLICY_DIR: edited }, { forProcess });
    assert.equal(refused.required, true);
    assert.equal(refused.cgroups, null);
    assert.match(refused.reason, /lease_limits_mismatch/);
    assert.equal(asked, 1);
  }));

test("a host call never starts on a lease whose latest files a session sandbox holds", () =>
  withDir(async (root) => {
    const stateRoot = join(root, "state");
    mkdirSync(stateRoot, { recursive: true });
    const calls = new HostLeaseCalls({ graceMs: 5 });
    let ran = 0;
    const call = () =>
      runHostLeaseCall({ calls, leaseCgroups: null, leaseId: "L1", values: null, tmpdir: null, stateRoot, run: () => (ran++, { code: 0 }) });
    mkdirSync(inSandboxDir(stateRoot), { recursive: true });
    writeFileSync(join(inSandboxDir(stateRoot), "L1"), "{}\n");
    const out = await call();
    assert.equal(ran, 0, "AXIS never starts on the stale host copy");
    assert.match(out.stderr, /sandbox_lost/);
    assert.notEqual(out.code, 0);

    // Once an operator removes the mark, the lease runs from the host's copy.
    rmSync(join(inSandboxDir(stateRoot), "L1"));
    assert.equal((await call()).code, 0);
    assert.equal(ran, 1);
  }));
