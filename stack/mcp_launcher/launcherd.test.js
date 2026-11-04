// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The launcher's protocol and lifecycle, with its host side faked: no root,
// no cgroups, no AXIS. Halo runs the real one (outside-mcp-halo-test.sh).

import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { connect } from "node:net";
import { PassThrough } from "node:stream";

import { launcherSocketPath } from "../shared/testing/fake_mcp_launcher.js";
import { axisEnv, checkConfig, createLauncher, egressOf, envFileText, launchArgv, shellQuote, shimScript } from "./launcherd.mjs";
import { frame, lineSplitter } from "./protocol.js";

const TOKEN = "t".repeat(64);
const DIGEST = `sha256:${"e".repeat(64)}`;
const server = (over = {}) => ({
  account: "gas-mcp-qa",
  uid: 990,
  gid: 990,
  command: "/opt/mcp/qa/bin/node",
  args: ["/opt/mcp/qa/server.mjs"],
  env: { QA_REGION: "eu" },
  path: "/opt/mcp/qa/bin:/usr/local/bin:/usr/bin:/bin",
  state: "/var/lib/gas-mcp/qa",
  run: "/run/gas-mcp/qa",
  policy: "/etc/gas-mcp/policies/qa.yaml",
  policy_digest: `sha256:${"a".repeat(64)}`,
  entry_digest: DIGEST,
  network: "none",
  hosts: [],
  limits: { tasks: 256, memory_mb: 2048, cpus: 2 },
  ...over,
});
const config = (servers = { qa: server() }) => ({
  version: 1,
  socket: "/run/gas-mcp/launcher.sock",
  socket_gid: 1000,
  token_file: "/etc/gas-mcp/launcher.token",
  axis: "/opt/gas-mcp/bin/axis",
  axis_socket: "/run/gas-mcp/no-axisd.sock",
  unshare: "/usr/bin/unshare",
  mkfifo: "/usr/bin/mkfifo",
  servers,
});

test("shellQuote and envFileText: one export per variable, any value quoted", () => {
  assert.equal(shellQuote("it's $HOME `x`"), `'it'\\''s $HOME \`x\`'`);
  assert.equal(envFileText({ A: "1", B: "a b'c" }), "export A='1'\nexport B='a b'\\''c'\n");
  assert.throws(() => envFileText({ "A;rm": "x" }), /not a variable name/);
});

test("launchArgv: the cgroup first, then an empty network namespace unless it names hosts, then AXIS and the shim", () => {
  const files = { procs: "/cg/srv-qa-1/cgroup.procs", envFile: "/run/gas-mcp/qa/1/env", outFifo: "/run/gas-mcp/qa/1/out" };
  const argv = launchArgv(config(), server(), files);
  assert.deepEqual(argv.slice(0, 4), ["/bin/sh", "-c", 'echo $$ > "$0" && exec "$@"', files.procs]);
  assert.deepEqual(argv.slice(4, 7), ["/usr/bin/unshare", "--net", "--"]);
  assert.deepEqual(argv.slice(7, 13), ["/opt/gas-mcp/bin/axis", "--socket", "/run/gas-mcp/no-axisd.sock", "run", "--policy", "/etc/gas-mcp/policies/qa.yaml"]);
  assert.deepEqual(argv.slice(13, 16), ["--", "/bin/sh", "-c"]);
  assert.equal(argv[16], shimScript(files));
  assert.equal(argv[16], `. '/run/gas-mcp/qa/1/env' && exec "$0" "$@" >'/run/gas-mcp/qa/1/out'`);
  assert.deepEqual(argv.slice(17), ["/opt/mcp/qa/bin/node", "/opt/mcp/qa/server.mjs"]);
  const proxied = launchArgv(config(), server({ network: "proxy" }), files);
  assert.ok(!proxied.includes("/usr/bin/unshare"), "AXIS's proxy mode makes its own namespace");
  assert.equal(proxied[4], "/opt/gas-mcp/bin/axis");
});

test("axisEnv: what AXIS passes on is its state folder, its runtime and its account; nothing of the launcher's", () => {
  assert.deepEqual(axisEnv(server()), {
    PATH: "/opt/mcp/qa/bin:/usr/local/bin:/usr/bin:/bin",
    HOME: "/var/lib/gas-mcp/qa",
    TMPDIR: "/var/lib/gas-mcp/qa/.tmp",
    LANG: "C.UTF-8",
    USER: "gas-mcp-qa",
    NO_COLOR: "1",
    RUST_LOG: "warn",
  });
});

test("egressOf: AXIS's proxy decisions, colours or not; any other line is not one", () => {
  assert.deepEqual(egressOf("2026-11-04T10:00:00.1Z  INFO axis_proxy::proxy: sandbox 7f3a: ALLOWED api.example.com:443 (policy=qa, binary=)"), {
    decision: "allowed",
    host: "api.example.com",
    port: 443,
    detail: "policy=qa, binary=",
  });
  assert.deepEqual(egressOf("\x1B[2m2026\x1B[0m \x1B[32m INFO\x1B[0m \x1B[2maxis_proxy::proxy\x1B[0m: sandbox 7f3a: DENIED 1.1.1.1:443 (binary=, reason=no policy)"), {
    decision: "denied",
    host: "1.1.1.1",
    port: 443,
    detail: "binary=, reason=no policy",
  });
  assert.equal(egressOf("WARN axis_proxy::proxy: sandbox 7f3a: connection from 10.0.0.2:5555 failed: upstream x failed").decision, "failed");
  assert.equal(egressOf("INFO axis_sandbox::linux: sandbox started"), null);
  assert.equal(egressOf('{"jsonrpc":"2.0","result":"sandbox x: ALLOWED a:1 (b)"}'), null);
});

test("checkConfig: every field the launcher relies on, and no root account", () => {
  assert.doesNotThrow(() => checkConfig(config()));
  assert.throws(() => checkConfig({ ...config(), version: 2 }), /version 1/);
  assert.throws(() => checkConfig({ ...config(), axis: "axis" }), /axis must be an absolute path/);
  assert.throws(() => checkConfig(config({ qa: server({ uid: 0 }) })), /service account/);
  assert.throws(() => checkConfig(config({ "Bad Name": server() })), /bad server name/);
  assert.throws(() => checkConfig(config({ qa: server({ network: "allow" }) })), /none or proxy/);
  assert.throws(() => checkConfig(config({ qa: server({ env: { "X-Y": "1" } }) })), /not a variable name/);
});

// The fake AXIS exits when its stdin closes (a server that exits on EOF) or
// on SIGINT, as told; `left` is what the cgroup still holds at the kill.
function fakeHost({ processes = 4, left = [{ pid: 77, uid: 990, comm: "node" }], exitOnEof = true, exitOnInt = true } = {}) {
  const calls = [];
  const children = [];
  const fifos = [];
  const cgroups = {
    create: (id, limits) => {
      calls.push(["cgroup", id, limits]);
      return `/cg/${id}`;
    },
    procsFile: (dir) => `${dir}/cgroup.procs`,
    count: () => processes,
    members: () => left,
    kill: async (dir) => {
      calls.push(["kill", dir]);
    },
  };
  const fs = {
    makeRunDir: (dir, gid) => calls.push(["dir", dir, gid]),
    writeEnv: (path, text, gid) => calls.push(["env", path, text, gid]),
    makeFifo: (mkfifo, path, gid) => calls.push(["fifo", path, gid]),
    makeTmp: (dir, uid, gid) => calls.push(["tmp", dir, uid, gid]),
    openFifo: (path) => {
      const s = new PassThrough();
      fifos.push(s);
      calls.push(["open", path]);
      return s;
    },
    remove: (dir) => calls.push(["remove", dir]),
  };
  const spawn = (bin, args, opts) => {
    const child = new EventEmitter();
    Object.assign(child, { pid: 4242, bin, args, opts, signals: [], eof: false, stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough() });
    child.stdin.on("finish", () => {
      child.eof = true;
      if (exitOnEof) setImmediate(() => child.emit("exit", 0, null));
    });
    child.kill = (sig) => {
      child.signals.push(sig);
      if (exitOnInt) setImmediate(() => child.emit("exit", null, sig));
      return true;
    };
    children.push(child);
    return child;
  };
  return { calls, children, fifos, cgroups, fs, spawn };
}

async function withLauncher(fn, { cfg = config(), host: hostOpts = {} } = {}) {
  const host = fakeHost(hostOpts);
  const logs = [];
  const launcher = createLauncher({
    cfg,
    token: TOKEN,
    cgroups: host.cgroups,
    fs: host.fs,
    spawn: host.spawn,
    log: (l) => logs.push(l),
    waits: { eofMs: 50, interruptMs: 50 },
  });
  const path = launcherSocketPath();
  await new Promise((r) => launcher.server.listen(path, r));
  const open = () =>
    new Promise((resolve) => {
      const sock = connect(path);
      const frames = [];
      const waiters = [];
      const lines = lineSplitter({
        onLine: (l) => {
          frames.push(JSON.parse(l));
          for (const w of waiters.splice(0)) w();
        },
      });
      sock.on("data", (c) => lines.push(c));
      const closed = new Promise((r) => sock.on("close", r));
      const until = async (pred) => {
        while (!frames.some(pred)) await new Promise((r) => waiters.push(r));
        return frames.find(pred);
      };
      sock.on("connect", () => resolve({ sock, frames, until, closed, send: (o) => sock.write(frame(o)) }));
    });
  try {
    await fn({ open, host, logs, launcher });
  } finally {
    await launcher.close();
    await new Promise((r) => launcher.server.close(() => r()));
  }
}

const start = (over = {}) => ({ op: "start", name: "qa", token: TOKEN, entry_digest: DIGEST, ...over });

test("a start with the wrong token, an unknown server, another entry or no request is refused, and nothing runs", async () => {
  await withLauncher(async ({ open, host }) => {
    for (const [req, reason] of [
      [start({ token: "nope" }), "bad_token"],
      [start({ name: "zz" }), "unknown_server"],
      [start({ name: "__proto__" }), "unknown_server"],
      [start({ entry_digest: `sha256:${"0".repeat(64)}` }), "entry_mismatch"],
      [{ op: "run", name: "qa" }, "bad_request"],
    ]) {
      const c = await open();
      c.send(req);
      assert.deepEqual(await c.until((f) => f.refused), { refused: { reason } });
      await c.closed;
    }
    const c = await open();
    c.sock.write("not json\n");
    assert.deepEqual(await c.until((f) => f.refused), { refused: { reason: "bad_request" } });
    assert.equal(host.children.length, 0);
  });
});

test("a start runs the server under AXIS in its cgroup; its MCP lines and AXIS's egress go back, the gateway's go in", async () => {
  await withLauncher(async ({ open, host }) => {
    const c = await open();
    c.send(start());
    const { started } = await c.until((f) => f.started);
    assert.match(started.instance, /^[0-9a-f]{8}$/);
    assert.deepEqual(
      [started.account, started.uid, started.network, started.env, started.limits, started.entry_digest],
      ["gas-mcp-qa", 990, "none", ["QA_REGION"], { tasks: 256, memory_mb: 2048, cpus: 2 }, DIGEST],
    );
    const runDir = `/run/gas-mcp/qa/${started.instance}`;
    assert.deepEqual(host.calls.slice(0, 7), [
      ["dir", "/run/gas-mcp/qa", 990],
      ["dir", runDir, 990],
      ["env", `${runDir}/env`, "export QA_REGION='eu'\n", 990],
      ["fifo", `${runDir}/out`, 990],
      ["tmp", "/var/lib/gas-mcp/qa/.tmp", 990, 990],
      ["cgroup", `srv-qa-${started.instance}`, { tasks: 256, memory_mb: 2048, cpus: 2 }],
      ["open", `${runDir}/out`],
    ]);
    const [child] = host.children;
    assert.equal(child.bin, "/bin/sh");
    assert.equal(child.args[2], `/cg/srv-qa-${started.instance}/cgroup.procs`);
    assert.equal(child.opts.cwd, "/var/lib/gas-mcp/qa");
    assert.equal(child.opts.env.HOME, "/var/lib/gas-mcp/qa");
    const got = new Promise((r) => child.stdin.once("data", (d) => r(String(d))));
    c.send({ mcp: '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' });
    assert.equal(await got, '{"jsonrpc":"2.0","id":1,"method":"tools/list"}\n');
    host.fifos[0].write('{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}\n');
    assert.equal((await c.until((f) => f.mcp)).mcp, '{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}');
    child.stdout.write("2026 INFO axis_proxy::proxy: sandbox 1: DENIED 1.1.1.1:443 (binary=, reason=not listed)\n");
    assert.deepEqual((await c.until((f) => f.egress)).egress, { decision: "denied", host: "1.1.1.1", port: 443, detail: "binary=, reason=not listed" });
  });
});

test("a stop from the gateway: the server's stdin closes, AXIS ends with it, the cgroup is killed, and the report names what was left", async () => {
  await withLauncher(async ({ open, host, logs }) => {
    const c = await open();
    c.send(start());
    const { started } = await c.until((f) => f.started);
    c.send({ op: "stop" });
    const { stopped } = await c.until((f) => f.stopped);
    assert.deepEqual(stopped, {
      by: "gateway",
      processes: 4,
      axis_end: "exited",
      left: [{ pid: 77, uid: 990, comm: "node" }],
      killed: 1,
      exit_code: 0,
      exit_signal: null,
    });
    assert.equal(host.children[0].eof, true);
    assert.deepEqual(host.children[0].signals, [], "no signal: it ended on EOF");
    assert.ok(host.calls.some(([k, d]) => k === "kill" && d === `/cg/srv-qa-${started.instance}`));
    assert.ok(host.calls.some(([k, d]) => k === "remove" && d === `/run/gas-mcp/qa/${started.instance}`));
    await c.closed;
    assert.ok(logs.some((l) => /stopped \(gateway\), AXIS exited; 4 processes in its cgroup at the stop, 1 left and killed: 77 gas-mcp-qa node/.test(l)), logs.join("\n"));
  });
});

test("a server that ignores EOF: AXIS gets SIGINT; one whose AXIS ignores that too goes with the cgroup", async () => {
  await withLauncher(
    async ({ open, host }) => {
      const c = await open();
      c.send(start());
      await c.until((f) => f.started);
      c.send({ op: "stop" });
      const { stopped } = await c.until((f) => f.stopped);
      assert.deepEqual([stopped.axis_end, stopped.exit_signal], ["interrupted", "SIGINT"]);
      assert.deepEqual(host.children[0].signals, ["SIGINT"]);
    },
    { host: { exitOnEof: false } },
  );
  await withLauncher(
    async ({ open, host }) => {
      const c = await open();
      c.send(start());
      await c.until((f) => f.started);
      c.send({ op: "stop" });
      const { stopped } = await c.until((f) => f.stopped);
      assert.deepEqual([stopped.axis_end, stopped.exit_code, stopped.killed], ["killed", null, 1]);
      assert.ok(host.calls.some(([k]) => k === "kill"));
    },
    { host: { exitOnEof: false, exitOnInt: false } },
  );
});

test("a gateway that goes away without a word still has its server stopped and its cgroup killed", async () => {
  await withLauncher(async ({ open, host, launcher }) => {
    const c = await open();
    c.send(start());
    await c.until((f) => f.started);
    c.sock.destroy();
    for (let i = 0; i < 100 && launcher.instances.size; i++) await new Promise((r) => setTimeout(r, 10));
    assert.equal(launcher.instances.size, 0);
    assert.equal(host.children[0].eof, true);
    assert.ok(host.calls.some(([k]) => k === "kill"));
  });
});

test("a server that exits on its own is reported as stopped by its exit, and its cgroup is still killed", async () => {
  await withLauncher(async ({ open, host }) => {
    const c = await open();
    c.send(start());
    await c.until((f) => f.started);
    host.children[0].emit("exit", 3, null);
    const { stopped } = await c.until((f) => f.stopped);
    assert.deepEqual([stopped.by, stopped.exit_code], ["exit", 3]);
    assert.deepEqual(host.children[0].signals, [], "it was already gone");
    assert.ok(host.calls.some(([k]) => k === "kill"));
  });
});

test("a line from the server past the limit stops it", async () => {
  await withLauncher(async ({ open, host }) => {
    const c = await open();
    c.send(start());
    await c.until((f) => f.started);
    host.fifos[0].write(Buffer.alloc(8 * 1024 * 1024 + 1, 0x61));
    const { stopped } = await c.until((f) => f.stopped);
    assert.equal(stopped.by, "too_large");
  });
});
