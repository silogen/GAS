// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  buildAxisArgv,
  ulimitPrefix,
  runInSandbox,
  sandboxEnvAllowlist,
  stripAxisLogs,
  formatToolResult,
  redactCommand,
} from "../axis.js";

test("buildAxisArgv wraps command in axis run + bash -c", () => {
  // env: {} keeps this hermetic — no ambient AXIS_ULIMIT_* prefix.
  const argv = buildAxisArgv({ axisBin: "axis", policy: "/p.yaml", command: "echo hi", env: {} });
  assert.deepEqual(argv, ["axis", "run", "--policy", "/p.yaml", "--", "bash", "-c", "echo hi"]);
});

test("ulimitPrefix is empty without env, and caps when AXIS_ULIMIT_* set", () => {
  assert.equal(ulimitPrefix({}), "");
  assert.equal(ulimitPrefix({ AXIS_ULIMIT_NPROC: "512" }), "ulimit -u 512; ");
  assert.equal(
    ulimitPrefix({ AXIS_ULIMIT_NPROC: "512", AXIS_ULIMIT_AS_KB: "1048576" }),
    "ulimit -u 512; ulimit -v 1048576; ",
  );
  assert.equal(ulimitPrefix({ AXIS_ULIMIT_NPROC: "bad" }), ""); // non-numeric ignored
});

test("buildAxisArgv applies the ulimit cap when env requests it", () => {
  const argv = buildAxisArgv({
    axisBin: "axis", policy: "/p.yaml", command: "echo hi",
    env: { AXIS_ULIMIT_NPROC: "512" },
  });
  assert.deepEqual(argv, ["axis", "run", "--policy", "/p.yaml", "--", "bash", "-c", "ulimit -u 512; echo hi"]);
});

test("stripAxisLogs removes ANSI + sandbox banners, keeps real output", () => {
  const raw =
    "\x1B[32mhello\x1B[0m\n" +
    "axis_sandbox::landlock applied\n" +
    "AXIS: starting\n" +
    "sandbox will run without network isolation\n" +
    "bash: /home/x/.bashrc: Permission denied\n" +
    "real-line";
  const out = stripAxisLogs(raw);
  assert.equal(out, "hello\nreal-line");
});

test("formatToolResult includes stdout, stderr, exit", () => {
  const txt = formatToolResult({ code: 3, stdout: "out", stderr: "err", timedOut: false });
  assert.match(txt, /out/);
  assert.match(txt, /\[stderr\]\nerr/);
  assert.match(txt, /\[exit 3\]/);
});

test("formatToolResult flags timeout", () => {
  const txt = formatToolResult({ code: 1, stdout: "", stderr: "", timedOut: true });
  assert.match(txt, /\[command timed out\]/);
});

test("redactCommand masks inline secrets, keeps the rest", () => {
  assert.equal(redactCommand("curl --token abc123 http://x"), "curl --token <redacted> http://x");
  assert.equal(redactCommand("cat /etc/hostname"), "cat /etc/hostname");
  assert.match(redactCommand("AWS_SECRET_ACCESS_KEY=zzz aws s3 ls"), /AWS_SECRET_ACCESS_KEY=<redacted>/);
});

test("runInSandbox normalizes exit code and strips logs via injected execFile", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    assert.equal(bin, "axis");
    assert.deepEqual(args.slice(0, 4), ["run", "--policy", "/p.yaml", "--"]);
    cb(null, "axis_sandbox::noise\nclean-out", "");
  };
  const res = await runInSandbox(
    { axisBin: "axis", policy: "/p.yaml", command: "echo x" },
    fakeExec,
  );
  assert.equal(res.code, 0);
  assert.equal(res.stdout, "clean-out");
  assert.match(res.stdoutRaw, /axis_sandbox::noise/);
  assert.equal(res.stderrRaw, "");
  assert.equal(typeof res.durationMs, "number");
});

test("runInSandbox returns unstripped stderrRaw as well as stdoutRaw", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    cb(null, "clean-out", "axis_sandbox::noise-on-stderr\n");
  };
  const res = await runInSandbox(
    { axisBin: "axis", policy: "/p.yaml", command: "echo x" },
    fakeExec,
  );
  assert.equal(res.stdout, "clean-out");
  assert.match(res.stderrRaw, /axis_sandbox::noise-on-stderr/);
  assert.equal(res.stdoutRaw, "clean-out");
});

test("runInSandbox maps error.code to exit and detects timeout", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    const err = new Error("nope");
    err.code = 7;
    err.killed = true;
    cb(err, "", "boom");
  };
  const res = await runInSandbox(
    { axisBin: "axis", policy: "/p.yaml", command: "false" },
    fakeExec,
  );
  assert.equal(res.code, 7);
  assert.equal(res.timedOut, true);
});

test("sandboxEnvAllowlist keeps PATH/HOME and lease extras; drops provider keys", () => {
  const out = sandboxEnvAllowlist(
    {
      PATH: "/bin",
      HOME: "/home/x",
      FRONTIER_AUTH_KEY: "sk-ant-secret",
      GATEWAY_MCP_TOKEN: "mcp-secret",
      TYPESAFE_API_KEY: "jev-secret",
      ANTHROPIC_API_KEY: "dummy",
    },
    { TMPDIR: "/lease/tmp", AXIS_DEPLOY: "/lease/deploy", FRONTIER_AUTH_KEY: "sneak" },
  );
  assert.deepEqual(out, {
    PATH: "/bin",
    HOME: "/home/x",
    TMPDIR: "/lease/tmp",
    AXIS_DEPLOY: "/lease/deploy",
  });
});

test("runInSandbox never passes provider keys to execFile, even if env is spread", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    assert.equal(opts.env.FRONTIER_AUTH_KEY, undefined);
    assert.equal(opts.env.GATEWAY_KEY, undefined);
    assert.equal(opts.env.ANTHROPIC_API_KEY, undefined);
    assert.equal(opts.env.GATEWAY_MCP_TOKEN, undefined);
    assert.equal(opts.env.TYPESAFE_API_KEY, undefined);
    assert.equal(opts.env.PATH, "/bin");
    assert.equal(opts.env.TMPDIR, "/lease/tmp");
    cb(null, "ok", "");
  };
  const res = await runInSandbox(
    {
      axisBin: "axis",
      policy: "/p.yaml",
      command: "echo x",
      env: {
        PATH: "/bin",
        FRONTIER_AUTH_KEY: "sk-ant-secret",
        GATEWAY_KEY: "gw",
        ANTHROPIC_API_KEY: "dummy",
        GATEWAY_MCP_TOKEN: "mcp",
        TYPESAFE_API_KEY: "jev",
        TMPDIR: "/lease/tmp",
      },
      ulimitEnv: { AXIS_ULIMIT_NPROC: "32" },
    },
    fakeExec,
  );
  assert.equal(res.code, 0);
});

test("runInSandbox applies ulimit from ulimitEnv, not from the child env", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    assert.match(args[args.length - 1], /^ulimit -u 32; echo x$/);
    assert.equal(opts.env.AXIS_ULIMIT_NPROC, undefined);
    cb(null, "ok", "");
  };
  await runInSandbox(
    {
      axisBin: "axis",
      policy: "/p.yaml",
      command: "echo x",
      env: { PATH: "/bin" },
      ulimitEnv: { AXIS_ULIMIT_NPROC: "32" },
    },
    fakeExec,
  );
});

test("runInSandbox passes cwd through to execFile", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    assert.equal(opts.cwd, "/lease/L-A");
    cb(null, "ok", "");
  };
  const res = await runInSandbox(
    { axisBin: "axis", policy: "/p.yaml", command: "pwd", cwd: "/lease/L-A" },
    fakeExec,
  );
  assert.equal(res.code, 0);
});

test("hole closed: runInSandbox always sets opts.env and never inherits process.env", async () => {
  const prev = process.env.FRONTIER_AUTH_KEY;
  process.env.FRONTIER_AUTH_KEY = "from-daemon";
  try {
    const fakeExec = (bin, args, opts, cb) => {
      assert.ok(opts.env, "child env must be set; omit means inherit");
      assert.equal(opts.env.FRONTIER_AUTH_KEY, undefined);
      assert.equal(Object.hasOwn(opts.env, "FRONTIER_AUTH_KEY"), false);
      cb(null, "ok", "");
    };
    await runInSandbox(
      { axisBin: "axis", policy: "/p.yaml", command: "echo x" },
      fakeExec,
    );
  } finally {
    if (prev === undefined) delete process.env.FRONTIER_AUTH_KEY;
    else process.env.FRONTIER_AUTH_KEY = prev;
  }
});

test("hole closed: allowlist is from scratch; unknown keys and git tokens do not pass", () => {
  const out = sandboxEnvAllowlist({
    PATH: "/bin",
    SNEAKY_SECRET: "nope",
    GITHUB_TOKEN: "ghp",
    GH_TOKEN: "gho",
    AWS_SECRET_ACCESS_KEY: "aws",
  });
  assert.equal(out.PATH, "/bin");
  assert.equal(out.SNEAKY_SECRET, undefined);
  assert.equal(out.GITHUB_TOKEN, undefined);
  assert.equal(out.GH_TOKEN, undefined);
  assert.equal(out.AWS_SECRET_ACCESS_KEY, undefined);
});
