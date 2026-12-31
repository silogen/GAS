// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  buildAxisArgv,
  clearAxisTmpdir,
  inCgroup,
  ulimitPrefix,
  runInSandbox,
  sandboxEnvAllowlist,
  stripAxisLogs,
  formatToolResult,
  withheldNote,
  sha256Text,
  redactCommand,
} from "../axis.js";

test("buildAxisArgv wraps command in axis run + bash -c", () => {
  // env: {} keeps this hermetic — no ambient AXIS_ULIMIT_* prefix.
  const argv = buildAxisArgv({ axisBin: "axis", policy: "/p.yaml", command: "echo hi", env: {} });
  assert.deepEqual(argv, ["axis", "run", "--policy", "/p.yaml", "--", "bash", "-c", "echo hi"]);
});

test("buildAxisArgv passes a dead --socket so axis run is one-shot, not axisd wait", () => {
  const argv = buildAxisArgv({
    axisBin: "axis",
    policy: "/p.yaml",
    command: "echo hi",
    env: { AXIS_SOCKET: "/tmp/no-axisd.sock" },
  });
  assert.deepEqual(argv, [
    "axis", "--socket", "/tmp/no-axisd.sock", "run",
    "--policy", "/p.yaml", "--", "bash", "-c", "echo hi",
  ]);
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

test("formatToolResult without bodies is hashes and exit, not output", () => {
  const txt = formatToolResult({ code: 3, stdout: "out", stderr: "err", timedOut: false, durationMs: 9 }, { bodies: false });
  assert.equal(txt.includes("[stderr]"), false);
  assert.doesNotMatch(txt, /(?:^|\n)out(?:\n|$)/);
  assert.doesNotMatch(txt, /(?:^|\n)err(?:\n|$)/);
  assert.match(txt, /\[exit 3\]/);
  assert.match(txt, /\[duration_ms 9\]/);
  assert.match(txt, new RegExp(`stdout_sha256 ${sha256Text("out")}`));
  assert.match(txt, new RegExp(`stderr_sha256 ${sha256Text("err")}`));
});

test("a result without output says why and what to do, in a text that is the same whatever the output", () => {
  const note = withheldNote({ row: "Testing", turnRow: "Investigation", turnEnvelope: "ReadOnly" });
  assert.equal(
    note,
    '[output hidden: this ran under row "Testing", not this turn\'s own row "Investigation", and its output may carry what "Investigation" cannot see. ' +
      'To see a command\'s output, run it again with authority "Investigation" (ReadOnly: only a command that does not write can run there). ' +
      'A command that only "Testing" may run needs "Testing", whose output is never shown here: running it again under "Testing" will not show it.]',
  );
  const a = formatToolResult({ code: 0, stdout: "secret one", stderr: "", durationMs: 3 }, { bodies: false, note });
  const b = formatToolResult({ code: 0, stdout: "another secret", stderr: "", durationMs: 3 }, { bodies: false, note });
  assert.equal(a.split("\n").at(-1), note);
  assert.equal(b.split("\n").at(-1), note);
  assert.doesNotMatch(a, /secret/);
  assert.equal(formatToolResult({ code: 0, stdout: "out" }, { note }), "out\n[exit 0]", "a result with its output has no note");

  assert.match(withheldNote({ row: "Testing", turnRow: "Development", turnEnvelope: "ExecuteLocal" }),
    /run it again with authority "Development" if that row can run it\. A command that only "Testing" may run needs "Testing", whose output is never shown here/);
  for (const turnRow of [null, "Testing"]) {
    assert.equal(withheldNote({ row: "Testing", turnRow }),
      '[output hidden: this ran under row "Testing", whose output may carry what this conversation may not see. Running it again under "Testing" will not show it.]');
  }
});

test("formatToolResult flags timeout", () => {
  for (const bodies of [true, false]) {
    const txt = formatToolResult({ code: 1, stdout: "", stderr: "", timedOut: true }, { bodies });
    assert.match(txt, /\[command timed out\]/);
  }
});

test("redactCommand masks inline secrets, keeps the rest", () => {
  assert.equal(redactCommand("curl --token abc123 http://x"), "curl --token <redacted> http://x");
  assert.equal(redactCommand("cat /etc/hostname"), "cat /etc/hostname");
  assert.match(redactCommand("AWS_SECRET_ACCESS_KEY=zzz aws s3 ls"), /AWS_SECRET_ACCESS_KEY=<redacted>/);
});

test("redactCommand masks credentials in HTTP headers, -u and URLs", () => {
  assert.equal(
    redactCommand("curl -H 'Authorization: Bearer abc.def-1' https://x"),
    "curl -H 'Authorization: Bearer <redacted>' https://x",
  );
  assert.equal(redactCommand('curl -H "authorization: s3cr3t" https://x'), 'curl -H "authorization: <redacted>" https://x');
  assert.equal(redactCommand('curl -H "X-Api-Key: k123" https://x'), 'curl -H "X-Api-Key: <redacted>" https://x');
  assert.equal(redactCommand("curl -u admin:pw https://x"), "curl -u admin:<redacted> https://x");
  assert.equal(redactCommand("curl --user 'admin:pw' https://x"), "curl --user 'admin:<redacted>' https://x");
  assert.equal(
    redactCommand("git clone https://bob:pw@example.com/r.git"),
    "git clone https://bob:<redacted>@example.com/r.git",
  );
  // Look-alikes that carry no secret stay as they are.
  assert.equal(redactCommand("git clone git@github.com:org/r.git"), "git clone git@github.com:org/r.git");
  assert.match(
    redactCommand("echo gho_abcdefghijklmnopqrstuvwxyz12 ghp_abcdefghijklmnopqrstuvwxyz12"),
    /<redacted-github-token>/,
  );
  // Documented 2024 installation-token shape (not a live mint): ghs_<app id>_<JWT>
  const minted = "ghs_123456_eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhcHAifQ.sig";
  const mintedOut = redactCommand(`echo ${minted}`);
  assert.match(mintedOut, /<redacted-github-token>/);
  assert.equal(mintedOut.includes("eyJ"), false);
  assert.equal(mintedOut.includes("123456"), false);
  assert.equal(redactCommand("echo ghs_short"), "echo ghs_short");
  assert.equal(redactCommand("curl http://localhost:8080/x"), "curl http://localhost:8080/x");
  assert.equal(redactCommand("tar -uf a.tar b"), "tar -uf a.tar b");
});

test("redactCommand masks an AWS secret access key after its name, and ASIA key ids", () => {
  const secret = ["q8Zt3Lm9", "Xv2R/7Nb", "5Kc1Hd4P", "aB3cD6eF", "9Gh2Jk8L"].join("");
  assert.equal(
    redactCommand(`aws configure set aws_secret_access_key ${secret}`),
    "aws configure set aws_secret_access_key <redacted-aws-secret>",
  );
  assert.equal(
    redactCommand(`echo '{"SecretAccessKey": "${secret}"}'`),
    `echo '{"SecretAccessKey": "<redacted-aws-secret>"}'`,
  );
  assert.equal(redactCommand(`deploy --aws-secret-access-key ${secret}`), "deploy --aws-secret-access-key <redacted-aws-secret>");
  assert.equal(redactCommand(`echo aws_secret_access_key${secret}`), "echo aws_secret_access_key<redacted-aws-secret>");
  const identifier = "getSecretAccessKeyFromTheEnvironmentOrTheSharedProfileName";
  assert.equal(redactCommand(`node -e ${identifier}`), `node -e ${identifier}`);
  const asia = ["AS", "IA", "Z7Q2X9L4", "M3N8P6R1"].join("");
  assert.equal(redactCommand(`echo ${asia}`), "echo <redacted-aws-key>");
  const spaces = " ".repeat(50_000);
  const started = performance.now();
  const bare = redactCommand(`aws_secret_access_key${spaces}`);
  const held = redactCommand(`aws_secret_access_key${spaces}${secret}`);
  const elapsed = performance.now() - started;
  assert.equal(bare, `aws_secret_access_key${spaces}`);
  assert.equal(held, `aws_secret_access_key${spaces}<redacted-aws-secret>`);
  assert.ok(elapsed < 100, `redact took ${elapsed.toFixed(1)} ms`);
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

test("AXIS telemetry: host process start is not guest enforcement evidence", async () => {
  const spec = { policy: "/p", command: "true", env: {} };
  const ran = await runInSandbox({ ...spec, axisBin: process.execPath });
  assert.deepEqual(ran.hostAxis, { invoked: true, enforced: null, starts: 1 });
  const missing = await runInSandbox({ ...spec, axisBin: "/no-such-gas-axis-bin" });
  assert.deepEqual(missing.hostAxis, { invoked: false, enforced: false, starts: 0 });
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

test("runInSandbox leaves a cut call's .axis-tmp; clearAxisTmpdir removes it and never follows a link", async () => {
  const lease = mkdtempSync(join(tmpdir(), "axis-tmp-lease-"));
  const tmp = join(lease, ".axis-tmp");
  const outside = mkdtempSync(join(tmpdir(), "axis-tmp-outside-"));
  try {
    const leaving = (err) => (bin, args, opts, cb) => {
      mkdirSync(join(opts.env.TMPDIR, "nested"), { recursive: true });
      writeFileSync(join(opts.env.TMPDIR, "nested", "scratch"), "x");
      cb(err, "", "");
    };
    const env = { PATH: "/bin", TMPDIR: tmp };
    // Another call of the lease may still be using it (HostLeaseCalls decides).
    await runInSandbox(
      { axisBin: "axis", policy: "/p.yaml", command: "sleep 9", env },
      leaving(Object.assign(new Error("killed"), { killed: true, signal: "SIGTERM" })),
    );
    assert.equal(existsSync(join(tmp, "nested", "scratch")), true);
    clearAxisTmpdir(tmp);
    assert.equal(existsSync(tmp), false);

    // A tool that replaced it with a link: the link goes, not what it names.
    writeFileSync(join(outside, "keep"), "x");
    // A junction needs no symlink privilege on Windows.
    symlinkSync(outside, tmp, process.platform === "win32" ? "junction" : "dir");
    clearAxisTmpdir(tmp);
    assert.equal(existsSync(tmp), false);
    assert.equal(existsSync(join(outside, "keep")), true);
    clearAxisTmpdir(join(lease, "not-axis-tmp"));
  } finally {
    rmSync(lease, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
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

test("inCgroup joins the cgroup in a shell that then execs argv, so nothing runs outside it", () => {
  assert.deepEqual(inCgroup(["axis", "run", "x"], "/cg/lease-L/cgroup.procs"), [
    "/bin/sh",
    "-c",
    'echo $$ > "$0" && exec "$@"',
    "/cg/lease-L/cgroup.procs",
    "axis",
    "run",
    "x",
  ]);
});

test("runInSandbox with cgroupProcs starts AXIS in that cgroup; without, AXIS directly", async () => {
  const seen = [];
  const fakeExec = (bin, args, opts, cb) => {
    seen.push([bin, ...args]);
    cb(null, "ok", "");
  };
  const base = { axisBin: "axis", policy: "/p.yaml", command: "echo x", env: {} };
  await runInSandbox({ ...base, cgroupProcs: "/cg/lease-L/cgroup.procs" }, fakeExec);
  await runInSandbox(base, fakeExec);
  const argv = buildAxisArgv(base);
  assert.deepEqual(seen[0], inCgroup(argv, "/cg/lease-L/cgroup.procs"));
  assert.deepEqual(seen[1], argv);
});

test("runInSandbox never inherits GITHUB_PAT / FRONTIER_AUTH_KEY", async () => {
  const fakeExec = (bin, args, opts, cb) => {
    assert.equal(opts.env.GITHUB_PAT, undefined);
    assert.equal(opts.env.FRONTIER_AUTH_KEY, undefined);
    assert.equal(opts.env.PATH, "/bin");
    cb(null, "ok", "");
  };
  const res = await runInSandbox(
    {
      axisBin: "axis",
      policy: "/p.yaml",
      command: "echo FRONTIER=$FRONTIER_AUTH_KEY",
      env: { PATH: "/bin", GITHUB_PAT: "pat", FRONTIER_AUTH_KEY: "frontier" },
    },
    fakeExec,
  );
  assert.equal(res.code, 0);
  assert.equal(sandboxEnvAllowlist({ GITHUB_PAT: "pat", PATH: "/bin" }).GITHUB_PAT, undefined);
});
