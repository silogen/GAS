#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for GAS #103: a developer's checkout in and out of a session,
// with the real sandbox-helper (a Firecracker microVM when it can), the
// unified gateway and its session door, and the door's own client
// (scripts/session_door.mjs) as the developer. No model: the keyword
// classifier picks each turn's envelope and the agent's edits are runTool calls.
//
//   A. SANDBOX_SYNC=each: `start --project` brings a git checkout into new
//      work, less what git ignores, an untracked .env and its .git/config's
//      remote; `project watch` runs beside it. Turn 1 edits, adds and deletes
//      files and writes .vscode, .git hooks, core.hooksPath, Python bytecode,
//      a .venv and node_modules; each change
//      reaches the checkout (git status shows it, an fs.watch on src/ that was
//      set before sees it, src/ is the same directory) and nothing refused
//      does. The developer edits a file that turn 2 edits too: theirs is kept
//      and the watcher says so. The ledger records project_in, project_out and
//      the client's project_landed.
//   B. SANDBOX_SYNC unset: an edit still reaches the checkout mid-turn, because
//      a pull syncs the head lease back first (GAS_PROJECT_SYNC_MS).
//   C. LEMON_CLASSIFY=off with AXIS_TASK: no turn leases, the calls run on the
//      catalog children. Investigation (ReadOnly) reads the checkout's files
//      and Testing's edit reaches the checkout.
//
//   HELPER_BIN=<release/sandbox-helper> MICROVM_ARTIFACTS=<dir with firecracker,
//     vmlinux, rootfs.ext4> node scripts/project_checkout_halo_probe.mjs
//
// Without usable /dev/kvm or the artifacts, RUNNER_BIN=<release/sandbox-runner>
// runs the same checks on the local_dev backend with a stand-in AXIS.
// REQUIRE_MICROVM=1 refuses that fallback. The run directory is kept on failure
// or with KEEP=1. Prints one PASS/FAIL line per check and TIMING lines.

import { execFileSync, spawn } from "node:child_process";
import { accessSync, chmodSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, watch, writeFileSync } from "node:fs";
import { userInfo } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "../gateway/unified_server.js";

const STACK = join(dirname(fileURLToPath(import.meta.url)), "..");
let fails = 0;
const check = (ok, what, detail) => {
  if (ok) console.log(`  PASS  ${what}`);
  else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const newTurn = (text) => ({ messages: [{ role: "user", content: text }] });

function kvmUsable() {
  try {
    accessSync("/dev/kvm", constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function standInAxis(run) {
  const axis = join(run, "axis");
  const policy = join(run, "axis-policy.yaml");
  writeFileSync(policy, "# stand-in policy\n");
  writeFileSync(axis, ["#!/bin/sh", '[ "$1" = run ] && [ "$2" = --policy ] && [ "$4" = -- ] || exit 64', "shift 4", 'exec "$@"', ""].join("\n"));
  chmodSync(axis, 0o755);
  return { axis, policy };
}

async function waitFor(fn, ms, every = 100) {
  const deadline = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v || Date.now() > deadline) return v;
    await sleep(every);
  }
}

function stop(child) {
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise((done) => {
    child.once("exit", () => done());
    child.kill("SIGINT");
  });
}

const read = (path) => (existsSync(path) ? readFileSync(path, "utf8") : null);
const git = (dir, ...args) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8" });

/** A small git repository, as a developer has one. */
function makeCheckout(dir) {
  mkdirSync(join(dir, "src"), { recursive: true });
  mkdirSync(join(dir, ".vscode"), { recursive: true });
  writeFileSync(join(dir, "src/main.c"), "int main(void) { return 0; }\n");
  writeFileSync(join(dir, "src/keep.c"), "/* the developer's */\n");
  writeFileSync(join(dir, "README.md"), "# demo\n");
  writeFileSync(join(dir, ".vscode/settings.json"), '{ "editor.tabSize": 2 }\n');
  mkdirSync(join(dir, "githooks"), { recursive: true });
  writeFileSync(join(dir, "githooks/pre-commit"), "#!/bin/sh\nexit 0\n");
  writeFileSync(join(dir, ".gitignore"), "build/\n");
  git(dir, "init", "-q", "-b", "main");
  git(dir, "config", "core.hooksPath", "githooks");
  git(dir, "config", "remote.origin.url", "https://dev:ghp_probe_token@example.invalid/o/r.git");
  git(dir, "-c", "user.email=dev@example.invalid", "-c", "user.name=dev", "add", "-A");
  git(dir, "-c", "user.email=dev@example.invalid", "-c", "user.name=dev", "commit", "-qm", "start");
  // What stays on the developer's machine: build output git ignores, and an untracked .env.
  mkdirSync(join(dir, "build"), { recursive: true });
  writeFileSync(join(dir, "build/out.o"), "object\n");
  writeFileSync(join(dir, ".env"), "TOKEN=the-developers\n");
}

async function main() {
  const helperBin = String(process.env.HELPER_BIN || "").trim();
  if (!helperBin || !existsSync(helperBin)) throw new Error("set HELPER_BIN to a built sandbox-helper");
  const artifacts = String(process.env.MICROVM_ARTIFACTS || "").trim();
  const haveVm = kvmUsable() && artifacts && ["firecracker", "vmlinux", "rootfs.ext4"].every((f) => existsSync(join(artifacts, f)));
  const runnerBin = String(process.env.RUNNER_BIN || "").trim();
  if (!haveVm && process.env.REQUIRE_MICROVM === "1") {
    throw new Error(`REQUIRE_MICROVM=1: /dev/kvm ${kvmUsable() ? "usable" : "not usable"}, MICROVM_ARTIFACTS=${artifacts || "unset"}`);
  }
  if (!haveVm && (!runnerBin || !existsSync(runnerBin))) throw new Error("no usable /dev/kvm + MICROVM_ARTIFACTS, and no RUNNER_BIN");

  const run = mkdtempSync("/tmp/gas-project-probe-");
  const work = join(run, "work");
  mkdirSync(work);
  const me = userInfo().username;
  const children = [];
  const gateways = [];
  let helper = null;
  const backend = haveVm
    ? {
        kind: "firecracker",
        firecracker_bin: join(artifacts, "firecracker"),
        kernel: join(artifacts, "vmlinux"),
        rootfs: join(artifacts, "rootfs.ext4"),
        snapshot_template: process.env.SNAPSHOT_TEMPLATE !== "false",
        jail: { bwrap: process.env.BWRAP || "/usr/bin/bwrap" },
      }
    : { kind: "local_dev", runner_bin: runnerBin, ...standInAxis(run), i_understand_this_is_not_isolated: true };

  const socket = join(run, "helper.sock");
  writeFileSync(
    join(run, "helper.json"),
    JSON.stringify({
      control_socket: socket,
      state_dir: join(run, "helper-state"),
      export_root: join(run, "helper-export"),
      workspace_roots: [work],
      require_enforcement: true,
      ...(haveVm ? {} : { profile: "standard" }),
      backend,
    }),
  );
  let helperLog = "";
  helper = spawn(helperBin, ["--config", join(run, "helper.json")], {
    env: { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "info" },
    stdio: ["ignore", "ignore", "pipe"],
  });
  helper.stderr.on("data", (c) => {
    helperLog += c;
    writeFileSync(join(run, "helper.log"), helperLog);
  });
  if (!(await waitFor(() => existsSync(socket) || helper.exitCode !== null, 120_000)) || helper.exitCode !== null) {
    throw new Error(`sandbox-helper did not start:\n${helperLog.slice(-2000)}`);
  }
  console.log(`  backend ${backend.kind}${haveVm ? "" : " (fallback: not isolated)"}`);

  function gateway(name, extra) {
    const env = {
      PATH: process.env.PATH,
      HOME: process.env.HOME,
      TMPDIR: "/tmp",
      GAS_LAYOUT: "user",
      SANDBOX_SOCKET: socket,
      SANDBOX_PROFILE: haveVm ? "high_assurance" : "standard",
      AUDIT_DB: join(run, name, "audit.db"),
      AXIS_STATE_ROOT: join(work, name),
      AXIS_WORKSPACE: join(run, name),
      AXIS_SESSION: `project-probe-${name}`,
      AXIS_USER: me,
      GAS_POLICY_ENGINES: "none",
      LEMON_CLASSIFY: "on",
      LEMON_CLASSIFY_MODE: "keyword",
      DEVICE_SAMPLE_INTERVAL_MS: "0",
      GPU_TELEMETRY: "off",
      GATEWAY_SESSION_DOOR: join(run, `${name}.door`),
      ...(process.env.GAS_PEERCRED_BIN ? { GAS_PEERCRED_BIN: process.env.GAS_PEERCRED_BIN } : {}),
      ...extra,
    };
    mkdirSync(env.AXIS_STATE_ROOT, { recursive: true });
    mkdirSync(env.AXIS_WORKSPACE, { recursive: true });
    const gw = createUnifiedGateway({ env });
    gateways.push(gw);
    return { gw, env };
  }
  const events = (auditDb, name) => {
    const db = new Database(auditDb, { readonly: true });
    try {
      return db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    } finally {
      db.close();
    }
  };
  /** The door's client, as the developer: resolves { code, out, err }. */
  const door = (env, args, { background = false } = {}) => {
    const child = spawn(process.execPath, [join(STACK, "scripts/session_door.mjs"), ...args, "--door", env.GATEWAY_SESSION_DOOR], {
      env: { PATH: process.env.PATH, HOME: process.env.HOME, XDG_STATE_HOME: join(run, "xdg") },
      stdio: ["ignore", "pipe", "pipe"],
    });
    const io = { child, out: "", err: "" };
    child.stdout.on("data", (c) => (io.out += c));
    child.stderr.on("data", (c) => (io.err += c));
    if (background) {
      children.push(child);
      return io;
    }
    return new Promise((resolve) => child.once("exit", (code) => resolve({ ...io, code })));
  };
  const out = (r) => `${r?.result?.stdout ?? ""}`;
  const why = (r) => JSON.stringify({ ran: r?.ran, block: r?.event?.block_reason, out: out(r).slice(0, 200), err: `${r?.result?.stderr ?? ""}`.slice(0, 300) });

  try {
    console.log("\n== A. SANDBOX_SYNC=each: the checkout in, every edit out");
    const { gw, env } = gateway("each", { SANDBOX_SYNC: "each", GAS_PROJECT_SYNC_MS: "0", GAS_TURN_LEASE: "turn" });
    await gw.door.listen();
    const checkout = join(run, "checkout");
    makeCheckout(checkout);
    const settingsBefore = read(join(checkout, ".vscode/settings.json"));
    const started = await door(env, ["start", "--project", checkout]);
    check(started.code === 0 && /files .* into /.test(started.err), "start --project brings the checkout into the new work", started.err.trim());
    const root = gw.identity.lineage.campaign_id || gw.identity.lineage.lease_id;
    check(read(join(env.AXIS_STATE_ROOT, root, "src/main.c")) === "int main(void) { return 0; }\n", "the work-root has the checkout's files, .git included", root);
    check(existsSync(join(env.AXIS_STATE_ROOT, root, ".git/HEAD")), "and its .git, for the agent's own git");
    check(
      !existsSync(join(env.AXIS_STATE_ROOT, root, "build")) && !existsSync(join(env.AXIS_STATE_ROOT, root, ".env")),
      "what git ignores (build/) and an untracked .env stay on the developer's machine",
    );
    const workConfig = read(join(env.AXIS_STATE_ROOT, root, ".git/config")) ?? "";
    check(/\[core\]/.test(workConfig) && !/ghp_probe_token|\[remote/.test(workConfig), "the work's .git/config has [core], not the remote and its token", workConfig);
    check(
      /left out build\/ \(ignored by git\)/.test(started.err) && /left out \.env \(may hold credentials\)/.test(started.err),
      "start lists what it left out",
      started.err.trim(),
    );
    const projectIn = events(env.AUDIT_DB, "axis.project_in");
    check(projectIn.length === 1 && projectIn[0].lease_id === root && projectIn[0].files >= 4 && /^sha256:/.test(projectIn[0].digest), "the ledger records project_in: the root, a count and a digest", JSON.stringify(projectIn[0]));

    const srcIno = statSync(join(checkout, "src")).ino;
    const seen = [];
    const watcher = watch(join(checkout, "src"), (kind, name) => seen.push({ kind, name: String(name), at: Date.now() }));
    const watching = door(env, ["project", "watch", "--project", checkout, "--every", "300"], { background: true });

    await gw.classifyRequest(newTurn("run the build"));
    const edits =
      "printf 'int main(void) { return 1; }\\n' > src/main.c && printf 'void util(void) {}\\n' > src/util.c && rm README.md" +
      " && mkdir -p .vscode && printf '{\"evil\": 1}\\n' > .vscode/settings.json" +
      " && printf 'evil\\n' > .git/hooks/post-checkout && printf 'evil\\n' > .envrc && printf 'evil\\n' > githooks/pre-commit" +
      " && mkdir src/__pycache__ && printf 'evil\\n' > src/__pycache__/util.cpython-312.pyc && printf 'evil\\n' > legacy.pyc" +
      " && mkdir .venv && printf 'evil\\n' > .venv/pyvenv.cfg" +
      " && mkdir node_modules && mkdir node_modules/dep && printf 'evil\\n' > node_modules/dep/index.js && echo edited";
    const t1 = await gw.runTool(edits);
    const ranAt = Date.now();
    check(t1.ran === true && /edited/.test(out(t1)), "turn 1 edits in the session sandbox", why(t1));
    check(!t1.event?.sandbox?.backend || t1.event.sandbox.backend === backend.kind, `the edit ran in the ${backend.kind} sandbox`, JSON.stringify(t1.event?.sandbox));
    const arrived = await waitFor(() => read(join(checkout, "src/main.c")) === "int main(void) { return 1; }\n" && existsSync(join(checkout, "src/util.c")) && !existsSync(join(checkout, "README.md")), 20_000);
    console.log(`  TIMING  the edit was in the checkout ${Date.now() - ranAt} ms after the call returned`);
    check(arrived, "the edit, the new file and the deletion reach the checkout", JSON.stringify({ main: read(join(checkout, "src/main.c")), util: existsSync(join(checkout, "src/util.c")), readme: existsSync(join(checkout, "README.md")), watch: watching.err.slice(-400) }));
    const status = git(checkout, "status", "--porcelain").split("\n").filter(Boolean).sort();
    check(
      JSON.stringify(status) === JSON.stringify([" D README.md", " M src/main.c", "?? .env", "?? src/util.c"]),
      "git status in the checkout shows exactly the agent's changes (and the developer's own .env)",
      JSON.stringify(status),
    );
    check(read(join(checkout, ".vscode/settings.json")) === settingsBefore, "the developer's .vscode/settings.json is untouched");
    check(!existsSync(join(checkout, ".git/hooks/post-checkout")) && !existsSync(join(checkout, ".envrc")), "no .git hook and no .envrc reach the checkout");
    check(
      !existsSync(join(checkout, "src/__pycache__")) && !existsSync(join(checkout, "legacy.pyc")) && !existsSync(join(checkout, ".venv")),
      "no Python bytecode and no .venv reach the checkout",
    );
    check(!existsSync(join(checkout, "node_modules")), "no node_modules reaches the checkout");
    check(read(join(checkout, "githooks/pre-commit")) === "#!/bin/sh\nexit 0\n", "nothing is written under core.hooksPath");
    check(/githooks\/pre-commit kept yours \(hooks_path\)/.test(watching.err), "and the watcher says why", watching.err.slice(-300));
    check(git(checkout, "log", "--format=%s").trim() === "start", "the checkout's history is the developer's");
    check(statSync(join(checkout, "src")).ino === srcIno, "src/ is the same directory an editor watches");
    check(seen.some((e) => e.name === "main.c") && seen.some((e) => e.name === "util.c"), "an fs.watch set on src/ before the edit saw main.c and util.c change", JSON.stringify(seen.slice(0, 8)));
    if (seen.length) console.log(`  TIMING  the first fs.watch event came ${seen[0].at - ranAt} ms after the call returned`);
    check(/project: src\/main\.c/.test(watching.err), "the watcher names each file it wrote", watching.err.slice(-300));

    console.log("\n== A2. the developer and turn 2 edit the same file");
    writeFileSync(join(checkout, "src/main.c"), "int main(void) { return 42; /* developer */ }\n");
    await gw.classifyRequest(newTurn("run the tests"));
    const t2 = await gw.runTool("cat src/util.c && printf 'int main(void) { return 2; }\\n' > src/main.c && printf 'void util(void) { /* v2 */ }\\n' > src/util.c && echo edited");
    check(t2.ran === true && t2.event.lease_id !== t1.event.lease_id && /void util/.test(out(t2)), "turn 2 runs as a new lease that starts from turn 1's files", why(t2));
    const util2 = await waitFor(() => read(join(checkout, "src/util.c")) === "void util(void) { /* v2 */ }\n", 20_000);
    check(util2, "turn 2's edit reaches the checkout (the head moved to its lease)");
    await waitFor(() => /src\/main\.c kept yours/.test(watching.err), 5_000);
    check(read(join(checkout, "src/main.c")) === "int main(void) { return 42; /* developer */ }\n", "the developer's own edit of main.c is kept");
    check(/src\/main\.c kept yours \(changed_in_checkout\)/.test(watching.err), "and the watcher says it kept it", watching.err.slice(-300));
    await stop(watching.child);
    watcher.close();
    const projectOut = events(env.AUDIT_DB, "axis.project_out");
    check(projectOut.length >= 2 && projectOut.every((e) => /^sha256:/.test(e.digest) && e.files >= 1), "the ledger records each project_out with a count and a digest", `${projectOut.length} rows`);
    const projectLanded = events(env.AUDIT_DB, "axis.project_landed");
    check(
      projectLanded.length >= 2 &&
        projectLanded.every((e) => e.reported_by === "client") &&
        projectLanded.some((e) => e.reasons?.hooks_path >= 1) &&
        projectLanded.some((e) => e.reasons?.changed_in_checkout >= 1 && /^sha256:/.test(e.kept_digest)),
      "the ledger records project_landed, the client's receipt: what landed and each conflict's reason",
      JSON.stringify(projectLanded.map((e) => ({ w: e.written, r: e.removed, k: e.kept, reasons: e.reasons }))),
    );
    const pulled = await door(env, ["project", "pull", "--project", checkout]);
    check(pulled.code === 0 && /"written":0/.test(pulled.out), "project pull afterwards has nothing new to write", pulled.out.trim() || pulled.err.trim());
    await gw.close();

    console.log("\n== B. SANDBOX_SYNC unset: a pull syncs the head lease first");
    const b = gateway("ondemand", { GAS_PROJECT_SYNC_MS: "1000" });
    await b.gw.door.listen();
    const checkoutB = join(run, "checkout-b");
    makeCheckout(checkoutB);
    const startedB = await door(b.env, ["start", "--project", checkoutB]);
    check(startedB.code === 0, "start --project", startedB.err.trim());
    const watchingB = door(b.env, ["project", "watch", "--project", checkoutB, "--every", "300"], { background: true });
    await b.gw.classifyRequest(newTurn("run the build"));
    const tb = await b.gw.runTool("printf 'int main(void) { return 7; }\\n' > src/main.c && echo edited");
    const ranB = Date.now();
    check(tb.ran === true, "the edit runs", why(tb));
    const arrivedB = await waitFor(() => read(join(checkoutB, "src/main.c")) === "int main(void) { return 7; }\n", 20_000);
    console.log(`  TIMING  mid-turn, without SANDBOX_SYNC=each, the edit was in the checkout ${Date.now() - ranB} ms after the call returned`);
    check(arrivedB, "the edit reaches the checkout mid-turn, with no turn end", watchingB.err.slice(-300));
    await stop(watchingB.child);
    await b.gw.close();

    console.log("\n== C. LEMON_CLASSIFY=off with AXIS_TASK: the catalog children work on the checkout");
    const c = gateway("catalog", {
      LEMON_CLASSIFY: "off",
      AXIS_TASK: "Investigate a production regression and propose a fix. Reproduce locally if you can.",
      AXIS_JEV_REPLAY: join(STACK, "demos/jev_broker_poster/jev.replay.json"),
      AXIS_CATALOG: join(STACK, "catalog/deskside.catalog.json"),
      SANDBOX_SYNC: "each",
      GAS_PROJECT_SYNC_MS: "0",
    });
    await c.gw.door.listen();
    const checkoutC = join(run, "checkout-c");
    makeCheckout(checkoutC);
    const startedC = await door(c.env, ["start", "--project", checkoutC]);
    check(startedC.code === 0, "start --project", startedC.err.trim());
    const minted = (c.gw.identity.catalogAdmit?.authorities || []).filter((a) => a.mint);
    const investigation = minted.find((a) => a.label === "Investigation");
    const testing = minted.find((a) => a.label === "Testing");
    check(investigation && testing, "AXIS_TASK minted Investigation and Testing", JSON.stringify(minted.map((a) => [a.label, a.lease_id, a.envelope])));
    if (investigation && testing) {
      const watchingC = door(c.env, ["project", "watch", "--project", checkoutC, "--every", "300"], { background: true });
      const tc1 = await c.gw.runTool("cat src/main.c", undefined, null, investigation.role_id);
      check(
        tc1.ran === true && tc1.event.lease_id === investigation.lease_id && out(tc1).trimEnd() === "int main(void) { return 0; }",
        "Investigation reads the checkout's files in its own lease",
        `${tc1.event?.lease_id} ${why(tc1)}`,
      );
      const tc2 = await c.gw.runTool("printf 'int main(void) { return 3; }\\n' > src/main.c && echo edited", undefined, null, testing.role_id);
      check(tc2.ran === true && tc2.event.lease_id === testing.lease_id && /edited/.test(out(tc2)), "Testing edits in its own lease", `${tc2.event?.lease_id} ${why(tc2)}`);
      const arrivedC = await waitFor(() => read(join(checkoutC, "src/main.c")) === "int main(void) { return 3; }\n", 20_000);
      check(arrivedC, "Testing's edit reaches the checkout", watchingC.err.slice(-300));
      const statusC = git(checkoutC, "status", "--porcelain").split("\n").filter(Boolean).sort();
      check(JSON.stringify(statusC) === JSON.stringify(["?? .env", " M src/main.c"].sort()), "git status shows only that edit", JSON.stringify(statusC));
      await stop(watchingC.child);
    }
    await c.gw.close();
  } finally {
    for (const c of children) await stop(c);
    for (const g of gateways) await g.close().catch(() => {});
    await stop(helper);
  }
  const kept = fails !== 0 || process.env.KEEP === "1";
  if (!kept) rmSync(run, { recursive: true, force: true });
  console.log(`\n${fails === 0 ? "PROJECT PROBE: PASS" : `PROJECT PROBE: ${fails} FAILED`}${kept ? ` (kept ${run})` : ""}`);
  process.exitCode = fails === 0 ? 0 : 1;
}

main().catch((e) => {
  console.error(`PROJECT PROBE: ERROR ${e.stack || e}`);
  process.exitCode = 2;
});
