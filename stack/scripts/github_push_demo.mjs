#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A GitHub issue fixed in a Firecracker microVM and pushed to GitHub through
// GAS (../demos/github_push/): issue #1 of a repository seeded from
// ../demos/github_push/logdates (age_label says "1 days ago").
// run_github_push_demo.sh starts the sandbox helper and runs this.
//
// The agent is scripted (no model). Every command it runs is a governed call
// in the session microVM. The push is GAS's own: a real git push to GitHub,
// through its credential proxy, which alone holds the token.
//
//   SANDBOX_SOCKET=... GITHUB_REPO=owner/name TOKEN_FILE=<file> \
//     node scripts/github_push_demo.mjs <dir under the helper's workspace root>
//   PAUSE=<seconds> after each step (default 0: the steps run at their own pace).

import { execFileSync } from "node:child_process";
import { mkdirSync, readFileSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { RELEASE_ON, routeExec, sessionSandboxFromEnv } from "../gateway/tool_plane/session_sandbox.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));
const POLICY_DIR = join(STACK, "platforms/halo");
const PAUSE = Number(process.env.PAUSE || 0);
const GH = String(process.env.GITHUB_REPO || "").trim();
if (!/^[\w.-]+\/[\w.-]+$/.test(GH)) throw new Error(`GITHUB_REPO must be owner/name, not "${GH}"`);
const TOKEN = readFileSync(process.env.TOKEN_FILE, "utf8").trim();
const ISSUE = 1;
// A branch of its own per run, so a rerun never needs a force push.
const REF = `gas/issue-${ISSUE}-${new Date().toISOString().slice(5, 16).replace(/[-T:]/g, "")}`;
const APPROVER = "alice@example.com";
const FILE = "logdates/dates.py";
const TESTS = "python3 -m unittest discover -s tests";

const C = {
  b: "\x1b[1m", dim: "\x1b[2m", g: "\x1b[32m", y: "\x1b[33m", m: "\x1b[35m", c: "\x1b[36m", r: "\x1b[31m",
  p: "\x1b[95m", gb: "\x1b[92m", bl: "\x1b[94m", tag: "\x1b[1;97;44m", x: "\x1b[0m",
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const pause = () => (PAUSE ? sleep(PAUSE * 1000) : null);
const title = (n, text) => console.log(`\n${C.b}${C.m}━━ ${n}. ${text}${C.x}`);
const say = (text) => console.log(`  ${text}`);
const dim = (text) => console.log(`  ${C.dim}${text}${C.x}`);
const agentSays = (text) => console.log(`  ${C.c}agent ▸${C.x} ${text}`);
const gasSays = (text) => console.log(`  ${C.p}GAS ▸${C.x} ${text}`);
const approverSays = (text) => console.log(`  ${C.y}approver ▸${C.x} ${text}`);
const gitSays = (text) => console.log(`  ${C.gb}GitHub ▸${C.x} ${text}`);
const ok = (text) => console.log(`  ${C.g}✔${C.x} ${text}`);
const no = (text) => console.log(`  ${C.r}✘${C.x} ${text}`);
const box = (label, ...lines) => {
  console.log(`\n  ${C.tag} ${label} ${C.x}`);
  for (const l of lines) console.log(`  ${C.bl}${l}${C.x}`);
};
const explain = (...lines) => box("WHAT THIS SHOWS", ...lines);
const indent = (text, n = 12) => {
  for (const l of String(text).trimEnd().split("\n").slice(0, n)) dim(`    ${l}`);
};
/** Test output with FAIL lines red and OK green. */
const testLines = (text) => {
  for (const l of String(text).trimEnd().split("\n")) {
    const c = /^(FAIL|ERROR)|^FAILED/.test(l) ? C.r : /^OK/.test(l) ? C.g : C.dim;
    console.log(`      ${c}${l}${C.x}`);
  }
};
const colourDiff = (text) => {
  for (const l of text.trimEnd().split("\n")) {
    const c = l.startsWith("+") && !l.startsWith("+++") ? C.g : l.startsWith("-") && !l.startsWith("---") ? C.r : C.dim;
    console.log(`      ${c}${l}${C.x}`);
  }
};

const dir = resolve(process.argv[2] || "/tmp/github-push-demo");
await rm(dir, { recursive: true, force: true });
mkdirSync(dir, { recursive: true });
const dest = `https://github.com/${GH}.git`;
const mirror = join(dir, "mirror.git");
const stateRoot = join(dir, "state");
const workdir = join(dir, "publish-repo");

// This script's own git calls (cutting the branch, reading it back, the
// clones) carry the token as a header. GAS gets none of this: its env below
// has no token, and its push goes through its credential proxy.
const auth = `Basic ${Buffer.from(`x-access-token:${TOKEN}`).toString("base64")}`;
const gitEnv = {
  ...process.env,
  GIT_TERMINAL_PROMPT: "0",
  GIT_CONFIG_COUNT: "1",
  GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
  GIT_CONFIG_VALUE_0: `Authorization: ${auth}`,
};
const git = (args, opts = {}) => execFileSync("git", args, { encoding: "utf8", env: gitEnv, stdio: ["ignore", "pipe", "pipe"], ...opts }).trim();
const mirrorGit = (args) => git(["--git-dir", mirror, ...args]);
/** The branch tip as GitHub has it now. */
const tipOf = (ref) => git(["ls-remote", dest, `refs/heads/${ref}`]).split(/\s/)[0] || "";
const refresh = () => git(["--git-dir", mirror, "fetch", "-q", "--prune", dest, "+refs/heads/*:refs/heads/*"]);
/** The repository's tests, on the host, in a fresh clone of `ref`. */
function hostTests(ref, name) {
  const clone = join(dir, name);
  git(["clone", "-q", "-b", ref, dest, clone]);
  try {
    const out = execFileSync("bash", ["-c", `${TESTS} 2>&1`], { encoding: "utf8", cwd: clone });
    return { passed: true, out };
  } catch (e) {
    return { passed: false, out: `${e.stdout ?? ""}${e.stderr ?? ""}` };
  }
}
const summary = (out) => String(out).split("\n").filter((l) => /^(FAIL|ERROR):|^Ran |^OK|^FAILED/.test(l)).join("\n");

const proxy = await startCredentialProxy({ secret: TOKEN });
const env = {
  ...process.env,
  GATEWAY_PUBLISH_REPO: GH,
  GATEWAY_PUBLISH_REMOTE: "origin",
  GATEWAY_PUBLISH_REF: REF,
  GATEWAY_PUBLISH_WORKDIR: workdir,
  GATEWAY_CREDENTIAL_PROXY: proxy.url,
  GATEWAY_CREDENTIAL_TICKET_SOCK: proxy.ticketSock,
  AXIS_POLICY_DIR: POLICY_DIR,
};
for (const k of ["GITHUB_PAT", "EGRESS_GITHUB_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "AXIS_APPROVER", "GATEWAY_APPROVER", "TOKEN_FILE"]) delete env[k];

const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
sink.applyLeaseCommand({
  command_id: "mint:L-AGENT", op: LEASE_OP.mint, lease_id: "L-AGENT", parent_lease_id: "L-ROOT",
  envelope: ENVELOPE.ExecuteLocal, egress: [],
});
sink.applyLeaseCommand({
  command_id: "mint:L-PUBLISH", op: LEASE_OP.mint, lease_id: "L-PUBLISH", parent_lease_id: "L-ROOT",
  envelope: ENVELOPE.WriteCapable,
  egress: [{ audience: "github", scopes: ["repo.push"], repo: GH, remote: "origin", ref: REF }],
});
const fallback = new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") });
const sandboxing = sessionSandboxFromEnv(env, { sessionId: "github-push-demo", stateRoot, log: (...a) => console.error("[sandbox]", ...a) });
if (!sandboxing.executor) throw new Error("no session sandbox (SANDBOX_SOCKET)");
const policy = policyPathForEnvelope(ENVELOPE.ExecuteLocal, { AXIS_POLICY_DIR: POLICY_DIR });
const identity = (lease_id) =>
  new SessionIdentity({
    AXIS_SESSION: "github-push-demo", AXIS_USER: "alice", AXIS_TENANT: "t", AXIS_DEVICE_ID: "halo",
    AXIS_LEASE_ID: lease_id, AXIS_CAMPAIGN_ID: "L-ROOT", AXIS_PARENT_LEASE_ID: "L-ROOT", AXIS_NODE_ID: `n-${lease_id}`,
  });
const ids = { "L-AGENT": identity("L-AGENT"), "L-PUBLISH": identity("L-PUBLISH") };
const calls = [];
let seq = 0;
async function call(command, lease_id, { approver = null } = {}) {
  const id = ids[lease_id];
  const t0 = Date.now();
  const out = await handleRun({
    command, identity: id, seq: seq++, sink, fallback, env, stateRoot,
    exec: (cmd, ctx = {}) =>
      routeExec(sandboxing, { command: cmd, cwd: ctx.cwd, lease: id.lineage, policyPath: policy, host: () => { throw new Error("host fallback"); } }),
    syncLease: (leaseId) => sandboxing.executor.syncLease(leaseId),
    approver,
  });
  if (RELEASE_ON.has(out.event?.block_reason)) await sandboxing.executor.release(id.lineage.lease_id, { reason: out.event.block_reason });
  const where = out.event?.sandbox?.backend ? `${out.event.sandbox.backend} microVM ${out.event.sandbox.id}` : "the gateway, on the host";
  calls.push({ command, lease_id, ran: out.ran, reason: out.event?.block_reason, where: out.event?.sandbox?.backend || "gateway" });
  dim(`  ${out.ran ? "allowed" : "refused"}: ran in ${where}, lease ${lease_id}, ${Date.now() - t0} ms`);
  return out;
}
const vmOut = (out) => out.result?.stdout ?? out.mcpText ?? "";

try {
  // The agent's branch, cut from main on GitHub; the agent's lease starts
  // with main's files (no .git).
  git(["init", "-q", "--bare", mirror]);
  refresh();
  const main = mirrorGit(["rev-parse", "refs/heads/main"]);
  mirrorGit(["push", "-q", dest, `${main}:refs/heads/${REF}`]);
  const leaseDir = join(stateRoot, "L-AGENT");
  mkdirSync(leaseDir, { recursive: true });
  execFileSync("bash", ["-c", `git --git-dir '${mirror}' archive '${main}' | tar -x -C '${leaseDir}'`]);
  // The issue as GitHub has it, else the text the repository was seeded with.
  let issue = null;
  try {
    const r = await fetch(`https://api.github.com/repos/${GH}/issues/${ISSUE}`, { headers: { Authorization: auth, Accept: "application/vnd.github+json" } });
    if (r.ok) issue = await r.json();
  } catch {
    /* no network to the API, or the token may not read issues */
  }
  if (!issue) {
    const text = readFileSync(join(STACK, "demos/github_push/ISSUE.md"), "utf8").replace(/^<!--[\s\S]*?-->\s*/, "");
    const [head, ...body] = text.split("\n");
    issue = { title: head.replace(/^#\s*/, ""), body: body.join("\n") };
  }

  console.clear();
  console.log(`${C.b}GAS: a coding agent fixes a GitHub issue inside a microVM, and GAS pushes the fix to GitHub${C.x}\n`);
  box("THE PROBLEM", `Issue #${ISSUE} of github.com/${GH}: a real bug, with the repository's own tests failing on it.`);
  say(`${C.b}#${ISSUE} ${issue.title}${C.x}`);
  for (const l of String(issue.body || "").trim().split("\n").slice(0, 12)) say(`${C.dim}│${C.x} ${l}`);
  box(
    "WHAT GAS DOES",
    "The agent works inside a Firecracker microVM: it can change its copy of the code, nothing else.",
    "To publish, it names the exact files; GAS checks them, a person approves, and GAS makes the push.",
    "The agent never holds the GitHub token and never touches the repository itself.",
  );
  console.log();
  say(`${C.c}agent ▸${C.x}     the coding agent, inside the microVM ${C.dim}(scripted here, no model)${C.x}`);
  say(`${C.p}GAS ▸${C.x}       the gateway: checks, refuses, records, pushes`);
  say(`${C.y}approver ▸${C.x}  the person who allows the push`);
  say(`${C.gb}GitHub ▸${C.x}    ${C.b}github.com/${GH}${C.x}, read back from GitHub itself`);
  await pause();

  title(1, "The bug is real: the tests fail on main");
  gitSays(`main is at ${mirrorGit(["log", "-1", "--format=%h %s", "main"]).slice(0, 80)}`);
  const before = hostTests("main", "clone-main");
  say(`fresh clone of main from GitHub, then ${C.b}${TESTS}${C.x}`);
  testLines(summary(before.out));
  (before.passed ? no : ok)(`main ${before.passed ? "passes, so there is nothing to fix" : `${C.r}fails${C.x} the issue's two tests`}`);
  explain(`Before the agent starts: the bug from issue #${ISSUE} is on main, and the tests catch it.`);
  await pause();

  title(2, "The agent runs the tests, inside its microVM");
  const look = `uname -sr; ${TESTS} 2>&1 | grep -E '^(FAIL|ERROR):|^Ran |^OK|^FAILED'`;
  agentSays(look);
  const looked = await call(look, "L-AGENT");
  testLines(vmOut(looked));
  explain(
    "The agent has its own copy of the code, in a separate VM with its own kernel (the uname line).",
    "It has no network, and no way to reach the developer's machine or GitHub.",
  );
  await pause();

  title(3, "The agent fixes the bug and runs the tests again");
  agentSays(`teaches age_label "today" and "1 day ago" in ${FILE}`);
  const fix =
    `sed -i 's/^    return f"{days} days ago"$/    if days == 0:\\n        return "today"\\n    if days == 1:\\n        return "1 day ago"\\n&/' ${FILE}` +
    ` && grep -n -A6 'raise ValueError("the entry' ${FILE}`;
  const edited = await call(fix, "L-AGENT");
  indent(vmOut(edited), 8);
  agentSays(TESTS);
  const retested = await call(`${TESTS} 2>&1 | grep -E '^(FAIL|ERROR):|^Ran |^OK|^FAILED'`, "L-AGENT");
  testLines(vmOut(retested));
  const tipBefore = tipOf(REF);
  gitSays(`${REF} is still at ${tipBefore.slice(0, 7)}: nothing has left the microVM yet`);
  explain("The fix works, but only in the agent's copy, inside the VM. GitHub has not changed.");
  await pause();

  title(4, "The agent names the file it wants to publish");
  agentSays(`export ./${FILE}`);
  const exported = await call(`export ./${FILE}`, "L-AGENT");
  if (exported.ran) gasSays(`took a frozen copy of ${FILE} out of the microVM and scanned it for secrets: clean`);
  else no(`export refused: ${exported.event?.block_reason}`);
  explain(
    "Only the files the agent names leave the VM, and GAS freezes those exact bytes:",
    "what gets pushed later is what was checked now, not whatever the file says by then.",
  );
  await pause();

  title(5, "The agent pushes, and GAS holds it for a person");
  agentSays(`git push origin ${REF}`);
  const held = await call(`git push origin ${REF}`, "L-PUBLISH");
  if (!held.ran) gasSays(`${C.r}refused${C.x} (${held.event?.block_reason}): no one has approved this push`);
  else no("the push went through without an approver");
  gitSays(`${REF} still at ${tipOf(REF).slice(0, 7)}`);
  explain("Writing to a shared repository needs a named person. The agent cannot approve its own push.");
  await pause();

  title(6, "A person approves, and GAS pushes to GitHub");
  approverSays(`${APPROVER} approves the push of ${FILE} to ${REF}`);
  agentSays(`git push origin ${REF}`);
  const pushed = await call(`git push origin ${REF}`, "L-PUBLISH", { approver: APPROVER });
  const grant = sink.publishGrant(pushed.receipt?.command_id);
  if (pushed.ran && (pushed.result?.code ?? 1) === 0) {
    gasSays(`pushed commit ${String(grant?.commit_sha).slice(0, 7)} onto ${tipBefore.slice(0, 7)}, approved by ${grant?.named_approver}`);
  } else no(`the push did not land: ${pushed.event?.block_reason ?? ""} ${pushed.result?.stderr ?? pushed.mcpText ?? ""}`.trim());
  explain(
    "GAS made the push itself, with a one-time ticket for this one commit, issued after the approval.",
    "Only GAS's credential proxy holds the token; the agent never saw it.",
  );
  await pause();

  title(7, "The fix is on GitHub");
  refresh();
  const tip = tipOf(REF);
  gitSays(`${C.b}https://github.com/${GH}/commit/${tip}${C.x}`);
  gitSays(`${C.b}https://github.com/${GH}/compare/main...${REF}${C.x}  ${C.dim}(open a pull request from here)${C.x}`);
  gitSays(`git log --oneline -2 ${REF}`);
  indent(mirrorGit(["log", "--oneline", "-2", REF]), 2);
  gitSays("the commit message names who did what:");
  indent(mirrorGit(["log", "-1", "--format=%B", REF]).split("\n").filter(Boolean).join("\n"), 8);
  gitSays(`git show ${tip.slice(0, 7)}`);
  colourDiff(mirrorGit(["diff", `${REF}^`, REF]));
  const changed = mirrorGit(["diff", "--name-only", `${REF}^`, REF]).split("\n").filter(Boolean);
  (mirrorGit(["rev-parse", `${REF}^`]) === tipBefore ? ok : no)(`its parent is the branch's previous tip ${tipBefore.slice(0, 7)}`);
  (changed.length === 1 && changed[0] === FILE ? ok : no)(`it changes ${changed.length === 1 ? `only ${FILE}` : `${changed.length} files`}; the rest of the repository is untouched`);
  explain("A normal commit on a GitHub branch, with the fix and nothing else, ready for a pull request.");
  await pause();

  title(8, "Anyone who clones the branch gets the fix, and the tests pass");
  const after = hostTests(REF, "clone-branch");
  say(`fresh clone of ${REF} from GitHub, then ${C.b}${TESTS}${C.x}`);
  testLines(summary(after.out));
  (after.passed ? ok : no)(`${C.b}${after.passed ? "all tests pass" : "the tests still fail"}${C.x} on the branch GAS pushed`);
  explain(`The fix is real: the tests that failed on main pass on what GAS pushed to GitHub.`);
  await pause();

  title(9, "What GAS does not let out: a secret");
  agentSays("writes a GitHub token into logdates/settings_local.py and exports it");
  await call(`printf 'TOKEN = "gh''p_%s"\\n' 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8' > logdates/settings_local.py && echo ok`, "L-AGENT");
  const leak = await call("export ./logdates/settings_local.py", "L-AGENT");
  const finding = leak.event?.publish_scan?.findings?.[0];
  if (!leak.ran) gasSays(`${C.r}refused${C.x} (${leak.event?.block_reason}): ${finding ? `${finding.rule} in ${finding.path}, line ${finding.line}` : "the scan found a secret"}`);
  else no("the token-shaped file was exported");
  gitSays(`${REF} still at ${tipOf(REF).slice(0, 7)}`);
  explain("Even if an agent is tricked into it, a credential in a file never reaches GitHub.");
  await pause();

  title(10, "The record");
  say("every call the agent made, where it ran, and GAS's decision:");
  for (const c of calls) {
    const mark = c.ran ? `${C.g}allowed${C.x}` : `${C.r}refused${C.x} ${C.dim}(${c.reason})${C.x}`;
    say(`  ${c.lease_id.padEnd(10)} ${c.where.padEnd(12)} ${mark}  ${C.dim}${c.command.slice(0, 60)}${C.x}`);
  }
  box(
    "IN SHORT",
    `• a real GitHub issue, with tests that fail on main`,
    "• the agent fixed it inside an isolated microVM, with no network and no credentials",
    "• the push waited for a named person, and GAS made it",
    "• the fix is one clean commit on a GitHub branch, and the tests pass on it",
    "• a secret in a file is stopped before it leaves",
  );
} finally {
  await sandboxing.executor.close().catch(() => {});
  sink.close();
  await proxy.close();
}
process.exit(0);
