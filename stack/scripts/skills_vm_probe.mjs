#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// GAS's skill set in the session VM, end to end below the harness: the
// launcher's plan (planSkills), the launch record, the gateway's session
// sandbox (sessionSandboxFromEnv) and a lease policy composed with every_lease,
// against a real sandbox-helper whose skills drive holds the set.
//
//   node scripts/skills_vm_probe.mjs --socket <helper.sock> --set <dir> --state-root <dir> --work <dir> [--standin-user] [--refused]
//
// The helper must have backend.skills_source <dir> and skills_digest its pin
// (node scripts/skills.mjs digest <dir>), and workspace_roots covering
// --state-root. With --refused its skills_digest is another pin, so it boots
// every VM without the drive: the launcher (scripts/harness_launch.mjs) asks a
// person through a real approver, and the probe answers as one. --standin-user
// judges the owner check for a uid that is not the caller's, for a set the
// caller owns (no sudo); the launcher itself runs only for a set the caller
// does not own. The unit tests and halo_claude_harness_adapter_e2e.sh cover
// that check itself. The DefenseClaw screen is a stand-in that passes every
// file, for the same reason.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { requestOnce } from "../approver/protocol.js";
import { startApprover } from "../approver/server.js";
import { digestFile } from "../shared/policy_digest.js";
import { selectPolicyForLease } from "../shared/envelope_policy.js";
import { STOP_LAUNCH, WITHOUT_SKILLS, asksBeforeWithout, planSkills, readSkillTree, treeDigest } from "../shared/skills.js";
import { ensureLeaseWorkspace } from "../shared/state_namespace.js";
import { startMarkerDefenseClaw } from "../shared/testing/fake_defenseclaw_marker.js";
import { SANDBOX_REFUSED_CODE, sessionSandboxFromEnv } from "../gateway/tool_plane/session_sandbox.js";

const STACK = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const args = {};
for (let i = 2; i < process.argv.length; i += 1) {
  const key = process.argv[i].replace(/^--/, "");
  if (key === "standin-user" || key === "refused") args[key] = true;
  else args[key] = process.argv[++i];
}
if (!args.socket || !args.set || !args["state-root"] || !args.work) {
  console.error("usage: skills_vm_probe.mjs --socket S --set DIR --state-root DIR --work DIR [--standin-user] [--refused]");
  process.exit(2);
}

const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};

// policyFolder NAME PATHS: the platform's envelope policies, and a pinned
// capability file granting PATHS to every lease.
function policyFolder(name, paths) {
  const dir = join(args.work, name);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  for (const env of ["readonly", "execlocal", "writecapable"]) {
    for (const ext of ["yaml", "digest"]) copyFileSync(join(STACK, "platforms/halo", `axis-policy-${env}.${ext}`), join(dir, `axis-policy-${env}.${ext}`));
  }
  const caps = readFileSync(join(STACK, "platforms/halo/axis-capabilities.yaml"), "utf8").replace(/\s*$/, "\n");
  writeFileSync(
    join(dir, "axis-capabilities.yaml"),
    `${caps}  gas-skills:\n    description: the probe's skill set, read-only.\n    read_only:\n${paths.map((p) => `      - ${p}\n`).join("")}every_lease: [gas-skills]\n`,
  );
  writeFileSync(join(dir, "axis-capabilities.digest"), `${digestFile(join(dir, "axis-capabilities.yaml"))}\n`);
  return dir;
}

const set = resolve(args.set);
const pin = treeDigest(readSkillTree(set).entries);
const skillName = readSkillTree(set).entries.find((e) => e.kind === "dir" && e.path !== "." && !e.path.includes("/"))?.path;
const skillMd = readFileSync(join(set, skillName, "SKILL.md"), "utf8");
const both = policyFolder("policy-both", [set, "/skills"]);
const hostOnly = policyFolder("policy-host-only", [set]);
const clean = async () => ({
  producer: "defenseclaw",
  class: "clean",
  verdict: "admit",
  reachable: true,
  severity: "NONE",
  rule_ids: [],
  latency_ms: 1,
  policy_digest: "sha256:stand-in",
});
const base = {
  GAS_SKILLS: "on",
  GAS_SKILLS_DIR: set,
  GAS_SKILLS_DIGEST: pin,
  SANDBOX_SOCKET: args.socket,
  SANDBOX_PROFILE: "high_assurance",
};
const user = args["standin-user"] ? { uid: 4242, gids: [] } : undefined;
const plan = (over) => planSkills({ env: { ...base, ...over }, consult: clean, platform: process.platform, ...(user ? { user } : {}) });

const stateRoot = resolve(args["state-root"]);
let n = 0;
async function session(record, policyDir) {
  n += 1;
  const env = {
    SANDBOX_SOCKET: args.socket,
    SANDBOX_PROFILE: "high_assurance",
    AXIS_POLICY_DIR: policyDir,
    AUDIT_DB: join(args.work, `audit-${n}.db`),
    GAS_HARNESS_LAUNCH: JSON.stringify(record),
  };
  const { executor } = sessionSandboxFromEnv(env, { sessionId: `skills-probe-${process.pid}-${n}`, stateRoot, log: () => {} });
  const leaseId = `L${n}`;
  const workspace = ensureLeaseWorkspace(stateRoot, leaseId);
  const selected = selectPolicyForLease({ envelope: "ReadOnly" }, env);
  const run = (command) => executor.exec({ command, workspace, lease: { lease_id: leaseId }, policyPath: selected.policy, env: {} });
  return { executor, run, selected };
}

/** The helper has the pinned set: the launch lists /skills, and a call reads it. */
async function pinnedSet() {
  const loaded = await plan({ AXIS_POLICY_DIR: both });
  check("the launch lists the set for the session VM (the helper shows the pin)", loaded.state === "loaded" && loaded.root === "/skills", `${loaded.state} ${loaded.reason ?? ""}`);
  check(
    "the list names /skills, never the host folder",
    Boolean(loaded.text?.includes(`(/skills/${skillName}/SKILL.md)`)) && !loaded.text.includes(set),
    loaded.text?.split("\n").at(-1),
  );
  const ungranted = await plan({ AXIS_POLICY_DIR: hostOnly });
  check("a grant that covers only the host folder keeps the list out", ungranted.reason === "not_granted_to_every_lease", ungranted.reason);
  const standard = await plan({ AXIS_POLICY_DIR: both, SANDBOX_PROFILE: "standard" });
  check("so does a standard profile (a container has no drive)", standard.reason === "session_sandbox_not_high_assurance", standard.reason);

  const record = { version: 1, tools: [], skills: loaded };
  const listed = await session(record, both);
  check("the lease's ReadOnly policy is composed with every_lease", listed.selected.verified && readFileSync(listed.selected.policy, "utf8").includes("/skills"), listed.selected.policy);
  const read = await listed.run(`cat /skills/${skillName}/SKILL.md`);
  check("a call reads the pinned SKILL.md through the gateway's session sandbox", read.code === 0 && read.stdout === skillMd.trim(), JSON.stringify({ code: read.code, stderr: read.stderr }));
  const scripted = readSkillTree(set).entries.find((e) => e.kind === "file" && e.executable);
  if (scripted) {
    const ran = await listed.run(`/skills/${scripted.path}`);
    check(`a skill's script runs by its absolute path (${scripted.path})`, ran.code === 0, JSON.stringify({ code: ran.code, stdout: ran.stdout, stderr: ran.stderr }));
  }
  const wrote = await listed.run(`echo changed > /skills/${skillName}/SKILL.md`);
  check(
    "and cannot change it",
    wrote.code !== 0 && wrote.code !== SANDBOX_REFUSED_CODE && /Read-only file system|Permission denied/.test(wrote.stderr),
    wrote.stderr,
  );
  await listed.executor.close?.();

  const withoutGrant = await session(record, hostOnly);
  const denied = await withoutGrant.run(`cat /skills/${skillName}/SKILL.md`);
  check(
    "the same read under a policy without the /skills grant is refused by AXIS, in a sandbox that ran",
    denied.code !== 0 && denied.code !== SANDBOX_REFUSED_CODE && /Permission denied/.test(denied.stderr) && !denied.stdout.includes(`name: ${skillName}`),
    JSON.stringify({ code: denied.code, stderr: denied.stderr }),
  );
  await withoutGrant.executor.close?.();

  const other = { ...loaded, digest: `sha256:${createHash("sha256").update("another set").digest("hex")}` };
  const mismatched = await session({ ...record, skills: other }, both);
  const refused = await mismatched.run(`cat /skills/${skillName}/SKILL.md`);
  check(
    "a launch that listed another set gets no sandbox at all (skills_mismatch)",
    refused.code === SANDBOX_REFUSED_CODE && /skills_mismatch/.test(refused.stderr),
    refused.stderr,
  );
  check("and nothing can be prewarmed for it", (await mismatched.executor.warm()) === null);
  await mismatched.executor.close?.();
}

/**
 * scripts/harness_launch.mjs plan against the helper that refused the set,
 * screened by a DefenseClaw stand-in and asking a real approver, which the
 * probe answers as a person would. Returns the record of the launch that went
 * on without the skills.
 */
async function launcherAsks() {
  const sockets = { gateway: join(args.work, "approver-gw.sock"), admin: join(args.work, "approver-admin.sock") };
  const approver = await startApprover({ gatewaySocket: sockets.gateway, adminSocket: sockets.admin, timeoutS: 5 });
  const dc = await startMarkerDefenseClaw({ marker: "SKILLS-PROBE-NEVER-IN-A-SKILL" });
  const token = join(args.work, "dc-token");
  writeFileSync(token, "tok", { mode: 0o600 });
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    TMPDIR: args.work,
    LANG: "C.UTF-8",
    ...base,
    AXIS_POLICY_DIR: both,
    AXIS_SESSION: "skills-probe",
    APPROVER_GATEWAY_SOCKET: sockets.gateway,
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: token,
  };
  let launches = 0;
  const launch = (over = {}) =>
    new Promise((done) => {
      launches += 1;
      const record = join(args.work, `launch-${launches}.json`);
      const child = spawn(process.execPath, [join(STACK, "scripts/harness_launch.mjs"), "plan", "--record", record, "--out", join(args.work, `launch-${launches}`)], {
        cwd: args.work,
        env: { ...env, ...over },
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (c) => (stdout += c));
      child.stderr.on("data", (c) => (stderr += c));
      child.on("close", (code) => done({ code, stdout, stderr, record }));
    });
  const admin = (msg) => requestOnce(sockets.admin, { approver: "probe-person", ...msg });
  const answerNext = async (answer) => {
    for (let i = 0; i < 600; i += 1) {
      const [q] = (await admin({ op: "list" })).pending ?? [];
      if (q) {
        await admin({ op: "answer", approval_id: q.approval_id, answer });
        return q;
      }
      await new Promise((r) => setTimeout(r, 50));
    }
    return null;
  };
  const last = (text) => text.trim().split("\n").at(-1);
  try {
    const going = launch();
    const asked = await answerNext(WITHOUT_SKILLS);
    const went = await going;
    check(
      "the launcher asks a person through GAS's approver, naming why",
      asked?.kind === "question" && asked.header === "Skill set" && asked.question.includes("helper refused it: skills digest mismatch"),
      asked?.question ?? "no question",
    );
    let record = null;
    try {
      record = JSON.parse(readFileSync(went.record, "utf8"));
    } catch {
      /* checked below */
    }
    check(
      `answered "${WITHOUT_SKILLS}", it launches without the list, and the record says who agreed`,
      went.code === 0 &&
        /GAS_SKILLS_STATE='refused'/.test(went.stdout) &&
        !went.stdout.includes("GAS_SKILLS_FILE") &&
        record?.skills?.reason === "session_vm_set_refused" &&
        record?.skills?.confirmed_without?.approver === "probe-person",
      JSON.stringify({ code: went.code, stderr: last(went.stderr), skills: record?.skills }),
    );

    const stopping = launch();
    await answerNext(STOP_LAUNCH);
    const stopped = await stopping;
    check(`answered "${STOP_LAUNCH}", the launch stops (exit 2)`, stopped.code === 2 && /answered "Stop the launch": the launch stops/.test(stopped.stderr), last(stopped.stderr));

    const unanswered = await launch();
    check("unanswered in time, the launch stops (exit 2)", unanswered.code === 2 && /the question was expired \(timeout\): the launch stops/.test(unanswered.stderr), last(unanswered.stderr));

    const alone = await launch({ APPROVER_GATEWAY_SOCKET: "" });
    check("with no approver to ask, the launch stops (exit 2)", alone.code === 2 && /there is no approver to ask/.test(alone.stderr), last(alone.stderr));
    return record;
  } finally {
    await approver.close();
    await dc.close();
  }
}

/** The helper refused the set: a person decides, and the gateway still checks. */
async function refusedSet() {
  const missed = await plan({ AXIS_POLICY_DIR: both });
  check(
    "a helper that refused the set: the plan has no list, and the helper's reason",
    missed.state === "refused" && missed.reason === "session_vm_set_refused" && /skills digest mismatch/.test(missed.vm?.refused ?? "") && !("text" in missed),
    `${missed.reason} ${missed.vm?.refused ?? ""}`,
  );
  check("so a person decides before the launch goes on without it", asksBeforeWithout(missed));

  let record = { version: 1, tools: [], skills: { ...missed, confirmed_without: { approver: "probe-person" } } };
  if (args["standin-user"]) console.log("SKIP the launcher itself: its owner check needs a set the caller does not own (sudo)");
  else record = (await launcherAsks()) ?? record;

  const without = await session(record, both);
  const empty = await without.run("ls -A /skills | wc -l");
  check(
    "the launch a person let go on gets its sandbox, with nothing at /skills",
    empty.code === 0 && empty.stdout.trim() === "0",
    JSON.stringify({ code: empty.code, stdout: empty.stdout, stderr: empty.stderr }),
  );
  await without.executor.close?.();

  const claimed = await session({ version: 1, tools: [], skills: { ...missed, state: "loaded", digest: pin } }, both);
  const refused = await claimed.run("true");
  check("a launch that claims the set anyway gets no sandbox (skills_mismatch)", refused.code === SANDBOX_REFUSED_CODE && /skills_mismatch/.test(refused.stderr), refused.stderr);
  await claimed.executor.close?.();
}

if (args.refused) await refusedSet();
else await pinnedSet();

if (failures.length) {
  console.error(`FAILED: ${failures.join(", ")}`);
  process.exit(1);
}
console.log("skills_vm_probe: every check passed");
