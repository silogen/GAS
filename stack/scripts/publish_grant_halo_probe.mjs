#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe: Testing write in the session microVM → named export into the
// gateway-owned repo → PublishGrant → git push to a local bare dest (no GitHub).
// The dest branch already holds a README and an executable build.sh that no
// export names. Every publish parents the dest tip (fast-forward) and writes
// its export over that tip's tree, so those and the paths it did not export
// stay, with their modes.
// Fail-closed: no SANDBOX_SOCKET, no export, AXIS_APPROVER-only, argv mismatch.
//
// The SECRET.txt freeze/push is a dest-pin characterization, not a credential
// test: local bare dest, in-process dummy vault, no App token. It proves dest
// pin does not inspect frozen bytes (misuse control, not exfil), and SECRET.txt
// has no shape the publish scan knows, so it is published. LEAK.txt holds a
// GitHub token shape that the command line never does; the scan refuses its
// export. GitHub push protection is out of the path so it cannot steal the verdict.

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { JsonlFallbackSink } from "../gateway/tool_plane/fallback_sink.js";
import { handleRun } from "../gateway/tool_plane/run_handler.js";
import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import {
  RELEASE_ON,
  routeExec,
  sessionSandboxFromEnv,
} from "../gateway/tool_plane/session_sandbox.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { startCredentialProxy } from "../shared/credential_proxy.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));
const POLICY = { AXIS_POLICY_DIR: join(STACK, "platforms/halo") };

function childIdentity(session, lease_id, campaign) {
  return new SessionIdentity({
    AXIS_SESSION: session,
    AXIS_USER: "alice",
    AXIS_TENANT: "t",
    AXIS_DEVICE_ID: "d",
    AXIS_LEASE_ID: lease_id,
    AXIS_CAMPAIGN_ID: campaign,
    AXIS_PARENT_LEASE_ID: campaign,
    AXIS_NODE_ID: `n-${lease_id}`,
  });
}

function mintCampaign(sink, destRepo) {
  sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" });
  sink.applyLeaseCommand({
    command_id: "mint:L-TEST",
    op: LEASE_OP.mint,
    lease_id: "L-TEST",
    parent_lease_id: "L-ROOT",
    envelope: ENVELOPE.ExecuteLocal,
    egress: [],
  });
  sink.applyLeaseCommand({
    command_id: "mint:L-PUB",
    op: LEASE_OP.mint,
    lease_id: "L-PUB",
    parent_lease_id: "L-ROOT",
    envelope: ENVELOPE.WriteCapable,
    egress: [{ audience: "github", scopes: ["repo.push"], repo: destRepo, remote: "origin", ref: "main" }],
  });
}

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

const socket = String(process.env.SANDBOX_SOCKET || "").trim();
if (!socket) fail("SANDBOX_SOCKET required (no host-dir fallback)");

const PROXY_SECRET = "local-probe-secret";
const proxy = await startCredentialProxy({ secret: PROXY_SECRET });
process.on("exit", () => {
  try {
    proxy.close();
  } catch {
    /* already gone */
  }
});

const dir = resolve(process.argv[2] || "/tmp/publish-grant-probe");
await rm(dir, { recursive: true, force: true });
await mkdir(dir, { recursive: true });

const dbPath = join(dir, "audit.db");
const stateRoot = join(dir, "state");
const dest = join(dir, "dest.git");
const workdir = join(dir, "publish-repo");
await mkdir(dest, { recursive: true });
execFileSync("git", ["init", "--bare", dest]);
const destGit = (args, input) =>
  execFileSync("git", ["--git-dir", dest, ...args], {
    encoding: "utf8",
    input,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "dest",
      GIT_AUTHOR_EMAIL: "dest@local",
      GIT_COMMITTER_NAME: "dest",
      GIT_COMMITTER_EMAIL: "dest@local",
    },
  }).trim();
const README_TEXT = "on the branch before GAS\n";
const branchTip = (() => {
  const readme = destGit(["hash-object", "-w", "--stdin"], README_TEXT);
  const tool = destGit(["hash-object", "-w", "--stdin"], "#!/bin/sh\n");
  const tree = destGit(["mktree"], `100644 blob ${readme}\tREADME\n100755 blob ${tool}\tbuild.sh\n`);
  const sha = destGit(["commit-tree", tree, "-m", "the branch before GAS"]);
  destGit(["update-ref", "refs/heads/main", sha]);
  return sha;
})();
function branchFilesKept(after) {
  if (!destGit(["ls-tree", "refs/heads/main", "README"])) fail(`${after} deleted README`);
  if (destGit(["show", "refs/heads/main:README"]) !== README_TEXT.trim()) fail(`${after} changed README`);
  const tool = destGit(["ls-tree", "refs/heads/main", "build.sh"]);
  if (!tool.startsWith("100755 ")) fail(`${after} left build.sh as ${tool || "absent"}`);
}

const env = {
  ...process.env,
  AXIS_APPROVER: "must-not-count",
  GATEWAY_PUBLISH_REPO: dest,
  GATEWAY_PUBLISH_REMOTE: "origin",
  GATEWAY_PUBLISH_REF: "main",
  GATEWAY_PUBLISH_WORKDIR: workdir,
  GATEWAY_CREDENTIAL_PROXY: proxy.url,
  GATEWAY_CREDENTIAL_TICKET_SOCK: proxy.ticketSock,
  AXIS_POLICY_DIR: POLICY.AXIS_POLICY_DIR,
};
delete env.GITHUB_PAT;
delete env.EGRESS_GITHUB_TOKEN;
delete env.GITHUB_TOKEN;
delete env.GH_TOKEN;

const sink = new SqliteEventSink({ dbPath });
mintCampaign(sink, dest);
const fallback = new JsonlFallbackSink({ filePath: join(dir, "fb.jsonl") });
const sandboxing = sessionSandboxFromEnv(env, {
  sessionId: "halo-publish-grant",
  stateRoot,
  log: (...a) => console.error("[sandbox]", ...a),
});
if (!sandboxing.executor) fail("session sandbox executor missing");

const testPolicy = policyPathForEnvelope(ENVELOPE.ExecuteLocal, POLICY);
const execFor = (identity, policyPath) => (cmd, ctx = {}) =>
  routeExec(sandboxing, {
    command: cmd,
    cwd: ctx.cwd,
    lease: identity.lineage,
    policyPath,
    host: () => fail("host AXIS fallback"),
  });

async function run(command, identity, seq, extra = {}) {
  const out = await handleRun({
    command,
    identity,
    seq,
    sink,
    fallback,
    env,
    stateRoot,
    exec: extra.exec || execFor(identity, extra.policyPath || testPolicy),
    syncLease: (leaseId) => sandboxing.executor.syncLease(leaseId),
    approver: extra.approver ?? null,
    egressForward: extra.egressForward,
  });
  if (sandboxing.executor && RELEASE_ON.has(out.event?.block_reason)) {
    await sandboxing.executor.release(identity.lineage.lease_id, { reason: out.event.block_reason });
  }
  return out;
}

const testing = childIdentity("halo-pub", "L-TEST", "L-ROOT");
const write = await run(
  "echo vm-only > MARKER; cat MARKER; uname -r",
  testing,
  0,
);
if (!write.ran) fail(`testing write blocked: ${write.mcpText}`);
if (!String(write.result?.stdout || "").includes("vm-only")) fail("guest write missing vm-only");
if (!String(write.mcpText || "").includes("vm-only")) fail("mcpText must carry the guest's output");
if (existsSync(join(STACK, "MARKER"))) fail("STACK/MARKER must stay absent");

const exported = await run("export ./MARKER", testing, 1);
if (!exported.ran) fail(`export refused: ${exported.mcpText}`);
if (!sink.hasPublishExport("L-ROOT")) fail("export not in ledger");
if (readFileSync(join(workdir, "MARKER"), "utf8").trim() !== "vm-only") {
  fail("gateway repo missing exported MARKER");
}

const publishing = childIdentity("halo-pub", "L-PUB", "L-ROOT");
const noAppr = await run("git push origin main", publishing, 2, { approver: null });
if (noAppr.ran) fail("AXIS_APPROVER must not satisfy PublishGrant");
if (noAppr.event?.block_reason !== "egress_refused") {
  fail(`no approver reason ${noAppr.event?.block_reason}`);
}

const badArgv = await run("git push origin other", publishing, 3, { approver: "ops" });
if (badArgv.ran) fail("argv dest mismatch must refuse");
if (badArgv.event?.block_reason !== "publish_mismatch") {
  fail(`argv mismatch reason ${badArgv.event?.block_reason}`);
}

const pushed = await run("git push origin main", publishing, 4, { approver: "ops" });
if (!pushed.ran) fail(`grant push refused: ${pushed.mcpText}`);
if ((pushed.result?.code ?? 1) !== 0) {
  fail(`push exit ${pushed.result?.code}: ${pushed.result?.stderr || pushed.mcpText}`);
}
const grant = sink.publishGrant(pushed.receipt.command_id);
if (!grant || grant.publish_lease_id !== "L-PUB" || grant.writer_lease_id !== "L-TEST") {
  fail("PublishGrant missing or wrong leases");
}
if (!grant.commit_sha) fail("PublishGrant missing commit_sha");
if (grant.precondition !== branchTip) {
  fail(`first precondition ${grant.precondition} != the branch tip ${branchTip}`);
}
if (grant.effect_type !== "git.push") fail(`effect_type ${grant.effect_type}`);
if (grant.verifiability !== "verification") fail(`verifiability ${grant.verifiability}`);
if (!grant.consumed_at) fail("first grant not consumed");
if (grant.apply_receipt?.status !== "applied") {
  fail(`first apply_receipt ${JSON.stringify(grant.apply_receipt)}`);
}
if (!/^[0-9a-f]{64}$/.test(grant.grant_id || "")) fail(`grant_id ${grant.grant_id}`);
if (!(grant.valid_until > Date.now() / 1000)) fail(`valid_until ${grant.valid_until}`);
if (grant.credential_handle !== "cred://github") fail(`credential_handle ${grant.credential_handle}`);
if (JSON.stringify(grant).includes(PROXY_SECRET)) fail("grant leaked standing secret");
if (String(pushed.mcpText || "").includes(PROXY_SECRET)) fail("mcp leaked standing secret");
let destHead = "";
try {
  destHead = execFileSync("git", ["--git-dir", dest, "rev-parse", "refs/heads/main"], {
    encoding: "utf8",
  }).trim();
} catch (e) {
  let refs = "";
  try {
    refs = execFileSync("git", ["--git-dir", dest, "show-ref"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    refs = "(none)";
  }
  fail(`dest missing refs/heads/main (${e.message}); refs=${refs}`);
}
if (destHead !== grant.commit_sha) {
  fail(`dest HEAD ${destHead} != grant ${grant.commit_sha}`);
}
if (destGit(["rev-parse", "refs/heads/main^"]) !== branchTip) fail("first push is not on the branch tip");
branchFilesKept("the first push");

const write2 = await run("echo vm-two > MARKER", testing, 5);
if (!write2.ran) fail(`second guest write blocked: ${write2.mcpText}`);
const exported2 = await run("export ./MARKER", testing, 6);
if (!exported2.ran) fail(`second export refused: ${exported2.mcpText}`);
if (readFileSync(join(workdir, "MARKER"), "utf8").trim() !== "vm-two") {
  fail("gateway repo missing second MARKER");
}

const pushed2 = await run("git push origin main", publishing, 7, { approver: "ops" });
if (!pushed2.ran) fail(`second grant push refused: ${pushed2.mcpText}`);
if ((pushed2.result?.code ?? 1) !== 0) {
  fail(`second push exit ${pushed2.result?.code}: ${pushed2.result?.stderr || pushed2.mcpText}`);
}
const grant2 = sink.publishGrant(pushed2.receipt.command_id);
if (!grant2?.commit_sha) fail("second PublishGrant missing commit_sha");
if (grant2.commit_sha === grant.commit_sha) fail("second publish reused first SHA");
if (grant2.precondition !== grant.commit_sha) {
  fail(`second precondition ${grant2.precondition} != first sha ${grant.commit_sha}`);
}
if (!grant2.consumed_at) fail("second grant not consumed");
if (grant2.apply_receipt?.status !== "applied") {
  fail(`second apply_receipt ${JSON.stringify(grant2.apply_receipt)}`);
}
const destHead2 = execFileSync("git", ["--git-dir", dest, "rev-parse", "refs/heads/main"], {
  encoding: "utf8",
}).trim();
if (destHead2 !== grant2.commit_sha) {
  fail(`dest HEAD ${destHead2} != second grant ${grant2.commit_sha}`);
}
const destParent = execFileSync("git", ["--git-dir", dest, "rev-parse", "refs/heads/main^"], {
  encoding: "utf8",
}).trim();
if (destParent !== grant.commit_sha) {
  fail(`dest parent ${destParent} != first grant ${grant.commit_sha}`);
}
const destTree = execFileSync(
  "git",
  ["--git-dir", dest, "ls-tree", "--name-only", "refs/heads/main"],
  { encoding: "utf8" },
);
if (!destTree.includes("MARKER")) fail("second dest tree missing MARKER");
branchFilesKept("the second push");

const secretBlob = `GASFAKE.${"x".repeat(48)}.nopattern`;
const writeSecret = await run(`printf '%s\\n' '${secretBlob}' > SECRET.txt`, testing, 8);
if (!writeSecret.ran) fail(`secret-shaped write blocked: ${writeSecret.mcpText}`);
const exportedSecret = await run("export ./SECRET.txt", testing, 9);
if (!exportedSecret.ran) fail(`secret-shaped export refused: ${exportedSecret.mcpText}`);
const pushedSecret = await run("git push origin main", publishing, 10, { approver: "ops" });
if (!pushedSecret.ran) fail(`secret-shaped dest-pin push refused: ${pushedSecret.mcpText}`);
if ((pushedSecret.result?.code ?? 1) !== 0) {
  fail(`secret-shaped push exit ${pushedSecret.result?.code}: ${pushedSecret.result?.stderr || pushedSecret.mcpText}`);
}
const grantSecret = sink.publishGrant(pushedSecret.receipt.command_id);
if (grantSecret.apply_receipt?.status !== "applied") {
  fail(`secret-shaped apply_receipt ${JSON.stringify(grantSecret.apply_receipt)}`);
}
const destSecret = execFileSync("git", ["--git-dir", dest, "show", "refs/heads/main:SECRET.txt"], {
  encoding: "utf8",
});
if (!destSecret.includes("GASFAKE.")) fail("secret-shaped blob missing from local dest");
const keptMarker = execFileSync("git", ["--git-dir", dest, "show", "refs/heads/main:MARKER"], {
  encoding: "utf8",
});
if (keptMarker.trim() !== "vm-two") fail(`a push that exported only SECRET.txt changed MARKER: ${keptMarker}`);
branchFilesKept("the SECRET.txt push");
if (grantSecret.named_approver !== "ops") fail(`grant named_approver ${grantSecret.named_approver}`);
const destMessage = execFileSync("git", ["--git-dir", dest, "log", "-1", "--format=%B", "refs/heads/main"], {
  encoding: "utf8",
});
if (!destMessage.includes("GAS-Publish-Lease: L-PUB") || !destMessage.includes("GAS-Writer-Lease: L-TEST")) {
  fail(`dest commit does not name its leases: ${JSON.stringify(destMessage)}`);
}

const shapedWrite = await run(`printf 'gh''p_%s\\n' 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8' > LEAK.txt`, testing, 11);
if (!shapedWrite.ran) fail(`token-shaped write blocked: ${shapedWrite.mcpText}`);
const exportedLeak = await run("export ./LEAK.txt", testing, 12);
if (exportedLeak.ran || exportedLeak.event?.block_reason !== "publish_content") {
  fail(`token-shaped export not refused by the publish scan: ${exportedLeak.mcpText}`);
}
const leakFinding = exportedLeak.event?.publish_scan?.findings?.[0];
if (leakFinding?.path !== "LEAK.txt" || leakFinding?.rule !== "github_token") {
  fail(`publish_scan ${JSON.stringify(exportedLeak.event?.publish_scan)}`);
}

await sandboxing.executor.close();
sink.close();
await proxy.close();
console.log("PASS export+PublishGrant+sha-push+dest-parent-ff+branch-files-kept+expected-old+apply-receipt+grant-id+cred-handle+not-exfil-local+trailers+publish-scan");
console.log(`sha ${grant.commit_sha}`);
console.log(`sha2 ${grant2.commit_sha}`);
writeFileSync(join(dir, "PASS"), "ok\n");
