// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { mkdtemp, rm, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteEventSink } from "../sqlite_events.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { SessionIdentity } from "../identity.js";
import { handleRun } from "../run_handler.js";
import { ADMISSION_DECISION, BLOCK_REASON } from "../disposition.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";
import { ENVELOPE } from "../../../shared/envelope_policy.js";
import {
  commitManifest,
  copyExportPaths,
  ensurePublishRepo,
  hashFile,
  publishCommitMessage,
  readExportFiles,
  scanFrozenManifest,
  writeExportFiles,
} from "../../../shared/publish.js";
import { PUBLISH_SCAN_VERSION } from "../../../shared/publish_scan.js";

// Assembled at run time, so no literal here has a credential's shape for the
// repository's secret scanning to flag.
const TOKEN = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0", "K1l2M3n4O5p6Q7r8"].join("");

const githubDest = [{ audience: "github", scopes: ["repo.push"], repo: "git://example/dest.git", remote: "origin", ref: "main" }];

function mint(sink, lease_id, parent_lease_id = null, extra = {}) {
  const r = sink.applyLeaseCommand({
    command_id: `mint:${lease_id}`,
    op: LEASE_OP.mint,
    lease_id,
    parent_lease_id,
    envelope: extra.envelope ?? null,
    egress: extra.egress ?? [],
  });
  assert.equal(r.ok, true, r.error || r.code);
}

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

function publishEnv(dir) {
  return {
    GATEWAY_PUBLISH_REPO: "git://example/dest.git",
    GATEWAY_PUBLISH_REMOTE: "origin",
    GATEWAY_PUBLISH_REF: "main",
    GATEWAY_PUBLISH_WORKDIR: join(dir, "publish-repo"),
  };
}

const missingDest = async () => ({
  code: 1,
  stdout: "",
  stderr: "fatal: couldn't find remote ref refs/heads/main",
  stdoutRaw: "",
  stderrRaw: "fatal: couldn't find remote ref refs/heads/main",
});

/** A writer, a publisher and their root, and the writer's workspace with `files`. */
async function withPublishCampaign(files, fn) {
  const dir = await mkdtemp(join(tmpdir(), "pub-content-"));
  const stateRoot = join(dir, "state");
  const dbPath = join(dir, "audit.db");
  const sink = new SqliteEventSink({ dbPath });
  try {
    mint(sink, "L-ROOT");
    mint(sink, "L-TEST", "L-ROOT", { envelope: ENVELOPE.ExecuteLocal });
    mint(sink, "L-PUB", "L-ROOT", { envelope: ENVELOPE.WriteCapable, egress: githubDest });
    for (const [name, body] of Object.entries(files)) {
      await mkdir(join(stateRoot, "L-TEST", name, ".."), { recursive: true });
      await writeFile(join(stateRoot, "L-TEST", name), body);
    }
    await fn({ dir, stateRoot, dbPath, sink, repo: join(dir, "publish-repo") });
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
}

function exportRun(ctx, command, seq = 0) {
  return handleRun({
    command,
    identity: childIdentity("sess-exp", "L-TEST", "L-ROOT"),
    seq,
    sink: ctx.sink,
    fallback: new JsonlFallbackSink({ filePath: join(ctx.dir, "fb-exp.jsonl") }),
    env: publishEnv(ctx.dir),
    stateRoot: ctx.stateRoot,
    syncLease: async () => ({ ok: true }),
    exec: async () => {
      throw new Error("AXIS must not run");
    },
  });
}

function pushRun(ctx, calls) {
  return handleRun({
    command: "git push origin main",
    identity: childIdentity("sess-pub", "L-PUB", "L-ROOT"),
    seq: 0,
    sink: ctx.sink,
    fallback: new JsonlFallbackSink({ filePath: join(ctx.dir, "fb-pub.jsonl") }),
    env: publishEnv(ctx.dir),
    stateRoot: ctx.stateRoot,
    approver: "ops",
    exec: async () => {
      throw new Error("AXIS must not run");
    },
    destFetch: async () => {
      calls.fetched += 1;
      return missingDest();
    },
    egressForward: async () => {
      calls.pushed += 1;
      return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
    },
  });
}

function toolcallRows(dbPath) {
  const db = new Database(dbPath, { readonly: true });
  try {
    return db
      .prepare("SELECT data FROM events WHERE event = 'axis.toolcall' ORDER BY id")
      .all()
      .map((r) => JSON.parse(r.data));
  } finally {
    db.close();
  }
}

test("readExportFiles scans before anything is copied; writeExportFiles copies the bytes it read", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-read-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "MARKER"), "vm-only\n");
    await writeFile(join(ws, "notes.txt"), `remember ${TOKEN}\n`);
    assert.equal(ensurePublishRepo(repo, {}).ok, true);

    const refused = copyExportPaths({ workspace: ws, paths: ["MARKER", "notes.txt"], repoDir: repo });
    assert.equal(refused.ok, false);
    assert.equal(refused.reason, BLOCK_REASON.publish_content);
    assert.deepEqual(refused.scan.findings, [{ rule: "github_token", path: "notes.txt", line: 1 }]);
    assert.equal(existsSync(join(repo, "MARKER")), false, "a finding copies nothing, not even the clean file");

    const read = readExportFiles({ workspace: ws, paths: ["MARKER"] });
    assert.equal(read.ok, true);
    assert.equal(read.scan.findings_total, 0);
    await writeFile(join(ws, "MARKER"), `swapped after the scan ${TOKEN}\n`);
    const written = writeExportFiles({ repoDir: repo, files: read.files });
    assert.equal(written.ok, true);
    assert.equal(readFileSync(join(repo, "MARKER"), "utf8"), "vm-only\n");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("scanFrozenManifest verifies the frozen copy, then scans those bytes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-frozen-"));
  try {
    const repo = join(dir, "publish-repo");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    await writeFile(join(repo, "clean.txt"), "fine\n");
    await writeFile(join(repo, "legacy.txt"), `remember ${TOKEN}\n`);
    const clean = [{ path: "clean.txt", hash: hashFile(join(repo, "clean.txt")) }];
    const held = [...clean, { path: "legacy.txt", hash: hashFile(join(repo, "legacy.txt")) }];

    const ok = scanFrozenManifest(repo, clean);
    assert.equal(ok.ok, true);
    assert.deepEqual({ files: ok.scan.files, total: ok.scan.findings_total }, { files: 1, total: 0 });

    const refused = scanFrozenManifest(repo, held);
    assert.equal(refused.reason, BLOCK_REASON.publish_content);
    assert.deepEqual(refused.scan.findings, [{ rule: "github_token", path: "legacy.txt", line: 1 }]);

    await writeFile(join(repo, "clean.txt"), "substituted\n");
    assert.equal(scanFrozenManifest(repo, clean).reason, "hash_mismatch");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("the publish commit names its ledger rows in trailers; a value that is not an id is dropped", async () => {
  assert.equal(publishCommitMessage("C1"), "publish C1");
  assert.equal(
    publishCommitMessage("C1", { "GAS-Command": "C1", "GAS-Publish-Lease": "L-PUB", "GAS-Writer-Lease": "a\nGAS-Forged: x" }),
    "publish C1\n\nGAS-Command: C1\nGAS-Publish-Lease: L-PUB",
  );
  const dir = await mkdtemp(join(tmpdir(), "pub-trailer-"));
  try {
    const repo = join(dir, "publish-repo");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    await writeFile(join(repo, "MARKER"), "vm-only\n");
    const built = commitManifest(repo, {
      command_id: "C1",
      paths: [{ path: "MARKER", hash: hashFile(join(repo, "MARKER")) }],
      trailers: { "GAS-Command": "C1", "GAS-Campaign": "L-ROOT" },
    });
    assert.equal(built.ok, true);
    const body = execFileSync("git", ["-C", repo, "log", "-1", "--format=%B", built.sha], { encoding: "utf8" }).trim();
    assert.equal(body, "publish C1\n\nGAS-Command: C1\nGAS-Campaign: L-ROOT");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("handleRun: an export holding a credential is refused before anything is frozen", async () => {
  await withPublishCampaign({ "notes.txt": `remember ${TOKEN}\n`, "fix.js": "export const fixed = true;\n" }, async (ctx) => {
    const out = await exportRun(ctx, "export ./fix.js ./notes.txt");
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.publish_content);
    assert.equal(out.event.admission.decision, ADMISSION_DECISION.refuse);
    assert.equal(out.event.admission.reason, BLOCK_REASON.publish_content);
    assert.deepEqual(out.event.publish_scan, {
      version: PUBLISH_SCAN_VERSION,
      files: 2,
      findings: [{ rule: "github_token", path: "notes.txt", line: 1 }],
      findings_total: 1,
    });
    assert.match(out.mcpText, /^\[blocked\] publish content \(notes\.txt line 1\)/);
    assert.equal(out.mcpText.includes("github_token"), false, "the agent is not told which rule");
    assert.equal(out.mcpText.includes(TOKEN), false);
    assert.equal(ctx.sink.hasPublishExport("L-ROOT"), false, "no intent row is left behind");
    assert.equal(existsSync(join(ctx.repo, "fix.js")), false);

    const rows = toolcallRows(ctx.dbPath).filter((e) => e.block_reason === BLOCK_REASON.publish_content);
    assert.equal(rows.length, 1);
    assert.deepEqual(rows[0].publish_scan.findings, [{ rule: "github_token", path: "notes.txt", line: 1 }]);
    assert.equal(JSON.stringify(rows[0]).includes(TOKEN), false, "the ledger never holds the match");

    const calls = { fetched: 0, pushed: 0 };
    const push = await pushRun(ctx, calls);
    assert.equal(push.ran, false);
    assert.equal(push.event.block_reason, BLOCK_REASON.egress_refused, "nothing was frozen to publish");
    assert.deepEqual(calls, { fetched: 0, pushed: 0 });

    const retry = await exportRun(ctx, "export ./fix.js", 1);
    assert.equal(retry.ran, true, "leaving the flagged file out exports the rest");
  });
});

test("handleRun: a secret file is refused by name whatever it holds", async () => {
  await withPublishCampaign({ ".env": "DEBUG=1\n" }, async (ctx) => {
    const out = await exportRun(ctx, "export ./.env");
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.publish_content);
    assert.deepEqual(out.event.publish_scan.findings, [{ rule: "secret_file", path: ".env", line: null }]);
    assert.match(out.mcpText, /\(\.env\)/);
  });
});

test("handleRun: a frozen copy that holds a credential gets no fetch, no grant and no push", async () => {
  await withPublishCampaign({}, async (ctx) => {
    assert.equal(ensurePublishRepo(ctx.repo, {}).ok, true);
    await writeFile(join(ctx.repo, "legacy.txt"), `remember ${TOKEN}\n`);
    assert.equal(
      ctx.sink.recordPublishExport({ command_id: "C-legacy", lease_id: "L-TEST", campaign_id: "L-ROOT", paths: ["legacy.txt"] }).ok,
      true,
    );
    assert.equal(
      ctx.sink.freezePublishExport("C-legacy", [{ path: "legacy.txt", hash: hashFile(join(ctx.repo, "legacy.txt")) }]).ok,
      true,
    );
    const calls = { fetched: 0, pushed: 0 };
    const out = await pushRun(ctx, calls);
    assert.equal(out.ran, false);
    assert.equal(out.event.block_reason, BLOCK_REASON.publish_content);
    assert.equal(out.event.admission.decision, ADMISSION_DECISION.refuse);
    assert.deepEqual(out.event.publish_scan.findings, [{ rule: "github_token", path: "legacy.txt", line: 1 }]);
    assert.deepEqual(calls, { fetched: 0, pushed: 0 });
    const db = new Database(ctx.dbPath, { readonly: true });
    try {
      assert.equal(db.prepare("SELECT COUNT(*) AS n FROM publish_grants").get().n, 0);
    } finally {
      db.close();
    }
  });
});

test("handleRun: a clean publish records both scans and pushes a commit that names its leases", async () => {
  await withPublishCampaign({ "fix.js": "export const fixed = true;\n" }, async (ctx) => {
    const exported = await exportRun(ctx, "export ./fix.js");
    assert.equal(exported.ran, true);
    assert.deepEqual(exported.event.publish_scan, { version: PUBLISH_SCAN_VERSION, files: 1, findings: [], findings_total: 0 });

    const calls = { fetched: 0, pushed: 0 };
    const out = await pushRun(ctx, calls);
    assert.equal(out.ran, true);
    assert.deepEqual(calls, { fetched: 1, pushed: 1 });
    assert.deepEqual(out.event.publish_scan, { version: PUBLISH_SCAN_VERSION, files: 1, findings: [], findings_total: 0 });

    const commandId = out.receipt.command_id;
    const grant = ctx.sink.publishGrant(commandId);
    const body = execFileSync("git", ["-C", ctx.repo, "log", "-1", "--format=%B", grant.commit_sha], { encoding: "utf8" }).trim();
    assert.equal(
      body,
      [
        `publish ${commandId}`,
        "",
        `GAS-Command: ${commandId}`,
        "GAS-Publish-Lease: L-PUB",
        "GAS-Writer-Lease: L-TEST",
        "GAS-Campaign: L-ROOT",
      ].join("\n"),
    );
  });
});
