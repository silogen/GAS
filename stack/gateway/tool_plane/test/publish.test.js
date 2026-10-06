// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile, mkdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";

import { ENVELOPE } from "../../../shared/envelope_policy.js";
import {
  argvMatchesGrant,
  canExportFromLease,
  commitManifest,
  copyExportPaths,
  destParentAfterFetch,
  ensurePublishRepo,
  grantMatches,
  hashFile,
  nameExportPaths,
  parseWorkspaceExport,
  publishDestFrom,
  relExportPath,
  skippedCoversPath,
  verifyFrozenManifest,
} from "../../../shared/publish.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { LEASE_OP } from "../../../shared/lease_authority.js";

/** Export freeze joins on the derived root, not a caller campaign_id. */
function mintCampaignLeases(sink, writers) {
  assert.equal(
    sink.applyLeaseCommand({ command_id: "mint:L-ROOT", op: LEASE_OP.mint, lease_id: "L-ROOT" }).ok,
    true,
  );
  for (const id of writers) {
    assert.equal(
      sink.applyLeaseCommand({
        command_id: `mint:${id}`,
        op: LEASE_OP.mint,
        lease_id: id,
        parent_lease_id: "L-ROOT",
      }).ok,
      true,
    );
  }
}

test("parseWorkspaceExport is path-shaped, not shell export", () => {
  assert.deepEqual(parseWorkspaceExport("export ./MARKER"), { paths: ["./MARKER"] });
  assert.deepEqual(parseWorkspaceExport("export a/b c"), { paths: ["a/b", "c"] });
  assert.deepEqual(parseWorkspaceExport("export notes.txt"), { paths: ["notes.txt"] });
  assert.equal(parseWorkspaceExport("export MARKER"), null);
  assert.equal(parseWorkspaceExport("export FOO"), null);
  assert.equal(parseWorkspaceExport("export PATH"), null);
  assert.equal(parseWorkspaceExport("export FOO=bar"), null);
  assert.equal(parseWorkspaceExport("export -n MARKER"), null);
  assert.equal(parseWorkspaceExport("echo export MARKER"), null);
});

test("publishDestFrom prefers operator pin; argv match does not invent dest", () => {
  const lease = {
    egress: [{ audience: "github", scopes: ["repo.push"], repo: "from-catalog", remote: "origin", ref: "main" }],
  };
  assert.deepEqual(
    publishDestFrom(lease, {
      GATEWAY_PUBLISH_REPO: "from-env",
      GATEWAY_PUBLISH_REMOTE: "origin",
      GATEWAY_PUBLISH_REF: "main",
    }),
    { ok: true, reason: null, repo: "from-env", remote: "origin", ref: "main" },
  );
  assert.equal(publishDestFrom({ egress: [] }, {}).ok, false);
  assert.equal(argvMatchesGrant({ remote: "", ref: "", argvRemote: false, argvRef: false }, { remote: "origin", ref: "main" }), true);
  assert.equal(argvMatchesGrant({ remote: "origin", ref: "main", argvRemote: true, argvRef: true }, { remote: "origin", ref: "main" }), true);
  assert.equal(argvMatchesGrant({ remote: "origin", ref: "other", argvRemote: true, argvRef: true }, { remote: "origin", ref: "main" }), false);
});

test("canExportFromLease is Testing/Remediation only; Publish is not a source", () => {
  assert.equal(canExportFromLease({ lease_id: "T", envelope: ENVELOPE.ExecuteLocal, egress: [] }), true);
  assert.equal(canExportFromLease({ lease_id: "R", envelope: ENVELOPE.WriteCapable, egress: [] }), true);
  assert.equal(canExportFromLease({ lease_id: "I", envelope: ENVELOPE.ReadOnly, egress: [] }), false);
  assert.equal(
    canExportFromLease({
      lease_id: "P",
      envelope: ENVELOPE.WriteCapable,
      egress: [{ audience: "github", scopes: ["repo.push"] }],
    }),
    false,
  );
});

test("relExportPath refuses sibling and absolute paths", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-rel-"));
  try {
    const ws = join(dir, "L-TEST");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "MARKER"), "vm-only\n");
    const ok = relExportPath(ws, "MARKER");
    assert.equal(ok.ok, true);
    assert.equal(ok.rel, "MARKER");
    assert.equal(relExportPath(ws, "../L-PUB/MARKER").ok, false);
    assert.equal(relExportPath(ws, "/etc/passwd").ok, false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("skippedCoversPath and freeze refuse named symlink paths", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-skip-"));
  try {
    const ws = join(dir, "L-TEST");
    await mkdir(join(ws, "otherdir"), { recursive: true });
    await writeFile(join(ws, "MARKER"), "ok\n");
    await writeFile(join(ws, "otherdir", "a.txt"), "a\n");
    const { symlinkSync } = await import("node:fs");
    symlinkSync("otherdir", join(ws, "venv"));
    assert.equal(skippedCoversPath("MARKER", ["venv (symlink)"]), false);
    assert.equal(skippedCoversPath("venv/a.txt", ["venv (symlink)"]), true);
    assert.equal(nameExportPaths({ workspace: ws, paths: ["./MARKER"] }).ok, true);
    assert.equal(
      nameExportPaths({ workspace: ws, paths: ["./MARKER"], skipped: ["venv (symlink)"] }).ok,
      true,
    );
    const viaLink = nameExportPaths({ workspace: ws, paths: ["venv/a.txt"] });
    assert.equal(viaLink.ok, false);
    assert.equal(viaLink.reason, "export_symlink");
    const recorded = nameExportPaths({
      workspace: ws,
      paths: ["./MARKER"],
      skipped: ["MARKER (symlink)"],
    });
    assert.equal(recorded.ok, false);
    assert.equal(recorded.reason, "export_symlink");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("copy-at-freeze hashes writer bytes and does not commit", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-copy-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "MARKER"), "vm-only\n");
    assert.equal(ensurePublishRepo(repo, { repoUrl: "", remote: "" }).ok, true);
    const copied = copyExportPaths({ workspace: ws, paths: ["MARKER"], repoDir: repo });
    assert.equal(copied.ok, true);
    assert.equal(copied.copied.length, 1);
    assert.equal(copied.copied[0].path, "MARKER");
    assert.equal(copied.copied[0].hash, hashFile(join(ws, "MARKER")));
    assert.equal(copied.copied[0].hash, hashFile(join(repo, "MARKER")));
    assert.equal(readFileSync(join(repo, "MARKER"), "utf8"), "vm-only\n");
    assert.equal(verifyFrozenManifest(repo, copied.copied).ok, true);
    assert.throws(() => execFileSync("git", ["-C", repo, "rev-parse", "HEAD"], { stdio: "pipe" }));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("commitManifest returns SHA and drops leftover tree paths", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-sha-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "MARKER"), "vm-only\n");
    await writeFile(join(ws, "OTHER"), "leak\n");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    const first = copyExportPaths({ workspace: ws, paths: ["MARKER", "OTHER"], repoDir: repo });
    assert.equal(first.ok, true);
    const builtAll = commitManifest(repo, { command_id: "C1", paths: first.copied });
    assert.equal(builtAll.ok, true);
    assert.match(builtAll.sha, /^[0-9a-f]{40,64}$/);
    const markerOnly = copyExportPaths({ workspace: ws, paths: ["MARKER"], repoDir: repo });
    const built = commitManifest(repo, { command_id: "C2", paths: markerOnly.copied });
    assert.equal(built.ok, true);
    const tree = execFileSync("git", ["-C", repo, "ls-tree", "--name-only", "HEAD"], { encoding: "utf8" });
    assert.match(tree, /MARKER/);
    assert.equal(tree.includes("OTHER"), false);
    const parents = execFileSync("git", ["-C", repo, "rev-list", "--parents", "-n", "1", "HEAD"], {
      encoding: "utf8",
    }).trim().split(/\s+/);
    assert.equal(parents.length, 1, "orphan when dest ref is missing");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

function plantDestTip(repo, { name = "old.txt", body = "remote\n" } = {}) {
  const blob = execFileSync("git", ["-C", repo, "hash-object", "-w", "--stdin"], {
    encoding: "utf8",
    input: body,
  }).trim();
  const tree = execFileSync("git", ["-C", repo, "mktree"], {
    encoding: "utf8",
    input: `100644 blob ${blob}\t${name}\n`,
  }).trim();
  const sha = execFileSync("git", ["-C", repo, "commit-tree", tree, "-m", "dest tip"], {
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "dest",
      GIT_AUTHOR_EMAIL: "dest@local",
      GIT_COMMITTER_NAME: "dest",
      GIT_COMMITTER_EMAIL: "dest@local",
    },
  }).trim();
  execFileSync("git", ["-C", repo, "update-ref", "refs/gas-dest/tip", sha]);
  return sha;
}

test("commitManifest parents dest tip; tree stays freeze-derived", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-parent-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "MARKER"), "vm-only\n");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    const destTip = plantDestTip(repo);
    const copied = copyExportPaths({ workspace: ws, paths: ["MARKER"], repoDir: repo });
    assert.equal(copied.ok, true);
    assert.deepEqual(destParentAfterFetch(repo, { code: 0, stdout: "", stderr: "" }), {
      ok: true,
      reason: null,
      parent: destTip,
    });
    const built = commitManifest(repo, {
      command_id: "C-FF",
      paths: copied.copied,
      parent: destTip,
    });
    assert.equal(built.ok, true);
    const parent = execFileSync("git", ["-C", repo, "rev-parse", "HEAD^"], { encoding: "utf8" }).trim();
    assert.equal(parent, destTip);
    const tree = execFileSync("git", ["-C", repo, "ls-tree", "--name-only", "HEAD"], { encoding: "utf8" });
    assert.match(tree, /MARKER/);
    assert.equal(tree.includes("old.txt"), false);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("destParentAfterFetch: missing ref is orphan; auth fail is closed", () => {
  assert.deepEqual(
    destParentAfterFetch("/tmp", {
      code: 1,
      stderr: "fatal: couldn't find remote ref refs/heads/main",
      stdout: "",
    }),
    { ok: true, reason: null, parent: null },
  );
  assert.deepEqual(
    destParentAfterFetch("/tmp", {
      code: 128,
      stderr: "fatal: Authentication failed for 'https://example.test/dest.git/'",
      stdout: "",
    }),
    { ok: false, reason: "dest_fetch", parent: null },
  );
});

test("grantMatches requires two leases and a SHA", () => {
  const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "main" };
  const publishLease = { lease_id: "L-PUB" };
  const grant = {
    publish_lease_id: "L-PUB",
    writer_lease_id: "L-TEST",
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    approval: "approved",
    commit_sha: "a".repeat(40),
  };
  assert.equal(grantMatches(grant, { publishLease, dest }), true);
  assert.equal(grantMatches(grant, { publishLease: { lease_id: "L-TEST" }, dest }), false);
  assert.equal(grantMatches({ ...grant, writer_lease_id: "L-PUB" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, commit_sha: "not-a-sha" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, approval: "held" }, { publishLease, dest }), false);
});

test("ledger grant and campaign export freeze a single writer", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-led-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    assert.equal(sink.ok(), true);
    mintCampaignLeases(sink, ["L-TEST", "L-OTHER"]);
    const sha = "b".repeat(40);
    const manifest = [{ path: "MARKER", hash: "sha256:" + "c".repeat(64) }];
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C1",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-PUB",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest,
        commit_sha: sha,
      }).ok,
      false,
    );
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C1",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest,
        commit_sha: "short",
      }).ok,
      false,
    );
    const minted = sink.recordPublishGrant({
      command_id: "C1",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      manifest,
      commit_sha: sha,
    });
    assert.equal(minted.ok, true);
    assert.equal(sink.publishGrant("C1").writer_lease_id, "L-TEST");
    assert.equal(
      sink.recordPublishExport({
        command_id: "E1",
        lease_id: "L-TEST",
        campaign_id: "forged",
        paths: manifest,
      }).ok,
      true,
    );
    assert.equal(
      sink.recordPublishExport({
        command_id: "E2",
        lease_id: "L-OTHER",
        campaign_id: "forged",
        paths: manifest,
      }).ok,
      true,
    );
    const frozen = sink.campaignPublishExport("L-ROOT");
    assert.equal(frozen.ok, false);
    assert.equal(frozen.reason, "multi_writer");
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("ledger records export intent before freeze hashes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-int-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    assert.equal(sink.ok(), true);
    mintCampaignLeases(sink, ["L-TEST"]);
    const hash = "sha256:" + "c".repeat(64);
    assert.equal(
      sink.recordPublishExport({
        command_id: "E1",
        lease_id: "L-TEST",
        campaign_id: "forged",
        paths: ["MARKER"],
      }).ok,
      true,
    );
    const pending = sink.campaignPublishExport("L-ROOT");
    assert.equal(pending.ok, false);
    assert.equal(pending.reason, "incomplete");
    assert.equal(sink.freezePublishExport("E1", [{ path: "MARKER", hash }]).ok, true);
    const frozen = sink.campaignPublishExport("L-ROOT");
    assert.equal(frozen.ok, true);
    assert.equal(frozen.writer_lease_id, "L-TEST");
    assert.equal(frozen.manifest[0].hash, hash);
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});
