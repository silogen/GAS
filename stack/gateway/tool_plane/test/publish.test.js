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
  buildPublishCommit,
  canExportFromLease,
  commitManifest,
  copyExportPaths,
  destParentAfterFetch,
  ensurePublishRepo,
  expectedOldFromParent,
  grantMatches,
  hashFile,
  nameExportPaths,
  parseWorkspaceExport,
  publishDestFrom,
  pushDestFor,
  pushGrantedSha,
  relExportPath,
  skippedCoversPath,
  verifyFrozenManifest,
  ZERO_OID,
} from "../../../shared/publish.js";
import { SqliteEventSink } from "../sqlite_events.js";
import { githubPushForward } from "../../../shared/egress_inject.js";
import { APPLY_STATUS, descriptorFor, EFFECT_TYPE, GIT_PUSH_VALID_FOR_MS, GITHUB_CREDENTIAL_HANDLE, grantIdFor, parseApplyReceipt, stampApplyReceipt, stampValidity, VERIFIABILITY } from "../../../shared/effect_grant.js";
import { LEASE_OP, LEASE_STATE } from "../../../shared/lease_authority.js";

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
  if (!writers.includes("L-PUB")) {
    assert.equal(
      sink.applyLeaseCommand({
        command_id: "mint:L-PUB",
        op: LEASE_OP.mint,
        lease_id: "L-PUB",
        parent_lease_id: "L-ROOT",
        envelope: ENVELOPE.WriteCapable,
        egress: [{ audience: "github", scopes: ["repo.push"], repo: "amd/foo", remote: "origin", ref: "main" }],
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

test("publishDestFrom uses catalog dest; env must agree and is not a dest source", () => {
  const lease = {
    egress: [{ audience: "github", scopes: ["repo.push"], repo: "amd/foo", remote: "origin", ref: "main" }],
  };
  assert.deepEqual(publishDestFrom(lease, {}), {
    ok: true,
    reason: null,
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
  });
  assert.deepEqual(
    publishDestFrom(lease, {
      GATEWAY_PUBLISH_REPO: "https://github.com/amd/foo.git",
      GATEWAY_PUBLISH_REMOTE: "origin",
      GATEWAY_PUBLISH_REF: "main",
    }),
    { ok: true, reason: null, repo: "amd/foo", remote: "origin", ref: "main" },
  );
  assert.deepEqual(
    publishDestFrom(lease, { GATEWAY_PUBLISH_REPO: "amd/other" }),
    { ok: false, reason: "publish_repo_mismatch", repo: "", remote: "", ref: "" },
  );
  assert.deepEqual(
    publishDestFrom(
      { egress: [{ audience: "github", scopes: ["repo.push"], repo: "from-catalog", remote: "origin", ref: "main" }] },
      { GATEWAY_PUBLISH_REPO: "from-env", GATEWAY_PUBLISH_REMOTE: "origin", GATEWAY_PUBLISH_REF: "main" },
    ),
    { ok: false, reason: "publish_repo_mismatch", repo: "", remote: "", ref: "" },
  );
  assert.equal(publishDestFrom({ egress: [] }, { GATEWAY_PUBLISH_REPO: "amd/foo" }).ok, false);
  assert.equal(publishDestFrom({ egress: [] }, {}).ok, false);
  assert.equal(argvMatchesGrant({ remote: "", ref: "", argvRemote: false, argvRef: false }, { remote: "origin", ref: "main" }), true);
  assert.equal(argvMatchesGrant({ remote: "origin", ref: "main", argvRemote: true, argvRef: true }, { remote: "origin", ref: "main" }), true);
  assert.equal(argvMatchesGrant({ remote: "origin", ref: "other", argvRemote: true, argvRef: true }, { remote: "origin", ref: "main" }), false);
});

test("publishDestFrom carries the row's refs pattern; GATEWAY_PUBLISH_REF pins one ref and drops it", () => {
  const lease = {
    egress: [{ audience: "github", scopes: ["repo.push"], repo: "amd/foo", remote: "origin", ref: "main", refs: "agent/*" }],
  };
  assert.deepEqual(publishDestFrom(lease, {}), { ok: true, reason: null, repo: "amd/foo", remote: "origin", ref: "main", refs: "agent/*" });
  assert.deepEqual(publishDestFrom(lease, { GATEWAY_PUBLISH_REF: "main" }), {
    ok: true,
    reason: null,
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
  });
  for (const refs of ["*", "main/*", "agent/x", ["agent/*"]]) {
    const bad = { egress: [{ ...lease.egress[0], refs }] };
    assert.equal(publishDestFrom(bad, {}).reason, "bad_dest", JSON.stringify(refs));
  }
});

test("pushDestFor: a branch the refs pattern allows becomes the dest, based on the catalog ref; anything else is refused", () => {
  const dest = { ok: true, reason: null, repo: "amd/foo", remote: "origin", ref: "main", refs: "agent/*" };
  const push = (remote, ref) => ({ remote, ref, argvRemote: Boolean(remote), argvRef: Boolean(ref) });

  const branch = pushDestFor(dest, push("origin", "agent/fix-1"));
  assert.deepEqual(branch, { ...dest, ref: "agent/fix-1", base: "main" });
  assert.equal(argvMatchesGrant(push("origin", "agent/fix-1"), branch), true);

  assert.equal(pushDestFor(dest, push("", "")), dest, "a bare git push lands on the catalog ref");
  assert.equal(pushDestFor(dest, push("origin", "main")), dest);
  assert.equal(argvMatchesGrant(push("origin", "main"), dest), true);

  for (const ref of ["other", "agent/", "agent/../main", "HEAD:agent/x", "refs/heads/agent/x", "agentx/y"]) {
    const out = pushDestFor(dest, push("origin", ref));
    assert.equal(out, dest, ref);
    assert.equal(argvMatchesGrant(push("origin", ref), out), false, ref);
  }
  const other = pushDestFor(dest, push("upstream", "agent/fix-1"));
  assert.equal(argvMatchesGrant(push("upstream", "agent/fix-1"), other), false, "the remote must still be the catalog's");

  const { refs: _refs, ...oneRef } = dest;
  assert.equal(pushDestFor(oneRef, push("origin", "agent/fix-1")), oneRef, "without refs a row has one ref, as before");
  assert.equal(argvMatchesGrant(push("origin", "agent/fix-1"), oneRef), false);
  const failed = { ok: false, reason: "no_dest", repo: "", remote: "", ref: "" };
  assert.equal(pushDestFor(failed, push("origin", "agent/fix-1")), failed);
});

test("buildPublishCommit: a new branch is parented on the base's tip, must not exist, and fails closed without a base", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-branch-"));
  const missing = { code: 1, stdout: "", stderr: "fatal: couldn't find remote ref refs/heads/agent/fix-1" };
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "MARKER"), "vm-only\n");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    const baseTip = plantDestTip(repo);
    const copied = copyExportPaths({ workspace: ws, paths: ["MARKER"], repoDir: repo });
    assert.equal(copied.ok, true);
    const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "agent/fix-1", refs: "agent/*", base: "main" };
    const fetched = [];
    const fetchDest = async (ctx) => {
      fetched.push(ctx.ref);
      if (ctx.ref !== "main") return missing;
      execFileSync("git", ["-C", repo, "update-ref", ctx.tipRef, baseTip]);
      return { code: 0, stdout: "", stderr: "" };
    };
    const built = await buildPublishCommit({ repoDir: repo, dest, command_id: "C-BR", paths: copied.copied, fetchDest });
    assert.equal(built.ok, true);
    assert.deepEqual(fetched, ["agent/fix-1", "main"]);
    assert.equal(built.parent, baseTip);
    assert.equal(built.precondition, ZERO_OID, "the branch must not exist when the push lands");
    assert.equal(execFileSync("git", ["-C", repo, "rev-parse", `${built.sha}^`], { encoding: "utf8" }).trim(), baseTip);
    const changed = execFileSync("git", ["-C", repo, "diff", "--name-status", baseTip, built.sha], { encoding: "utf8" });
    assert.equal(changed.trim(), "A\tMARKER");

    const noBase = await buildPublishCommit({
      repoDir: repo,
      dest,
      command_id: "C-NOBASE",
      paths: copied.copied,
      fetchDest: async () => missing,
    });
    assert.deepEqual([noBase.ok, noBase.reason], [false, "dest_fetch"], "a base that is not there is not an orphan");
    const baseAuth = await buildPublishCommit({
      repoDir: repo,
      dest,
      command_id: "C-BASEAUTH",
      paths: copied.copied,
      fetchDest: async (ctx) => (ctx.ref === "main" ? { code: 128, stdout: "", stderr: "fatal: Authentication failed" } : missing),
    });
    assert.deepEqual([baseAuth.ok, baseAuth.reason], [false, "dest_fetch"]);

    const existing = [];
    const onTip = await buildPublishCommit({
      repoDir: repo,
      dest,
      command_id: "C-EXISTS",
      paths: copied.copied,
      fetchDest: async (ctx) => {
        existing.push(ctx.ref);
        execFileSync("git", ["-C", repo, "update-ref", ctx.tipRef, built.sha]);
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    assert.equal(onTip.ok, true);
    assert.deepEqual(existing, ["agent/fix-1"], "an existing branch is its own parent; the base is not fetched");
    assert.equal(onTip.precondition, built.sha);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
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
    await mkdir(join(ws, ".git"), { recursive: true });
    await writeFile(join(ws, ".git", "index"), "malformed");
    assert.equal(relExportPath(ws, ".git/index").ok, false);
    assert.equal(relExportPath(ws, ".GIT/index").ok, false);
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
    await writeFile(join(repo, "MARKER"), "clobber after freeze\n");
    const clobbered = commitManifest(repo, { command_id: "C3", paths: markerOnly.copied });
    assert.equal(clobbered.ok, false);
    assert.equal(clobbered.reason, "hash_mismatch");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

function plantDestTip(repo, { name = "old.txt", body = "remote\n", mode = "100644", also = [] } = {}) {
  const blobOf = (input) =>
    execFileSync("git", ["-C", repo, "hash-object", "-w", "--stdin"], { encoding: "utf8", input }).trim();
  const entries = [{ mode, name, body }, ...also].map((e) =>
    e.mode === "160000" ? `160000 commit ${"1".repeat(40)}\t${e.name}` : `${e.mode} blob ${blobOf(e.body ?? "")}\t${e.name}`,
  );
  const tree = execFileSync("git", ["-C", repo, "mktree", "--missing"], {
    encoding: "utf8",
    input: `${entries.join("\n")}\n`,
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

test("commitManifest parents dest tip and writes the export over its tree", async () => {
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
    assert.match(tree, /old\.txt/, "a path the export did not name stays on the dest");
    const changed = execFileSync("git", ["-C", repo, "diff", "--name-status", destTip, "HEAD"], { encoding: "utf8" });
    assert.equal(changed.trim(), "A\tMARKER");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("commitManifest over a dest tip replaces only the exported path's bytes", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-over-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "old.txt"), "changed\n");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    const destTip = plantDestTip(repo);
    const copied = copyExportPaths({ workspace: ws, paths: ["old.txt"], repoDir: repo });
    const built = commitManifest(repo, { command_id: "C-OVER", paths: copied.copied, parent: destTip });
    assert.equal(built.ok, true);
    const changed = execFileSync("git", ["-C", repo, "diff", "--name-status", destTip, "HEAD"], { encoding: "utf8" });
    assert.equal(changed.trim(), "M\told.txt");
    assert.equal(execFileSync("git", ["-C", repo, "show", "HEAD:old.txt"], { encoding: "utf8" }), "changed\n");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("commitManifest over a dest tip keeps an exported path's executable bit, and a new path is 100644", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-mode-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    await writeFile(join(ws, "build.sh"), "#!/bin/sh\necho changed\n");
    await writeFile(join(ws, "new.txt"), "new\n");
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    const destTip = plantDestTip(repo, { name: "build.sh", body: "#!/bin/sh\n", mode: "100755" });
    const copied = copyExportPaths({ workspace: ws, paths: ["build.sh", "new.txt"], repoDir: repo });
    const built = commitManifest(repo, { command_id: "C-MODE", paths: copied.copied, parent: destTip });
    assert.equal(built.ok, true);
    const modes = execFileSync("git", ["-C", repo, "ls-tree", "HEAD"], { encoding: "utf8" })
      .trim()
      .split("\n")
      .map((l) => [l.split("\t")[1], l.split(" ")[0]]);
    assert.deepEqual(Object.fromEntries(modes), { "build.sh": "100755", "new.txt": "100644" });
    const summary = execFileSync("git", ["-C", repo, "diff", "--summary", destTip, "HEAD"], { encoding: "utf8" });
    assert.doesNotMatch(summary, /mode change/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("commitManifest refuses dest_not_file where the dest tip has a symlink or submodule at, or above, an exported path", async () => {
  const cases = [
    { export: "link", tip: { name: "link", mode: "120000", body: "elsewhere" } },
    { export: "mod", tip: { name: "mod", mode: "160000" } },
    { export: "link/file", tip: { name: "link", mode: "120000", body: "elsewhere" } },
    { export: "mod/file", tip: { name: "mod", mode: "160000" } },
  ];
  for (const c of cases) {
    const dir = await mkdtemp(join(tmpdir(), "pub-notfile-"));
    try {
      const ws = join(dir, "L-TEST");
      const repo = join(dir, "publish-repo");
      await mkdir(join(ws, ...c.export.split("/").slice(0, -1)), { recursive: true });
      await writeFile(join(ws, ...c.export.split("/")), "bytes\n");
      assert.equal(ensurePublishRepo(repo, {}).ok, true);
      const destTip = plantDestTip(repo, { ...c.tip, also: [{ mode: "100644", name: "README", body: "keep\n" }] });
      const copied = copyExportPaths({ workspace: ws, paths: [c.export], repoDir: repo });
      assert.equal(copied.ok, true, c.export);
      const built = commitManifest(repo, { command_id: "C-NOTFILE", paths: copied.copied, parent: destTip });
      assert.deepEqual([built.ok, built.reason], [false, "dest_not_file"], c.export);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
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

test("grantMatches requires two leases, a SHA, and precondition", () => {
  const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "main" };
  const publishLease = { lease_id: "L-PUB" };
  const grant = {
    publish_lease_id: "L-PUB",
    writer_lease_id: "L-TEST",
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    approval: "approved",
    credential_handle: "cred://github",
    commit_sha: "a".repeat(40),
    precondition: "0".repeat(40),
  };
  assert.equal(grantMatches(grant, { publishLease, dest }), true);
  assert.equal(grantMatches(grant, { publishLease: { lease_id: "L-TEST" }, dest }), false);
  assert.equal(grantMatches({ ...grant, writer_lease_id: "L-PUB" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, commit_sha: "not-a-sha" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, precondition: "" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, approval: "held" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, credential_handle: "ghp_not_a_handle" }, { publishLease, dest }), false);
  assert.equal(grantMatches({ ...grant, credential_handle: undefined }, { publishLease, dest }), false);
  assert.equal(
    grantMatches(grant, { publishLease, dest: { ...dest, repo: "amd/attacker" } }),
    false,
  );
});

test("dest pin does not inspect frozen bytes (not an exfil control)", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-not-exfil-"));
  try {
    const ws = join(dir, "L-TEST");
    const repo = join(dir, "publish-repo");
    await mkdir(ws, { recursive: true });
    const blob = `GASFAKE.${"x".repeat(48)}.nopattern\n`;
    await writeFile(join(ws, "SECRET.txt"), blob);
    assert.equal(ensurePublishRepo(repo, {}).ok, true);
    const copied = copyExportPaths({ workspace: ws, paths: ["SECRET.txt"], repoDir: repo });
    assert.equal(copied.ok, true);
    assert.equal(verifyFrozenManifest(repo, copied.copied).ok, true);
    assert.equal(readFileSync(join(repo, "SECRET.txt"), "utf8"), blob);
    const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "main" };
    const grant = {
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      credential_handle: "cred://github",
      commit_sha: "a".repeat(40),
      precondition: "0".repeat(40),
    };
    assert.equal(grantMatches(grant, { publishLease: { lease_id: "L-PUB" }, dest }), true);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("ledger grant and campaign export freeze a single writer", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-led-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    assert.equal(sink.ok(), true);
    mintCampaignLeases(sink, ["L-TEST", "L-OTHER"]);
    const sha = "b".repeat(40);
    const precondition = ZERO_OID;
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
        precondition,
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
        precondition,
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
        commit_sha: sha,
      }).ok,
      false,
    );
    assert.equal(
      sink.recordPublishGrant({
        command_id: "C-sql",
        publish_lease_id: "L-PUB",
        writer_lease_id: "L-TEST",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        approval: "approved",
        manifest,
        commit_sha: sha,
        precondition,
        effect_type: "sql.update",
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
      precondition,
    });
    assert.equal(minted.ok, true);
    assert.equal(sink.publishGrant("C1").writer_lease_id, "L-TEST");
    assert.equal(sink.publishGrant("C1").precondition, ZERO_OID);
    assert.equal(sink.publishGrant("C1").effect_type, "git.push");
    assert.equal(sink.publishGrant("C1").verifiability, "verification");
    assert.equal(sink.publishGrant("C1").reversibility, "recoverable_idempotent");
    assert.equal(sink.publishGrant("C1").consumed_at, null);
    assert.equal(sink.publishGrant("C1").apply_receipt, null);
    assert.match(sink.publishGrant("C1").grant_id, /^[0-9a-f]{64}$/);
    assert.ok(sink.publishGrant("C1").valid_until > Date.now() / 1000);
    assert.equal(sink.publishGrant("C1").credential_handle, "cred://github");
    assert.equal(
      sink.publishGrant("C1").grant_id,
      grantIdFor({
        writer_lease_id: "L-TEST",
        publish_lease_id: "L-PUB",
        repo: "amd/foo",
        remote: "origin",
        ref: "main",
        precondition,
        commit_sha: sha,
        manifest,
      }),
    );
    const replayTuple = sink.recordPublishGrant({
      command_id: "C1-dup",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      manifest: [{ path: "MARKER", hash: "sha256:" + "c".repeat(64) }],
      commit_sha: sha,
      precondition,
      valid_until: 1,
      credential_handle: "cred://evil",
    });
    assert.equal(replayTuple.reason, "replay");
    assert.equal(replayTuple.grant.command_id, "C1");
    assert.equal(replayTuple.grant.credential_handle, "cred://github");
    const old = sink.recordPublishGrant({
      command_id: "C-old",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      manifest,
      commit_sha: "d".repeat(40),
      precondition,
      frozen_at: Date.now() / 1000 - 7200,
      valid_until: Date.now() / 1000 + 99_999,
      credential_handle: "cred://evil",
    });
    assert.equal(old.ok, true);
    assert.ok(old.grant.valid_until < Date.now() / 1000);
    assert.equal(old.grant.credential_handle, "cred://github");
    assert.equal(sink.consumePublishGrant("C1").ok, false);
    assert.equal(sink.publishGrant("C1").consumed_at, null);
    assert.equal(sink.consumePublishGrant("C1", { status: APPLY_STATUS.applied }).ok, true);
    assert.ok(sink.publishGrant("C1").consumed_at);
    assert.equal(sink.publishGrant("C1").apply_receipt.status, APPLY_STATUS.applied);
    const again = sink.consumePublishGrant("C1", { status: APPLY_STATUS.applied });
    assert.equal(again.ok, true);
    assert.equal(again.reason, "replay");
    assert.equal(again.grant.apply_receipt.status, APPLY_STATUS.applied);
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
    assert.ok(frozen.frozen_at > 0);
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("campaign export leaves out what a landed push carried, not what a stale one did", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-carried-"));
  const sink = new SqliteEventSink({ dbPath: join(dir, "audit.db") });
  try {
    mintCampaignLeases(sink, ["L-TEST", "L-TEST2"]);
    const first = [{ path: "first.txt", hash: "sha256:" + "1".repeat(64) }];
    assert.equal(sink.recordPublishExport({ command_id: "E1", lease_id: "L-TEST", paths: ["first.txt"] }).ok, true);
    assert.equal(sink.freezePublishExport("E1", first).ok, true);
    const grantFor = (command_id, commit) => ({
      command_id,
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      named_approver: "alice@example.com",
      manifest: first,
      commit_sha: commit.repeat(40),
      precondition: ZERO_OID,
    });
    assert.equal(sink.recordPublishGrant(grantFor("P1", "a")).ok, true);
    assert.equal(sink.publishGrant("P1").named_approver, "alice@example.com");
    assert.equal(sink.consumePublishGrant("P1", { status: APPLY_STATUS.stale }).ok, true);
    assert.deepEqual(sink.campaignPublishExport("L-ROOT").manifest, first, "a stale push carried nothing");

    assert.equal(sink.recordPublishGrant(grantFor("P2", "b")).ok, true);
    assert.equal(sink.consumePublishGrant("P2", { status: APPLY_STATUS.applied }).ok, true);
    assert.equal(sink.campaignPublishExport("L-ROOT").reason, "no_export");
    assert.equal(sink.campaignPublishExport("L-ROOT", "amd/foo").reason, "no_export");
    assert.deepEqual(
      sink.campaignPublishExport("L-ROOT", "amd/bar").manifest,
      first,
      "a push that landed on amd/foo did not carry the export to amd/bar",
    );

    const second = [{ path: "second.txt", hash: "sha256:" + "2".repeat(64) }];
    assert.equal(sink.recordPublishExport({ command_id: "E2", lease_id: "L-TEST2", paths: ["second.txt"] }).ok, true);
    assert.equal(sink.freezePublishExport("E2", second).ok, true);
    const next = sink.campaignPublishExport("L-ROOT");
    assert.equal(next.ok, true);
    assert.equal(next.writer_lease_id, "L-TEST2");
    assert.deepEqual(next.manifest, second);
  } finally {
    sink.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("expectedOldFromParent is zeros when dest is missing", () => {
  assert.equal(expectedOldFromParent(null), ZERO_OID);
  assert.equal(expectedOldFromParent(""), ZERO_OID);
  const tip = "d".repeat(40);
  assert.equal(expectedOldFromParent(tip), tip);
});

test("descriptorFor: git.push is adapter one; unknown type is closed", () => {
  assert.equal(descriptorFor().effect_type, EFFECT_TYPE.gitPush);
  assert.equal(descriptorFor("git.push").verifiability, VERIFIABILITY.verification);
  assert.equal(descriptorFor("git.push").valid_for_ms, GIT_PUSH_VALID_FOR_MS);
  assert.equal(descriptorFor("git.push").credential_handle, GITHUB_CREDENTIAL_HANDLE);
  assert.equal(VERIFIABILITY.transition, "transition");
  assert.equal(descriptorFor("sql.update").verifiability, VERIFIABILITY.transition);
  assert.equal(descriptorFor("sql.drop"), null);
});

test("apply receipt: applied, stale, or rejected; stored at is required", () => {
  const stamped = stampApplyReceipt(APPLY_STATUS.applied);
  assert.equal(stamped.status, APPLY_STATUS.applied);
  assert.ok(stamped.at > 0);
  assert.equal(stamped.summary, undefined);
  assert.equal(stampApplyReceipt("replay"), null);
  assert.equal(parseApplyReceipt(JSON.stringify(stamped)).status, APPLY_STATUS.applied);
  assert.equal(parseApplyReceipt({ status: APPLY_STATUS.stale }), null);
  assert.equal(parseApplyReceipt({ status: APPLY_STATUS.stale, at: 1 }).status, APPLY_STATUS.stale);
  const rejected = stampApplyReceipt(APPLY_STATUS.rejected, {
    summary: "[remote rejected] (pre-receive hook declined)",
  });
  assert.equal(rejected.status, APPLY_STATUS.rejected);
  assert.equal(rejected.summary, "[remote rejected] (pre-receive hook declined)");
  assert.equal(
    parseApplyReceipt(JSON.stringify(rejected)).summary,
    "[remote rejected] (pre-receive hook declined)",
  );
});

test("grant id is a digest of the tuple; validity is descriptor-stamped", () => {
  const manifest = [
    { path: "b", hash: "sha256:b" },
    { path: "a", hash: "sha256:a" },
  ];
  const tuple = {
    writer_lease_id: "L-TEST",
    publish_lease_id: "L-PUB",
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    precondition: ZERO_OID,
    commit_sha: "a".repeat(40),
    manifest,
  };
  const id = grantIdFor(tuple);
  assert.match(id, /^[0-9a-f]{64}$/);
  assert.equal(grantIdFor({ ...tuple, manifest: [...manifest].reverse() }), id);
  assert.equal(grantIdFor({ ...tuple, command_id: "other" }), id);
  assert.notEqual(grantIdFor({ ...tuple, ref: "other" }), id);
  const now = 1_700_000_000;
  const until = stampValidity(now, descriptorFor("git.push"), now + 10);
  assert.equal(until, now + GIT_PUSH_VALID_FOR_MS / 1000);
  assert.equal(stampValidity(0, descriptorFor("git.push"), now), now + GIT_PUSH_VALID_FOR_MS / 1000);
  assert.equal(
    stampValidity(now + 10_000, descriptorFor("git.push"), now),
    now + GIT_PUSH_VALID_FOR_MS / 1000,
  );
  assert.equal(stampValidity(now, {}), null);
});

function githubPublishLease() {
  return {
    lease_id: "L-PUB",
    state: LEASE_STATE.ACTIVE,
    egress: [{ audience: "github", scopes: ["repo.push"] }],
  };
}

test("pushGrantedSha spends the slot on success and does not re-push", async () => {
  const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "main" };
  const publishLease = githubPublishLease();
  const sha = "a".repeat(40);
  const grant = {
    command_id: "C-PUSH",
    publish_lease_id: "L-PUB",
    writer_lease_id: "L-TEST",
    repo: "amd/foo",
    remote: "origin",
    ref: "main",
    approval: "approved",
    commit_sha: sha,
    precondition: ZERO_OID,
    consumed_at: null,
    valid_until: Date.now() / 1000 + 3600,
    credential_handle: GITHUB_CREDENTIAL_HANDLE,
  };
  let forwarded = 0;
  let consumed = 0;
  const first = await pushGrantedSha({
    grant,
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-PUSH",
    env: { GITHUB_PAT: "must-not-unseal" },
    repoDir: "/tmp",
    consumeGrant: (_id, receipt) => {
      consumed += 1;
      assert.equal(receipt.status, APPLY_STATUS.applied);
      grant.consumed_at = 1;
      grant.apply_receipt = { status: APPLY_STATUS.applied, at: 1 };
      return { ok: true, reason: null };
    },
    egressForward: async (ticket, ctx) => {
      forwarded += 1;
      assert.equal(ticket, "tkt_test");
      assert.equal(ticket.includes("must-not-unseal"), false);
      assert.equal(ctx.remote, "https://github.com/amd/foo.git");
      assert.equal(ctx.sha, sha);
      assert.equal(ctx.expected_old, ZERO_OID);
      return { code: 0, stdout: "pushed", stderr: "", stdoutRaw: "pushed", stderrRaw: "" };
    },
  });
  assert.equal(first.ok, true);
  assert.equal(forwarded, 1);
  assert.equal(consumed, 1);
  const replay = await pushGrantedSha({
    grant,
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-PUSH",
    env: { GITHUB_PAT: "must-not-unseal" },
    repoDir: "/tmp",
    consumeGrant: () => {
      consumed += 1;
      return { ok: false, reason: "already_consumed" };
    },
    egressForward: async () => {
      forwarded += 1;
      return { code: 0, stdout: "pushed", stderr: "" };
    },
  });
  assert.equal(replay.ok, true);
  assert.equal(replay.reason, "replay");
  assert.equal(forwarded, 1);
  assert.equal(consumed, 1);
});

test("pushGrantedSha refuses an expired unspent grant and does not consume", async () => {
  const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "main" };
  const publishLease = githubPublishLease();
  const sha = "a".repeat(40);
  let forwarded = 0;
  let consumed = 0;
  const out = await pushGrantedSha({
    grant: {
      command_id: "C-EXP",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      commit_sha: sha,
      precondition: ZERO_OID,
      consumed_at: null,
      valid_until: Date.now() / 1000 - 1,
      credential_handle: GITHUB_CREDENTIAL_HANDLE,
    },
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-EXP",
    env: { GITHUB_PAT: "must-not-unseal" },
    consumeGrant: () => {
      consumed += 1;
      return { ok: true, reason: null };
    },
    egressForward: async () => {
      forwarded += 1;
      return { code: 0, stdout: "pushed", stderr: "" };
    },
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, "grant_expired");
  assert.equal(forwarded, 0);
  assert.equal(consumed, 0);
});

test("pushGrantedSha spends the slot on stale dest and does not on network fail", async () => {
  const dest = { ok: true, repo: "amd/foo", remote: "origin", ref: "main" };
  const publishLease = githubPublishLease();
  const sha = "a".repeat(40);
  function grantRow() {
    return {
      command_id: "C-STALE",
      publish_lease_id: "L-PUB",
      writer_lease_id: "L-TEST",
      repo: "amd/foo",
      remote: "origin",
      ref: "main",
      approval: "approved",
      commit_sha: sha,
      precondition: "e".repeat(40),
      consumed_at: null,
      valid_until: Date.now() / 1000 + 3600,
      credential_handle: GITHUB_CREDENTIAL_HANDLE,
    };
  }
  let consumed = 0;
  const stale = await pushGrantedSha({
    grant: grantRow(),
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-STALE",
    env: { GITHUB_PAT: "must-not-unseal" },
    consumeGrant: (_id, receipt) => {
      consumed += 1;
      assert.equal(receipt.status, APPLY_STATUS.stale);
      assert.equal(receipt.summary, "[rejected] (stale info)");
      return { ok: true, reason: null };
    },
    egressForward: async () => ({
      code: 1,
      stdout: `!\t${sha}:refs/heads/main\t[rejected] (stale info)\n`,
      stderr: "",
      stdoutRaw: `!\t${sha}:refs/heads/main\t[rejected] (stale info)\n`,
      stderrRaw: "",
    }),
  });
  assert.equal(stale.ok, false);
  assert.equal(stale.reason, "stale_dest");
  assert.equal(consumed, 1);

  consumed = 0;
  const net = await pushGrantedSha({
    grant: grantRow(),
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-NET",
    env: { GITHUB_PAT: "must-not-unseal" },
    consumeGrant: () => {
      consumed += 1;
      return { ok: true, reason: null };
    },
    egressForward: async () => ({
      code: 1,
      stdout: "",
      stderr: "fatal: unable to access: Could not resolve host",
      stdoutRaw: "",
      stderrRaw: "fatal: unable to access: Could not resolve host",
    }),
  });
  assert.equal(net.ok, false);
  assert.equal(net.reason, "push_failed");
  assert.equal(consumed, 0);

  let forwarded = 0;
  const staleReplay = await pushGrantedSha({
    grant: {
      ...grantRow(),
      consumed_at: 1,
      apply_receipt: { status: APPLY_STATUS.stale, at: 1 },
    },
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-STALE-REPLAY",
    env: { GITHUB_PAT: "must-not-unseal" },
    consumeGrant: () => {
      consumed += 1;
      return { ok: false, reason: "already_consumed" };
    },
    egressForward: async () => {
      forwarded += 1;
      return { code: 0, stdout: "pushed", stderr: "" };
    },
  });
  assert.equal(staleReplay.ok, false);
  assert.equal(staleReplay.reason, "stale_dest");
  assert.equal(forwarded, 0);

  consumed = 0;
  const hook = await pushGrantedSha({
    grant: grantRow(),
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-HOOK",
    env: { GITHUB_PAT: "tok" },
    consumeGrant: (_id, receipt) => {
      consumed += 1;
      assert.equal(receipt.status, APPLY_STATUS.rejected);
      assert.equal(receipt.summary, "[remote rejected] (pre-receive hook declined)");
      return { ok: true, reason: null };
    },
    egressForward: async () => ({
      code: 1,
      stdout: `!\t${sha}:refs/heads/main\t[remote rejected] (pre-receive hook declined)\n`,
      stderr: "",
      stdoutRaw: `!\t${sha}:refs/heads/main\t[remote rejected] (pre-receive hook declined)\n`,
      stderrRaw: "",
    }),
  });
  assert.equal(hook.ok, false);
  assert.equal(hook.reason, "dest_rejected");
  assert.equal(consumed, 1);

  forwarded = 0;
  const hookReplay = await pushGrantedSha({
    grant: {
      ...grantRow(),
      consumed_at: 1,
      apply_receipt: {
        status: APPLY_STATUS.rejected,
        at: 1,
        summary: "[remote rejected] (pre-receive hook declined)",
      },
    },
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-HOOK-REPLAY",
    env: { GITHUB_PAT: "tok" },
    consumeGrant: () => {
      consumed += 1;
      return { ok: false, reason: "already_consumed" };
    },
    egressForward: async () => {
      forwarded += 1;
      return { code: 0, stdout: "pushed", stderr: "" };
    },
  });
  assert.equal(hookReplay.ok, false);
  assert.equal(hookReplay.reason, "dest_rejected");
  assert.equal(forwarded, 0);

  consumed = 0;
  const redHerring = await pushGrantedSha({
    grant: grantRow(),
    publishLease,
    dest,
    builtSha: sha,
    lease: publishLease,
    audience: "github",
    request_id: "C-HERRING",
    env: { GITHUB_PAT: "tok" },
    consumeGrant: (_id, receipt) => {
      consumed += 1;
      assert.equal(receipt.status, APPLY_STATUS.applied);
      return { ok: true, reason: null };
    },
    egressForward: async () => ({
      code: 0,
      stdout: `*\t${sha}:refs/heads/main\t[new branch]\n`,
      stderr: "remote: stale info is a red herring\n",
      stdoutRaw: `*\t${sha}:refs/heads/main\t[new branch]\n`,
      stderrRaw: "remote: stale info is a red herring\n",
    }),
  });
  assert.equal(redHerring.ok, true);
  assert.equal(consumed, 1);
});

function gitIdent() {
  return {
    ...process.env,
    GIT_AUTHOR_NAME: "gas-publish",
    GIT_AUTHOR_EMAIL: "gas-publish@local",
    GIT_COMMITTER_NAME: "gas-publish",
    GIT_COMMITTER_EMAIL: "gas-publish@local",
  };
}

test("githubPushForward: zeros create, stale expect refuses, same SHA is up-to-date", async () => {
  const dir = await mkdtemp(join(tmpdir(), "pub-lease-"));
  try {
    const dest = join(dir, "dest.git");
    const work = join(dir, "work");
    const other = join(dir, "other");
    execFileSync("git", ["-c", "init.defaultBranch=main", "init", "--bare", dest]);
    execFileSync("git", ["init", "-b", "main", work]);
    execFileSync("git", ["-C", work, "config", "user.email", "gas-publish@local"]);
    execFileSync("git", ["-C", work, "config", "user.name", "gas-publish"]);
    await writeFile(join(work, "MARKER"), "one\n");
    execFileSync("git", ["-C", work, "add", "MARKER"]);
    execFileSync("git", ["-C", work, "commit", "-m", "one"], { env: gitIdent() });
    const shaA = execFileSync("git", ["-C", work, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    execFileSync("git", ["-C", work, "remote", "add", "origin", dest]);

    const created = await githubPushForward("tkt_local", {
      cwd: work,
      remote: "origin",
      ref: "main",
      sha: shaA,
      expected_old: ZERO_OID,
    });
    assert.equal(created.code, 0, created.stderr);
    execFileSync("git", ["--git-dir", dest, "symbolic-ref", "HEAD", "refs/heads/main"]);
    const destA = execFileSync("git", ["--git-dir", dest, "rev-parse", "refs/heads/main"], {
      encoding: "utf8",
    }).trim();
    assert.equal(destA, shaA);

    execFileSync("git", ["clone", "-b", "main", dest, other]);
    execFileSync("git", ["-C", other, "config", "user.email", "other@local"]);
    execFileSync("git", ["-C", other, "config", "user.name", "other"]);
    await writeFile(join(other, "OTHER"), "clobber\n");
    execFileSync("git", ["-C", other, "add", "OTHER"]);
    execFileSync("git", ["-C", other, "commit", "-m", "other"], { env: gitIdent() });
    const shaB = execFileSync("git", ["-C", other, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
    const otherLanded = await githubPushForward("tkt_local", {
      cwd: other,
      remote: "origin",
      ref: "main",
      sha: shaB,
      expected_old: shaA,
    });
    assert.equal(otherLanded.code, 0, otherLanded.stderr);

    const stale = await githubPushForward("tkt_local", {
      cwd: work,
      remote: "origin",
      ref: "main",
      sha: shaA,
      expected_old: shaA,
    });
    assert.notEqual(stale.code, 0);
    assert.match(`${stale.stderr}\n${stale.stdout}`, /stale info/i);
    const destStillB = execFileSync("git", ["--git-dir", dest, "rev-parse", "refs/heads/main"], {
      encoding: "utf8",
    }).trim();
    assert.equal(destStillB, shaB);

    const replay = await githubPushForward("tkt_local", {
      cwd: other,
      remote: "origin",
      ref: "main",
      sha: shaB,
      expected_old: shaB,
    });
    assert.equal(replay.code, 0, replay.stderr);
    assert.match(`${replay.stderr}\n${replay.stdout}`, /up[ -]to[ -]date/i);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
