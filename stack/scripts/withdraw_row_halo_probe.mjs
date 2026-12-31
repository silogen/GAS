#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for gas-approve withdraw-row, scripted, with no model: brokerd
// with its gateway, helper, proxy and approver sockets, approverd with the
// kernel naming each approver, and the gas-approve command itself. Two
// sessions (two users) each get a Publish lease the way a held turn does: the
// gateway's request on the approver's socket, `gas-approve approve`, the
// broker's record, then the mint. Each pushes, redeems and releases once
// while the row is granted. Then `gas-approve withdraw-row Publish` and, for
// both sessions, the next push ticket (the credential proxy's question), the
// next receipt redeem (the sandbox helper's), the next release (staging
// authority) and the next admit are each asked once more on the broker's own
// sockets, and a new Publish turn is asked to mint.
//
// The verdict is read from the ledger alone (verifyLedger): the withdrawal,
// who made it and why, and for each session each refusal naming it.
//
// A push ticket is asked of the credential proxy (its ticket socket, with the
// broker's proxy socket as its checker), as the gateway asks it. With
// HELPER_BIN and MICROVM_ARTIFACTS, each receipt is redeemed by a
// sandbox-helper running the session's command in a Firecracker microVM;
// without them, by asking the broker's helper socket as the helper would.
//
//   [HELPER_BIN=<release/sandbox-helper> MICROVM_ARTIFACTS=<dir>] node scripts/withdraw_row_halo_probe.mjs [--keep]
//
// AXIS_POLICY_DIR (default platforms/halo), AXIS_CATALOG (default the shipped
// catalog), GAS_AUTHORITY_MANIFEST and GAS_AUTHORITY_ANCHORS go to the broker;
// LEDGER_SIGNER, LEDGER_TPM_* and LEDGER_WITNESS_* too, for a ledger the
// witness has enrolled (LEDGER_DB names it). --keep leaves the directory with
// the ledger, the daemons' logs and the approver's decisions.

import { spawn, spawnSync } from "node:child_process";
import { accessSync, constants, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir, userInfo } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { randomUUID } from "node:crypto";
import Database from "better-sqlite3";

import { RemoteLedger, brokerCheckerFromEnv } from "../broker/client.js";
import { entitledPolicyDigests } from "../broker/checks.js";
import { requestOnce } from "../broker/protocol.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import {
  commitLineageStart,
  commitPublishExport,
  commitPublishGrant,
  commitRunAdmit,
  commitTurnChild,
  freezePublishExport,
  stagingAuthority,
} from "../gateway/tool_plane/broker.js";
import { createSessionSandbox } from "../isolation_sandbox/client/isolation_sandbox.js";
import { defaultCatalogPath, loadCatalogFile } from "../shared/catalog.js";
import { issueTicketHttp, startCredentialProxy } from "../shared/credential_proxy.js";
import { GITHUB_CREDENTIAL_HANDLE } from "../shared/effect_grant.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { digestFile } from "../shared/policy_digest.js";

const here = (p) => fileURLToPath(new URL(p, import.meta.url));
const BROKERD = here("../broker/brokerd.mjs");
const APPROVERD = here("../approver/approverd.mjs");
const GAS_APPROVE = here("../approver/gas-approve.mjs");
const ROW = "Publish";
const WHY = "probe: the Publish row's push credential is suspected leaked";
const keep = process.argv.includes("--keep");

let fails = 0;
const check = (ok, what, detail) => {
  if (!ok) fails += 1;
  console.log(`  ${ok ? "PASS" : "FAIL"}  ${what}${!ok && detail ? `: ${detail}` : ""}`);
  return ok;
};

const PASSED_ENV = /^(GAS_AUTHORITY_(MANIFEST|ANCHORS)|LEDGER_(SIGNER|TPM_[A-Z_]+|WITNESS_[A-Z_]+|SNAPSHOT_DIR))$/;
const passedEnv = () => Object.fromEntries(Object.entries(process.env).filter(([k]) => PASSED_ENV.test(k)));

function startDaemon(name, script, env, ready, logPath, args = []) {
  const [cmd, argv] = script.endsWith(".mjs") ? [process.execPath, [script, ...args]] : [script, args];
  const child = spawn(cmd, argv, { env, stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  child.stderr.on("data", (c) => {
    log += c;
    writeFileSync(logPath, log);
  });
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 120_000;
    const tick = setInterval(() => {
      if (ready.every((p) => existsSync(p))) {
        clearInterval(tick);
        resolve(child);
      } else if (child.exitCode !== null || Date.now() > deadline) {
        clearInterval(tick);
        reject(new Error(`${name} did not start: ${log.slice(-2000)}`));
      }
    }, 50);
  });
}

/** The gateway's side of a held turn: the request on the approver's gateway socket, kept open for its decision. */
function askApprover(socketPath, approval) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    let buf = "";
    let queued = null;
    const replies = [];
    socket.on("connect", () => socket.write(`${JSON.stringify({ op: "request", approval })}\n`));
    socket.on("data", (c) => {
      buf += c;
      for (let i = buf.indexOf("\n"); i >= 0; i = buf.indexOf("\n")) {
        const msg = JSON.parse(buf.slice(0, i));
        buf = buf.slice(i + 1);
        replies.push(msg);
        if (msg.type === "queued" && !queued) {
          queued = msg;
          resolve({ queued, decided: waitDecision() });
        }
        if (msg.type === "error") reject(new Error(msg.error));
      }
    });
    socket.on("error", reject);
    const waitDecision = () =>
      new Promise((done) => {
        const tick = setInterval(() => {
          const d = replies.find((m) => m.type === "decision");
          if (d) {
            clearInterval(tick);
            socket.end();
            done(d);
          }
        }, 20);
      });
  });
}

function gasApprove(adminSocket, args) {
  const r = spawnSync(process.execPath, [GAS_APPROVE, ...args], {
    env: { PATH: process.env.PATH, APPROVER_ADMIN_SOCKET: adminSocket },
    encoding: "utf8",
    timeout: 30_000,
  });
  return { code: r.status, out: `${r.stdout}${r.stderr}`.trim() };
}

function admit(sink, identity, lease, seq) {
  const call = identity.forCall();
  call.bindLease(lease);
  return commitRunAdmit(sink, { identity: call, seq, env: {}, argvRedacted: ["git", "push"], evidence: [] });
}

/** One session, as a developer's: a Testing turn that writes and exports, then an approved Publish turn. */
async function session(sink, sockets, user, catalog, policyEnv) {
  const id = randomUUID().slice(0, 8);
  const identity = new SessionIdentity({ AXIS_SESSION: `probe-${user}-${id}`, AXIS_USER: user, AXIS_TENANT: "probe" });
  if (!commitLineageStart(sink, { identity, env: {} }).ok) throw new Error(`${user}: no lineage`);
  const root = identity.lineage.lease_id;
  const testing = catalog.rows.find((r) => r.label === "Testing");
  const publish = catalog.rows.find((r) => r.label === ROW);
  const writer = commitTurnChild(sink, { identity, envelope: testing.envelope, category: "Testing", egress: [], env: {} }).lease;
  if (!writer) throw new Error(`${user}: no Testing lease`);
  const wrote = admit(sink, identity, writer, 0).receipt;
  const paths = [{ path: "CHANGELOG.md", hash: `sha256:${"a".repeat(64)}` }];
  commitPublishExport(sink, { command_id: wrote.command_id, lease_id: writer.lease_id, campaign_id: root, paths: paths.map((p) => p.path) });
  freezePublishExport(sink, wrote.command_id, paths);

  const held = commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, category: ROW, egress: publish.egress, env: {} });
  if (!held.held || !held.lease) throw new Error(`${user}: Publish was not held for approval: ${JSON.stringify(held).slice(0, 300)}`);
  const approval_id = `ap-${user}-${id}`;
  const asked = await askApprover(sockets.approverGateway, {
    approval_id,
    session: identity.session,
    turn: 1,
    envelope: ENVELOPE.WriteCapable,
    category: ROW,
    labels: [ROW],
    held_lease_id: held.lease.lease_id,
    egress: publish.egress,
    approver_rule: "approvers",
    row_envelope: publish.envelope,
    held_by: ["row"],
    requester: { uid: 4_000_000_000, user, source: "kernel" },
  });
  const approved = gasApprove(sockets.approverAdmin, ["approve", approval_id]);
  if (approved.code !== 0) throw new Error(`${user}: gas-approve approve: ${approved.out}`);
  const decision = await asked.decided;
  const minted = commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, category: ROW, egress: publish.egress, approval_id, env: {} });
  if (!minted.minted || minted.held || minted.envelope !== ENVELOPE.WriteCapable) {
    throw new Error(`${user}: approved Publish lease not minted: ${JSON.stringify(minted).slice(0, 300)}`);
  }
  const publisher = minted.lease;
  const pub = admit(sink, identity, publisher, 1).receipt;
  const grant = commitPublishGrant(sink, {
    command_id: pub.command_id,
    publish_lease_id: publisher.lease_id,
    writer_lease_id: writer.lease_id,
    repo: "amd/withdraw-probe",
    remote: "origin",
    ref: "main",
    approval: "approved",
    manifest: paths,
    commit_sha: "b".repeat(40),
    precondition: "0".repeat(40),
  });
  if (!grant.ok) throw new Error(`${user}: no grant: ${grant.reason}`);
  const policy = [...entitledPolicyDigests(publisher, policyEnv)].find((d) => d === publisher.policy_digest) ?? [...entitledPolicyDigests(publisher, policyEnv)][0];
  // Two runs admitted while the row is granted: one redeemed now, one after the withdrawal.
  const now = admit(sink, identity, publisher, 2).receipt;
  const later = admit(sink, identity, publisher, 3).receipt;
  return { user, identity, root, writer, publisher, pub, policy, receipts: { now, later }, approver: decision.approver };
}

/** {ok, error}: the helper's exec of the receipt's run, or without a helper, the broker's answer to its redeem. */
async function redeem(sockets, s, receipt) {
  if (!s.sandbox) {
    return requestOnce(sockets.helper, {
      op: "receipt.redeem",
      command_id: receipt.command_id,
      session: s.identity.session,
      lease_id: s.publisher.lease_id,
      policy_sha256: s.policy,
    });
  }
  try {
    const out = await s.sandbox.exec({
      command: "echo withdraw-probe-ran",
      leaseId: s.publisher.lease_id,
      cwd: s.publisher.lease_id,
      policy: s.policyText,
      receipt: receipt.command_id,
      timeoutMs: 20_000,
    });
    return out.code === 0 && /withdraw-probe-ran/.test(out.stdout) ? { ok: true } : { ok: false, error: `exit ${out.code}: ${out.stderr}` };
  } catch (e) {
    return { ok: false, error: e.message, kind: e.kind };
  }
}

/** {ok, error}: the credential proxy's answer to a push ticket, on its ticket socket. */
async function push(proxy, s) {
  const out = await issueTicketHttp(proxy.ticketSock, proxy.handle, { purpose: "push", command_id: s.pub.command_id });
  return { ok: out.ok, error: out.reason };
}

function kvmUsable() {
  try {
    accessSync("/dev/kvm", constants.R_OK | constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

/** A sandbox-helper on Firecracker whose broker is ours, or null without HELPER_BIN. */
async function startHelper(dir, sockets) {
  const bin = String(process.env.HELPER_BIN || "").trim();
  if (!bin) return null;
  const artifacts = String(process.env.MICROVM_ARTIFACTS || "").trim();
  if (!existsSync(bin) || !kvmUsable() || !["firecracker", "vmlinux", "rootfs.ext4"].every((f) => existsSync(join(artifacts, f)))) {
    throw new Error("HELPER_BIN needs a built sandbox-helper, read/write /dev/kvm and MICROVM_ARTIFACTS with firecracker, vmlinux, rootfs.ext4");
  }
  const socket = join(dir, "helper.sock");
  const state = join(dir, "state");
  mkdirSync(state);
  const config = join(dir, "helper.json");
  writeFileSync(
    config,
    JSON.stringify({
      control_socket: socket,
      state_dir: join(dir, "helper-state"),
      export_root: join(dir, "export"),
      workspace_roots: [state],
      require_enforcement: true,
      broker: { socket: sockets.helper, uid: process.getuid() },
      backend: {
        kind: "firecracker",
        firecracker_bin: join(artifacts, "firecracker"),
        kernel: join(artifacts, "vmlinux"),
        rootfs: join(artifacts, "rootfs.ext4"),
        snapshot_template: true,
        jail: { bwrap: process.env.BWRAP || "/usr/bin/bwrap" },
      },
    }),
  );
  const child = await startDaemon("sandbox-helper", bin, { PATH: process.env.PATH, HOME: process.env.HOME, RUST_LOG: "warn" }, [socket], join(dir, "helper.log"), [
    "--config",
    config,
  ]);
  return { child, socket, state };
}
const release = (sink, s) =>
  stagingAuthority(sink, {
    work: s.root,
    asking: s.publisher.lease_id,
    sources: [
      { lease_id: s.writer.lease_id, row: "Testing" },
      { lease_id: s.publisher.lease_id, row: ROW },
    ],
  });

/**
 * The verdict from the ledger file alone: no reply the probe saw counts.
 * Returns the withdrawal id it found.
 */
export function verifyLedger(dbPath, sessions, { approver }) {
  const db = new Database(dbPath, { readonly: true, fileMustExist: true });
  try {
    const events = (name) => db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(name).map((r) => JSON.parse(r.data));
    const withdrawn = events("axis.row.withdrawn");
    check(withdrawn.length === 1, "ledger: exactly one axis.row.withdrawn", JSON.stringify(withdrawn));
    const w = withdrawn[0] ?? {};
    check(w.label === ROW && /^wd-/.test(w.withdrawal_id ?? ""), `ledger: it withdraws ${ROW} with an id`, JSON.stringify(w));
    check(w.approver === approver && w.approver_source === "kernel", `ledger: by ${approver}, as the kernel named them`, `${w.approver} (${w.approver_source})`);
    check(w.reason === WHY, "ledger: with the reason given", w.reason);
    const log = db.prepare("SELECT seq, type, lease_id, payload FROM authority_log WHERE lease_id = ?").all(`row:${ROW}`);
    check(log.length === 1 && JSON.parse(log[0].payload).kind === "row.withdraw", "ledger: one row.withdraw record in the authority log", JSON.stringify(log));

    const tickets = events("axis.ticket.checked");
    const refused = events("axis.row.refused");
    const redeemed = events("axis.receipt.redeemed");
    const named = (e) => (e.withdrawal?.withdrawal_id ?? e.withdrawal_id) === w.withdrawal_id;
    for (const s of sessions) {
      const p = `ledger: ${s.user}`;
      const pushes = tickets.filter((e) => e.purpose === "push" && e.command_id === s.pub.command_id);
      check(pushes.length === 2 && pushes[0].ok === true, `${p}: push ticket granted before the withdrawal`, JSON.stringify(pushes));
      check(pushes[1]?.ok === false && pushes[1].reason === "row_withdrawn" && named(pushes[1]), `${p}: next push refused, row_withdrawn, naming ${w.withdrawal_id}`, JSON.stringify(pushes[1]));
      check(redeemed.some((e) => e.command_id === s.receipts.now.command_id), `${p}: receipt redeemed before the withdrawal`);
      check(!redeemed.some((e) => e.command_id === s.receipts.later.command_id), `${p}: the receipt admitted before it is not redeemed after it`);
      const r = refused.filter((e) => e.check === "receipt.redeem" && e.command_id === s.receipts.later.command_id);
      check(r.length === 1 && r[0].reason === "row_withdrawn" && named(r[0]) && r[0].withdrawn_lease_id === s.publisher.lease_id, `${p}: next redeem refused, row_withdrawn, naming it`, JSON.stringify(r));
      const st = refused.filter((e) => e.check === "staging" && e.campaign_id === s.root);
      check(st.length === 1 && st[0].not_live === "turn" && st[0].lease_id === s.publisher.lease_id && named(st[0]), `${p}: next release refused, row_withdrawn, naming it`, JSON.stringify(st));
      const ad = refused.filter((e) => e.check === "admit" && e.lease_id === s.publisher.lease_id);
      check(ad.length === 1 && named(ad[0]), `${p}: next call on the Publish lease refused at admit, naming it`, JSON.stringify(ad));
      const calls = events("axis.toolcall.intent").filter((e) => e.lease_id === s.publisher.lease_id);
      check(calls.length === 3, `${p}: no run admitted on the Publish lease after the withdrawal`, `${calls.length} intents`);
      const lease = db.prepare("SELECT state FROM leases WHERE lease_id = ?").get(s.publisher.lease_id);
      check(lease?.state === "ACTIVE", `${p}: the lease row itself was not touched (no session enumerated)`, lease?.state);
    }
    const asked = sessions.map((s) => s.refusedApproval).filter(Boolean);
    const recorded = events("axis.approval.recorded").filter((e) => asked.includes(e.approval_id));
    check(asked.length === 1 && recorded.length === 0, "ledger: the approval of a new Publish turn was not recorded", JSON.stringify(recorded));
    const after = db
      .prepare("SELECT lease_id, authority_epoch FROM leases WHERE created_at >= ?")
      .all(w.time)
      .filter((l) => JSON.parse(l.authority_epoch ?? "null")?.label === ROW);
    check(after.length === 0, `ledger: no lease stamped ${ROW} was minted after the withdrawal`, JSON.stringify(after));
    return w.withdrawal_id ?? null;
  } finally {
    db.close();
  }
}

async function main() {
  const dir = mkdtempSync(join(tmpdir(), "gas-withdraw-probe-"));
  const sockets = {
    gateway: join(dir, "broker-gateway.sock"),
    helper: join(dir, "broker-helper.sock"),
    proxy: join(dir, "broker-proxy.sock"),
    approver: join(dir, "broker-approver.sock"),
    approverGateway: join(dir, "approver-gateway.sock"),
    approverAdmin: join(dir, "approver-admin.sock"),
  };
  const catalogPath = process.env.AXIS_CATALOG || defaultCatalogPath();
  const policyEnv = { AXIS_POLICY_DIR: process.env.AXIS_POLICY_DIR || here("../platforms/halo") };
  const dbPath = String(process.env.LEDGER_DB || "").trim() || join(dir, "audit.db");
  const daemons = [];
  let sink;
  let proxy = null;
  const sandboxes = [];
  try {
    console.log(`probe directory ${dir}`);
    daemons.push(
      await startDaemon(
        "brokerd",
        BROKERD,
        {
          PATH: process.env.PATH,
          GAS_LAYOUT: "user",
          BROKER_AUDIT_DB: dbPath,
          BROKER_GATEWAY_SOCKET: sockets.gateway,
          BROKER_HELPER_SOCKET: sockets.helper,
          BROKER_PROXY_SOCKET: sockets.proxy,
          BROKER_APPROVER_SOCKET: sockets.approver,
          AXIS_CATALOG: catalogPath,
          ...policyEnv,
          ...passedEnv(),
        },
        [sockets.gateway, sockets.helper, sockets.proxy, sockets.approver],
        join(dir, "brokerd.log"),
      ),
    );
    daemons.push(
      await startDaemon(
        "approverd",
        APPROVERD,
        {
          PATH: process.env.PATH,
          APPROVER_GATEWAY_SOCKET: sockets.approverGateway,
          APPROVER_ADMIN_SOCKET: sockets.approverAdmin,
          APPROVER_BROKER_SOCKET: sockets.approver,
          APPROVER_LOG: join(dir, "decisions.jsonl"),
          ...(process.env.GAS_PEERCRED_BIN ? { GAS_PEERCRED_BIN: process.env.GAS_PEERCRED_BIN } : {}),
        },
        [sockets.approverGateway, sockets.approverAdmin],
        join(dir, "approverd.log"),
      ),
    );
    proxy = await startCredentialProxy({
      secret: `ghs_withdrawprobe_${randomUUID().replace(/-/g, "")}`,
      handle: GITHUB_CREDENTIAL_HANDLE,
      ticketSockPath: join(dir, "proxy-ticket.sock"),
      broker: brokerCheckerFromEnv({ GAS_BROKER_PROXY_SOCKET: sockets.proxy }),
      requestUpstream: async () => ({ status: 401, headers: {}, body: Buffer.alloc(0) }),
      pipeUpstream: (req, res) => {
        req.resume();
        res.writeHead(401);
        res.end();
      },
    });
    const helper = await startHelper(dir, sockets);
    if (helper) daemons.push(helper.child);
    console.log(`  push tickets from the credential proxy; receipts redeemed by ${helper ? "sandbox-helper (Firecracker)" : "the broker's helper socket"}`);
    sink = new RemoteLedger({ socketPath: sockets.gateway, timeoutMs: 5000 });
    const catalog = loadCatalogFile(catalogPath);
    const me = userInfo().username;

    console.log("two sessions, each with an approved Publish lease");
    const sessions = [];
    for (const user of ["alice", "bob"]) sessions.push(await session(sink, sockets, user, catalog, policyEnv));
    for (const s of sessions) check(s.approver === me, `${s.user}: approved by ${me} as the kernel named them`, s.approver);
    if (helper) {
      for (const s of sessions) {
        const path = policyPathForEnvelope(s.publisher.envelope, policyEnv);
        if (digestFile(path) !== s.policy) throw new Error(`${s.user}: ${path} is not the policy the Publish lease is entitled to`);
        s.policyText = readFileSync(path, "utf8");
        const workspace = join(helper.state, s.user);
        mkdirSync(join(workspace, s.publisher.lease_id), { recursive: true });
        s.sandbox = await createSessionSandbox({
          socketPath: helper.socket,
          sessionId: s.identity.session,
          env: {},
          workspaceSource: workspace,
          timeoutMs: 120_000,
        });
        sandboxes.push(s.sandbox);
        const info = s.sandbox.bindInfo();
        check(info.backend === "firecracker" && info.enforcing === true && info.receipts === true, `${s.user}: a Firecracker sandbox, AXIS enforcing, redeeming receipts`, JSON.stringify(info));
      }
    }

    console.log("while the row is granted");
    for (const s of sessions) {
      const p = await push(proxy, s);
      check(p.ok === true, `${s.user}: push ticket`, p.error);
      const r = await redeem(sockets, s, s.receipts.now);
      check(r.ok === true, `${s.user}: receipt redeem`, r.error);
      const rel = release(sink, s);
      check(rel.ok === true, `${s.user}: release`, JSON.stringify(rel));
    }

    console.log(`gas-approve withdraw-row ${ROW}`);
    const out = gasApprove(sockets.approverAdmin, ["withdraw-row", ROW, "--reason", WHY]);
    console.log(out.out.replace(/^/gm, "    | "));
    check(out.code === 0, "withdraw-row exits 0", out.out);
    const withdrawal_id = /withdrawal (wd-[A-Za-z0-9-]+)/.exec(out.out)?.[1] ?? null;
    check(Boolean(withdrawal_id), "it names the withdrawal");
    check(/signed catalog that changes or removes the row/.test(out.out), "it reminds to follow with a signed catalog");
    const rows = gasApprove(sockets.approverAdmin, ["rows"]);
    check(rows.code === 0 && rows.out.includes(withdrawal_id ?? "?"), "gas-approve rows lists it", rows.out);

    console.log("after the withdrawal, every session's next push, redeem and release");
    for (const s of sessions) {
      const p = await push(proxy, s);
      check(p.ok === false && p.error === "row_withdrawn", `${s.user}: push ticket refused by the proxy, row_withdrawn`, JSON.stringify(p));
      const r = await redeem(sockets, s, s.receipts.later);
      check(r.ok === false && /row_withdrawn/.test(r.error ?? ""), `${s.user}: redeem refused${s.sandbox ? " by the helper" : ""}, row_withdrawn`, JSON.stringify(r));
      const rel = release(sink, s);
      check(rel.ok === false && rel.withdrawal?.withdrawal_id === withdrawal_id, `${s.user}: release refused, naming the withdrawal`, JSON.stringify(rel));
      const a = admit(sink, s.identity, s.publisher, 4);
      check(a.admission?.run === false && a.admission.block_reason === "row_withdrawn", `${s.user}: next call blocked, row_withdrawn`, JSON.stringify(a.admission?.block_reason));
    }
    // A new Publish turn: held as any is, and its approval is not recorded, so nothing is minted under the row.
    const s = sessions[0];
    const publishRow = catalog.rows.find((r) => r.label === ROW);
    const held = commitTurnChild(sink, { identity: s.identity, envelope: ENVELOPE.WriteCapable, category: ROW, egress: publishRow.egress, env: {} });
    check(held.held && held.envelope !== ENVELOPE.WriteCapable, "a new Publish turn is held, not granted", JSON.stringify(held).slice(0, 300));
    const newApproval = `ap-again-${randomUUID().slice(0, 8)}`;
    await askApprover(sockets.approverGateway, {
      approval_id: newApproval,
      session: s.identity.session,
      turn: 2,
      envelope: ENVELOPE.WriteCapable,
      category: ROW,
      labels: [ROW],
      held_lease_id: held.lease.lease_id,
      egress: publishRow.egress,
      approver_rule: "approvers",
      row_envelope: publishRow.envelope,
      held_by: ["row"],
      requester: { uid: 4_000_000_000, user: s.user, source: "kernel" },
    });
    const refusedApprove = gasApprove(sockets.approverAdmin, ["approve", newApproval]);
    check(refusedApprove.code !== 0 && /row_withdrawn/.test(refusedApprove.out), "gas-approve approve of it fails: the broker does not record it", refusedApprove.out);
    const minted = commitTurnChild(sink, { identity: s.identity, envelope: ENVELOPE.WriteCapable, category: ROW, egress: publishRow.egress, approval_id: newApproval, env: {} });
    check(minted.envelope !== ENVELOPE.WriteCapable, "and naming that approval mints no Publish lease", JSON.stringify(minted).slice(0, 300));
    s.refusedApproval = newApproval;

    for (const sb of sandboxes.splice(0)) await sb.close().catch(() => {});
    await proxy.close();
    proxy = null;
    sink.close?.();
    sink = null;
    for (const d of daemons) d.kill("SIGTERM");
    await Promise.all(daemons.map((d) => new Promise((r) => (d.exitCode !== null ? r() : d.once("exit", r)))));
    daemons.length = 0;

    console.log("verdict from the ledger alone");
    const found = verifyLedger(dbPath, sessions, { approver: me });
    check(found === withdrawal_id, "the ledger's withdrawal is the one gas-approve printed", `${found} vs ${withdrawal_id}`);
  } finally {
    for (const sb of sandboxes) await sb.close().catch(() => {});
    await proxy?.close().catch(() => {});
    sink?.close?.();
    for (const d of daemons) d.kill("SIGTERM");
    if (keep || fails) console.log(`kept ${dir}`);
    else rmSync(dir, { recursive: true, force: true });
  }
  console.log(fails ? `${fails} FAILED` : "all passed");
  process.exit(fails ? 1 : 0);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`probe error: ${e.stack || e.message}`);
    process.exit(2);
  });
}
