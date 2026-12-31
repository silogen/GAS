#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo probe for the last check before an effect. brokerd runs as its own
// process; the credential proxy, the SQL applier and the mail applier ask it
// on its proxy socket. For each channel a grant is minted on live leases and
// the ticket (the hold, for mail) is issued; then revoke_lease.mjs revokes a
// lease through the broker, and only then is the effect attempted: a real
// `git push` (and `git ls-remote` for a fetch ticket) through the proxy to a
// local bare repository behind `git http-backend`, an UPDATE on a local
// SQLite destination, a drain of a confirmed hold to a fake SMTP server.
// Nothing leaves the host and no credential is real.
//
// Revoked: the publishing lease (lease), the work-root above it (root, its
// cone), or the writer whose export is published (writer). Each round also
// runs a case with nothing revoked, which must land.
//
// Per case, from the destination: whether the effect landed. From the
// broker's ledger alone: the revoke in lease_commands, and the
// axis.ticket.checked rows at stage effect for that grant or command, their
// answer and time.
//
//   node scripts/effect_revoke_halo_probe.mjs
//   ROUNDS=20                 rounds per case (default 3)
//   EXPECT=landed             the control: the same probe on a revision
//                             without the check at the effect, where the
//                             revoked cases land
//   KEEP=1                    keep the run directory (ledger, report.json)

import { execFile, spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import Database from "better-sqlite3";

import { brokerChecker, brokerLedgerFromEnv } from "../broker/client.js";
import {
  commitLineageStart,
  commitPublishExport,
  commitPublishGrant,
  commitRunAdmit,
  commitTurnChild,
  consumePublishGrant,
  freezePublishExport,
} from "../gateway/tool_plane/broker.js";
import { SessionIdentity } from "../gateway/tool_plane/identity.js";
import { issueTicketHttp, startCredentialProxy } from "../shared/credential_proxy.js";
import { executeMailGrant, freezeMail } from "../shared/effect_mail.js";
import { GITHUB_CREDENTIAL_HANDLE, stampApplyReceipt } from "../shared/effect_grant.js";
import { freezeSql } from "../shared/effect_sql.js";
import { githubPushForward } from "../shared/egress_inject.js";
import { ENVELOPE, policyPathForEnvelope } from "../shared/envelope_policy.js";
import { mailApplierConfirm, startFakeSmtp, startMailApplier } from "../shared/mail_applier.js";
import { issueSqlTicket, provisionSqlDest, sqlApplierApply, startSqlApplier } from "../shared/sql_applier.js";

const run = promisify(execFile);
const HERE = fileURLToPath(new URL(".", import.meta.url));
const BROKERD = join(HERE, "..", "broker", "brokerd.mjs");
const REVOKE = join(HERE, "revoke_lease.mjs");
const ROUNDS = Math.max(1, Number(process.env.ROUNDS || 3));
const EXPECT = process.env.EXPECT === "landed" ? "landed" : "refused";
const ZERO = "0".repeat(40);
const REPO = "amd/foo";
const SQL_SLOT = "approve-order";
const MAIL_SLOT = "ops-notice";

let fails = 0;
const check = (ok, what, detail) => {
  if (ok) console.log(`  PASS  ${what}`);
  else {
    fails += 1;
    console.log(`  FAIL  ${what}${detail ? `: ${detail}` : ""}`);
  }
};

function startDaemon(cmd, args, env, ready, logPath) {
  const child = spawn(cmd, args, { env, stdio: ["ignore", "ignore", "pipe"] });
  let log = "";
  child.stderr.on("data", (c) => {
    log += c;
    writeFileSync(logPath, log);
  });
  return new Promise((resolve, reject) => {
    const deadline = Date.now() + 15_000;
    const tick = setInterval(() => {
      if (ready.every((p) => existsSync(p))) {
        clearInterval(tick);
        resolve(child);
      } else if (Date.now() > deadline) {
        clearInterval(tick);
        child.kill("SIGTERM");
        reject(new Error(`brokerd did not start:\n${log.slice(-2000)}`));
      }
    }, 100);
    child.once("exit", (code) => {
      clearInterval(tick);
      reject(new Error(`brokerd exited ${code}:\n${log.slice(-2000)}`));
    });
  });
}

function stop(child) {
  if (!child || child.exitCode !== null) return Promise.resolve();
  return new Promise((done) => {
    child.once("exit", () => done());
    child.kill("SIGTERM");
  });
}

/** The git host: `git http-backend` over a local project root, for the proxy's requestUpstream. */
function httpBackend(projectRoot, seen) {
  return (spec) =>
    new Promise((resolve) => {
      seen.push(`${spec.method} ${spec.path}`);
      const [pathInfo, query = ""] = String(spec.path).split("?");
      const header = (name) => Object.entries(spec.headers || {}).find(([k]) => k.toLowerCase() === name)?.[1] || "";
      const body = spec.body && spec.body.length ? spec.body : Buffer.alloc(0);
      const child = spawn("git", ["http-backend"], {
        env: {
          PATH: process.env.PATH,
          GIT_PROJECT_ROOT: projectRoot,
          GIT_HTTP_EXPORT_ALL: "1",
          REMOTE_USER: "probe",
          REMOTE_ADDR: "127.0.0.1",
          PATH_INFO: pathInfo,
          QUERY_STRING: query,
          REQUEST_METHOD: spec.method,
          CONTENT_TYPE: header("content-type"),
          CONTENT_LENGTH: String(body.length),
          ...(header("content-encoding") ? { HTTP_CONTENT_ENCODING: header("content-encoding") } : {}),
        },
      });
      const out = [];
      child.stdout.on("data", (c) => out.push(c));
      child.on("close", () => {
        const raw = Buffer.concat(out);
        const split = raw.indexOf("\r\n\r\n");
        const head = split < 0 ? "" : raw.subarray(0, split).toString();
        const headers = {};
        let status = 200;
        for (const line of head.split("\r\n")) {
          const i = line.indexOf(":");
          if (i < 0) continue;
          const k = line.slice(0, i).trim().toLowerCase();
          const v = line.slice(i + 1).trim();
          if (k === "status") status = Number(v.split(" ")[0]);
          else headers[k] = v;
        }
        resolve({ status, headers, body: split < 0 ? raw : raw.subarray(split + 4) });
      });
      child.stdin.end(body);
    });
}

async function git(cwd, args, env = {}) {
  try {
    const { stdout } = await run("git", args, { cwd, env: { PATH: process.env.PATH, HOME: cwd, ...env } });
    return { ok: true, out: stdout.trim() };
  } catch (e) {
    return { ok: false, out: `${e.stderr || e.message}`.trim() };
  }
}

/** A root, a writer turn that froze an export, and a publisher turn with an admitted run. */
function publishSetup(sink, session, category, egress) {
  // A user per case: a second session of one user is offered the first's campaign.
  const identity = new SessionIdentity({ AXIS_SESSION: session, AXIS_USER: session, AXIS_TENANT: "t1" });
  commitLineageStart(sink, { identity, env: {} });
  const root = identity.lineage.lease_id;
  const writer = commitTurnChild(sink, { identity, envelope: ENVELOPE.ExecuteLocal, category: "Build", egress: [], env: {} }).lease;
  const publisher = commitTurnChild(sink, { identity, envelope: ENVELOPE.WriteCapable, category, approver: "alice", egress, env: {} }).lease;
  if (!root || !writer || !publisher) throw new Error(`${session}: leases not minted`);
  const admit = (lease, seq) => {
    const as = identity.forCall();
    as.bindLease(lease);
    return commitRunAdmit(sink, { identity: as, seq, env: {}, argvRedacted: ["bash", "-c", "true"], evidence: [] }).receipt;
  };
  const wrote = admit(writer, 0);
  const paths = [{ path: "out.txt", hash: `sha256:${"a".repeat(64)}` }];
  if (!commitPublishExport(sink, { command_id: wrote.command_id, lease_id: writer.lease_id, campaign_id: root, paths: ["out.txt"] }).ok) {
    throw new Error(`${session}: export not recorded`);
  }
  if (!freezePublishExport(sink, wrote.command_id, paths).ok) throw new Error(`${session}: export not frozen`);
  const pub = admit(publisher, 1);
  return { root, writer: writer.lease_id, publisher: publisher.lease_id, wrote: wrote.command_id, pub: pub.command_id };
}

function mint(sink, s, fields) {
  const minted = commitPublishGrant(sink, {
    command_id: s.pub,
    publish_lease_id: s.publisher,
    writer_lease_id: s.writer,
    approval: "approved",
    ...fields,
  });
  if (!minted.ok) throw new Error(`grant not minted: ${minted.reason}`);
  return minted.grant;
}

async function revoke(env, lease) {
  const at = Date.now() / 1000;
  const out = await run(process.execPath, [REVOKE, "-", lease], { env }).catch((e) => e);
  if (out instanceof Error) throw new Error(`revoke_lease.mjs ${lease}: ${out.stderr || out.message}`);
  return at;
}

function targetLease(s, target) {
  return { lease: s.publisher, root: s.root, writer: s.writer }[target] ?? null;
}

async function main() {
  if (typeof process.getuid !== "function") throw new Error("needs a Unix host");
  process.env.CONFIRM_PEER_UID ??= String(process.getuid());
  // Short and on disk: unix socket paths, and the mail hold root refuses tmpfs.
  mkdirSync("/var/tmp", { recursive: true });
  const dir = mkdtempSync("/var/tmp/gas-effrev-");
  // The push writes its askpass helper to tmpdir(); /tmp may be noexec.
  process.env.TMPDIR = dir;
  const daemons = [];
  const closers = [];
  let keep = process.env.KEEP === "1";
  try {
    const sqlDest = join(dir, "sql");
    provisionSqlDest(sqlDest);
    const SQL = {
      audience: "sql",
      slot: SQL_SLOT,
      dest_root: sqlDest,
      db: "effects.sqlite",
      statement: "UPDATE gas_effect SET body = ?, last_lease_id = ?, version = version + 1 WHERE resource = ? AND version = ?",
      params: [
        { name: "body", source: "caller", type: "text" },
        { name: "lease", source: "applier", type: "text" },
        { name: "resource", source: "dest", type: "text" },
        { name: "expected_version", source: "precondition", type: "int" },
      ],
      scopes: ["sql.update"],
    };
    const MAIL = { audience: "mail", slot: MAIL_SLOT, from: "gas@example.com", to: "alice@example.com", scopes: ["mail.send"] };
    const GITHUB = [{ audience: "github", scopes: ["repo.push"] }];
    const role = (role_id, label, envelope, approval, egress) => ({ role_id, label, description: label, envelope, project: "local", approval, egress });
    const catalog = {
      source: "probe",
      rows: [
        role(0, "Build", ENVELOPE.ExecuteLocal, "allow", []),
        role(1, "ShipSql", ENVELOPE.WriteCapable, "require_approval", [SQL]),
        role(2, "ShipMail", ENVELOPE.WriteCapable, "require_approval", [MAIL]),
        role(3, "Ship", ENVELOPE.WriteCapable, "require_approval", GITHUB),
      ],
    };
    const catalogPath = join(dir, "catalog.json");
    writeFileSync(catalogPath, JSON.stringify(catalog));

    const ledger = join(dir, "ledger.db");
    const gwSock = join(dir, "b-gw.sock");
    const proxySock = join(dir, "b-proxy.sock");
    daemons.push(
      await startDaemon(
        process.execPath,
        [BROKERD],
        {
          PATH: process.env.PATH,
          HOME: process.env.HOME,
          GAS_LAYOUT: "user",
          BROKER_AUDIT_DB: ledger,
          BROKER_GATEWAY_SOCKET: gwSock,
          BROKER_HELPER_SOCKET: join(dir, "b-helper.sock"),
          BROKER_PROXY_SOCKET: proxySock,
          AXIS_CATALOG: catalogPath,
          AXIS_POLICY: policyPathForEnvelope(ENVELOPE.ReadOnly, {}),
        },
        [gwSock, proxySock],
        join(dir, "broker.log"),
      ),
    );
    const gwEnv = { PATH: process.env.PATH, GAS_BROKER_SOCKET: gwSock };
    // The broker binds one session to a gateway connection: one per case.
    let sink = null;
    const broker = brokerChecker({ socketPath: proxySock, uid: process.getuid() });

    // The git host and a work tree with one commit to push.
    const projectRoot = join(dir, "upstream");
    const bare = join(projectRoot, `${REPO}.git`);
    mkdirSync(bare, { recursive: true });
    await git(bare, ["init", "--bare", "-q"]);
    const work = join(dir, "work");
    mkdirSync(work);
    await git(work, ["init", "-q"]);
    writeFileSync(join(work, "out.txt"), "probe\n");
    await git(work, ["add", "out.txt"]);
    await git(work, ["-c", "user.name=probe", "-c", "user.email=probe@example.com", "commit", "-q", "-m", "probe"]);
    const sha = (await git(work, ["rev-parse", "HEAD"])).out;
    const seen = [];
    const proxyLog = [];
    const proxy = await startCredentialProxy({
      secret: "ghs_probe_placeholder",
      broker,
      log: (line) => proxyLog.push(line),
      requestUpstream: httpBackend(projectRoot, seen),
      // Git's first request carries no ticket; the git host asks for one.
      pipeUpstream: (req, res) => {
        req.resume();
        res.writeHead(401, { "www-authenticate": 'Basic realm="probe"' });
        res.end();
      },
    });
    closers.push(() => proxy.close());
    const askpass = join(dir, "askpass");
    writeFileSync(askpass, "#!/bin/sh\nprintf '%s' \"$EGRESS_ASKPASS_TOKEN\"\n", { mode: 0o700 });
    const viaProxy = ["-c", "credential.helper=", "-c", "http.proxy=", "-c", "https.proxy=", "-c", `url.${proxy.url.replace(/\/$/, "")}/tls/.insteadOf=https://`];

    const sqlApplier = await startSqlApplier({ catalog, broker });
    closers.push(() => sqlApplier.close());
    const smtp = await startFakeSmtp();
    closers.push(() => smtp.close());
    const mailApplier = await startMailApplier({
      catalog,
      smtp: { host: smtp.host, port: smtp.port },
      holdMs: 0,
      holdRoot: join(dir, "mail"),
      autoDrain: false,
      broker,
    });
    closers.push(() => mailApplier.close());
    const SqlDb = Database;

    const channels = {
      async push(s, name, target) {
        const ref = `agent/${name}`;
        const grant = mint(sink, s, {
          repo: REPO,
          remote: "origin",
          ref,
          manifest: [{ path: "out.txt", hash: `sha256:${"a".repeat(64)}` }],
          commit_sha: sha,
          precondition: ZERO,
        });
        const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, { purpose: "push", command_id: s.pub });
        if (!issued.ok) throw new Error(`push ticket not issued: ${issued.reason}`);
        const revoked_at = target ? await revoke(gwEnv, targetLease(s, target)) : null;
        const before = seen.length;
        const pushed = await githubPushForward(issued.ticket, {
          cwd: work,
          remote: `https://github.com/${REPO}.git`,
          ref,
          sha,
          expected_old: ZERO,
          proxyUrl: proxy.url,
          ticketSock: proxy.ticketSock,
        });
        const landed = (await git(bare, ["rev-parse", "--verify", "-q", `refs/heads/${ref}`])).out === sha;
        return {
          landed,
          upstream: seen.length - before,
          git: String(pushed?.stderr || "").trim().slice(-300),
          revoked_at,
          match: { kind: "ticket", command_id: s.pub },
        };
      },
      async fetch(s, _name, target) {
        const issued = await issueTicketHttp(proxy.ticketSock, GITHUB_CREDENTIAL_HANDLE, { purpose: "fetch", command_id: s.pub, campaign_id: s.root });
        if (!issued.ok) throw new Error(`fetch ticket not issued: ${issued.reason}`);
        const revoked_at = target ? await revoke(gwEnv, targetLease(s, target)) : null;
        const before = seen.length;
        const out = await git(work, [...viaProxy, "ls-remote", `https://github.com/${REPO}.git`], {
          GIT_TERMINAL_PROMPT: "0",
          GIT_ASKPASS: askpass,
          EGRESS_ASKPASS_TOKEN: issued.ticket,
        });
        return { landed: out.ok, upstream: seen.length - before, git: out.out.slice(-300), revoked_at, match: { kind: "ticket", command_id: s.pub } };
      },
      async sql(s, name, target) {
        const resource = `order-${name}`;
        const seed = new SqlDb(join(sqlDest, "effects.sqlite"));
        seed.prepare("INSERT INTO gas_effect (resource, body, version) VALUES (?, 'seed', 1)").run(resource);
        seed.close();
        const body = `approved-${name}`;
        const frozen = freezeSql({ dest: { slot: SQL_SLOT, resource }, body });
        const grant = mint(sink, s, {
          effect_type: "sql.update",
          dest: { slot: SQL_SLOT, resource },
          manifest: [{ path: "params", hash: frozen.hash }],
          precondition: "1",
          precondition_source: "applier",
          effect_id: frozen.hash,
        });
        const tkt = await issueSqlTicket(sqlApplier.ticketSock, SQL_SLOT);
        if (!tkt.ok) throw new Error(`sql ticket not issued: ${tkt.reason}`);
        const revoked_at = target ? await revoke(gwEnv, targetLease(s, target)) : null;
        const out = await sqlApplierApply(sqlApplier.ticketSock, { ticket: tkt.ticket, resource, slot: SQL_SLOT, from: "1", grant_id: grant.grant_id, body });
        if (out.status === "applied") consumePublishGrant(sink, s.pub, stampApplyReceipt("applied", { summary: "applied" }));
        const db = new SqlDb(join(sqlDest, "effects.sqlite"), { readonly: true });
        const row = db.prepare("SELECT body, version FROM gas_effect WHERE resource = ?").get(resource);
        db.close();
        return { landed: row?.body === body && row?.version === 2, reason: out.reason, revoked_at, match: { kind: "sql", grant_id: grant.grant_id } };
      },
      async mail(s, name, target) {
        const subject = "probe";
        const body = `notice-${name}`;
        const frozen = freezeMail({ dest: { slot: MAIL_SLOT }, subject, body });
        const grant = mint(sink, s, {
          effect_type: "mail.send",
          dest: { slot: MAIL_SLOT },
          named_approver: "alice@example.com",
          manifest: [{ path: "message", hash: frozen.hash }],
          precondition: ZERO,
          effect_id: frozen.hash,
        });
        const held = await executeMailGrant({
          grant,
          subject,
          body,
          ticketSock: mailApplier.ticketSock,
          consumeGrant: (cid, receipt) => consumePublishGrant(sink, cid, receipt),
        });
        if (held.status !== "held") throw new Error(`mail not held: ${held.reason}`);
        const confirmed = await mailApplierConfirm(mailApplier.confirmSock, { grant_id: grant.grant_id, digest: held.digest });
        if (confirmed.status !== "confirmed") throw new Error(`mail not confirmed: ${confirmed.reason}`);
        const revoked_at = target ? await revoke(gwEnv, targetLease(s, target)) : null;
        const before = smtp.messages.length;
        const drained = await mailApplier.drain();
        const mine = drained.find((d) => d.grant_id === grant.grant_id) ?? drained[0];
        return { landed: smtp.messages.length > before, status: mine?.status, revoked_at, match: { kind: "mail", grant_id: grant.grant_id } };
      },
    };
    const plan = [
      ["push", "Ship", GITHUB, [null, "lease", "root", "writer"]],
      ["fetch", "Ship", GITHUB, [null, "lease", "root", "writer"]],
      ["sql", "ShipSql", [SQL], [null, "lease", "root", "writer"]],
      ["mail", "ShipMail", [MAIL], [null, "lease", "root", "writer"]],
    ];
    const cases = [];
    for (let round = 0; round < ROUNDS; round += 1) {
      for (const [channel, category, egress, targets] of plan) {
        for (const target of targets) {
          const name = `${channel}-${target || "live"}-${round}`;
          sink = brokerLedgerFromEnv(gwEnv);
          let out;
          let s;
          try {
            s = publishSetup(sink, `probe-${name}`, category, egress);
            out = await channels[channel](s, name, target);
          } finally {
            sink.close();
          }
          if (process.env.VERBOSE === "1") console.log(`  ${name}: ${JSON.stringify(out)}`);
          cases.push({ name, channel, target, round, ...out, leases: { root: s.root, writer: s.writer, publisher: s.publisher } });
        }
      }
    }

    // From here on, the ledger alone.
    const db = new Database(ledger, { readonly: true });
    const secs = (t) => (t > 1e11 ? t / 1000 : t);
    const revokes = db.prepare("SELECT lease_id, created_at FROM lease_commands WHERE op = 'revoke' AND ok = 1").all();
    const rows = db
      .prepare("SELECT time, data FROM events WHERE event = 'axis.ticket.checked' ORDER BY id")
      .all()
      .map((r) => ({ time: secs(r.time), ...JSON.parse(r.data) }));
    db.close();
    for (const c of cases) {
      const effect = rows.filter(
        (r) => r.kind === c.match.kind && r.stage === "effect" && (c.match.grant_id ? r.grant_id === c.match.grant_id : r.command_id === c.match.command_id),
      );
      c.effect_checks = effect.map((r) => ({ ok: r.ok, reason: r.reason ?? null, check_id: r.check_id ?? null, time: r.time }));
      if (!c.target) continue;
      const lease = c.leases[c.target === "lease" ? "publisher" : c.target];
      const rev = revokes.find((r) => r.lease_id === lease);
      c.revoke_recorded_at = rev ? secs(rev.created_at) : null;
      c.refused_after_revoke = effect.some((r) => r.ok === false && /(lease|parent)_not_active$/.test(r.reason) && rev && r.time >= secs(rev.created_at));
      c.yes_after_revoke = effect.some((r) => r.ok === true && rev && r.time >= secs(rev.created_at));
    }
    writeFileSync(join(dir, "report.json"), `${JSON.stringify({ expect: EXPECT, rounds: ROUNDS, cases }, null, 2)}\n`);

    const tally = {};
    for (const c of cases) {
      const key = `${c.channel} ${c.target || "live"}`;
      tally[key] ??= { n: 0, landed: 0, refused_in_ledger: 0, yes_after_revoke: 0 };
      tally[key].n += 1;
      if (c.landed) tally[key].landed += 1;
      if (c.refused_after_revoke) tally[key].refused_in_ledger += 1;
      if (c.yes_after_revoke) tally[key].yes_after_revoke += 1;
    }
    for (const [key, t] of Object.entries(tally)) {
      console.log(`  ${key.padEnd(14)} landed ${t.landed}/${t.n}  refusal recorded after the revoke ${t.refused_in_ledger}/${t.n}`);
    }
    if (EXPECT === "refused") {
      // The auditor's match: each send in the proxy's log, by its check_id.
      const sends = proxyLog.map((l) => /check_id=(\S+) (\S+) (\S+) .* sending$/.exec(l)).filter(Boolean);
      const yes = rows.filter((r) => r.kind === "ticket" && r.stage === "effect" && r.ok === true);
      const known = sends.filter(([, id, purpose, command]) => yes.some((r) => r.check_id === id && r.purpose === purpose && r.command_id === command));
      check(
        sends.length > 0 && sends.length === seen.length && known.length === sends.length && yes.length === sends.length,
        "each send to the git host is in the proxy's log under the broker's own yes, and each yes has its send",
        JSON.stringify({ sends: sends.length, upstream: seen.length, matched: known.length, yes: yes.length }),
      );
      writeFileSync(join(dir, "proxy.log"), `${proxyLog.join("\n")}\n`);
    }
    for (const c of cases) {
      if (!c.target) {
        check(c.landed, `${c.name}: nothing revoked, the effect lands`, JSON.stringify(c));
        if (EXPECT === "refused") {
          check(c.effect_checks.some((r) => r.ok === true), `${c.name}: the broker's yes at the effect is in the ledger`);
        }
        continue;
      }
      if (EXPECT === "landed") {
        check(c.landed, `${c.name}: control, revoked after issue and the effect still lands`, JSON.stringify(c));
        continue;
      }
      const why = JSON.stringify({ landed: c.landed, upstream: c.upstream, checks: c.effect_checks, revoke: c.revoke_recorded_at });
      check(!c.landed && (c.upstream ?? 0) === 0, `${c.name}: revoked after issue, the effect is refused before it reaches the destination`, why);
      check(c.refused_after_revoke && !c.yes_after_revoke, `${c.name}: the ledger records the refusal after the revoke, and no yes`, why);
      if (c.channel === "mail") check(c.status === "canceled", `${c.name}: the hold is canceled, not left to retry`, c.status);
    }
  } catch (e) {
    fails += 1;
    keep = true;
    console.log(`  FAIL  ${e.stack || e.message}`);
  } finally {
    for (const close of closers.reverse()) await Promise.resolve().then(close).catch(() => {});
    for (const d of daemons.reverse()) await stop(d);
    if (fails === 0 && !keep) rmSync(dir, { recursive: true, force: true });
    else console.log(`  run directory kept: ${dir} (ledger.db, report.json, broker.log)`);
  }
}

await main();
console.log(fails === 0 ? `effect revoke probe (${EXPECT}): all checks passed` : `effect revoke probe (${EXPECT}): ${fails} check(s) failed`);
process.exit(fails === 0 ? 0 : 1);
