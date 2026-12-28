// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proof for one revocation, from a read-only ledger and the witness's
// pinned key: that lease R's revoke record (authority log seq r) was in the
// witness's hands by a cosigned time, and that no check on R or any lease
// under it let anything through at or after r.
//
// Every check that lets work through records the authority log position it
// was taken at (`authority: {seq, head}`):
//   axis.toolcall.intent     the admit (gateway/tool_plane/broker.js)
//   axis.receipt.redeemed    the helper's redeem right before exec (broker/checks.js)
//   axis.ticket.checked      the credential proxy's and file hop's question (broker/server.js)
//   axis.staging.fence       the writer's order of a staged version against revocation
//                            (stagingAuthority in gateway/tool_plane/broker.js)
// A check at seq >= r that said yes is a violation. A check in the cone with
// no position makes the ledger broken: nothing orders it against the revoke.
// A grant whose last check came before r and whose apply was recorded after it
// was in flight when the revoke landed: allowed, and reported with both
// positions, because that interval is what a check nearer the effect closes.
//
// The cone is R and every lease minted under it (mint and hop records):
// turns, sub-agents and their turns alike.
//
// What the witness backs: the revoke record and every row up to its latest
// cosigned checkpoint, as written (auditLedger against that checkpoint).
// `witnessLatest` is the witness's own latest checkpoint for this ledger
// (WitnessClient.latest). Without it the latest is the ledger's own, and a
// ledger cut back to an older cosigned checkpoint looks complete.
// What it does not: that the broker stamped honestly. A broker that records
// false history from now on is outside this proof (TELEMETRY_CONTRACT.md §17).

import { GENESIS_PREV, verifyAuthorityRows } from "./authority_log.js";
import { auditLedger, checkpointHash, cosignatureOk } from "./ledger_checkpoint.js";

const CHECK_EVENTS = ["axis.toolcall.intent", "axis.receipt.redeemed", "axis.ticket.checked", "axis.staging.fence"];

export const VERDICT = Object.freeze({
  holds: "holds",
  violated: "violated",
  notWitnessed: "not_witnessed",
  noRevoke: "no_revoke",
  broken: "broken",
});

function has(db, table) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table));
}

function cosigned(db) {
  if (!has(db, "ledger_checkpoints")) return [];
  return db
    .prepare("SELECT seq, body, body_hash, witness FROM ledger_checkpoints WHERE witness IS NOT NULL AND witness != 'null' ORDER BY seq")
    .all()
    .map((r) => ({ seq: r.seq, body: JSON.parse(r.body), body_hash: r.body_hash, witnessed: JSON.parse(r.witness) }));
}

/** R and every lease minted under it, from the log's mint and hop records. */
function coneOf(rows, root) {
  const cone = new Set([root]);
  const hops = [];
  for (const row of rows) {
    if ((row.type === "hop" || row.type === "mint") && row.parent_lease_id && cone.has(row.parent_lease_id)) {
      cone.add(row.lease_id);
      hops.push({ seq: row.seq, lease_id: row.lease_id, parent_lease_id: row.parent_lease_id });
    }
  }
  return { cone, hops };
}

function ledgerId(db) {
  if (!has(db, "ledger_meta")) return null;
  return db.prepare("SELECT value FROM ledger_meta WHERE key = 'ledger_id'").get()?.value ?? null;
}

/**
 * The witness's latest checkpoint, checked as far as it can be offline:
 * {checkpoint, problems}. A record that is not this ledger's, or whose body
 * or cosignature does not verify, is a problem, never a smaller latest.
 */
function fromWitness(record, { ledger_id, witnessKeyPem, local }) {
  const problems = [];
  const body = record?.body;
  if (!body || !Number.isInteger(record.seq) || body.seq !== record.seq) {
    return { checkpoint: null, problems: ["the witness's latest checkpoint has no body"] };
  }
  if (ledger_id && body.ledger_id !== ledger_id) problems.push(`the witness's latest checkpoint is for ledger ${body.ledger_id}, not ${ledger_id}`);
  if (checkpointHash(body) !== record.body_hash) problems.push(`witness checkpoint ${record.seq}: body does not match its hash`);
  if (witnessKeyPem && !cosignatureOk(witnessKeyPem, record.witnessed, { ledger_id: body.ledger_id, seq: record.seq, body_hash: record.body_hash })) {
    problems.push(`witness checkpoint ${record.seq}: not cosigned by the pinned witness key`);
  }
  const same = local.find((c) => c.seq === record.seq);
  if (same && same.body_hash !== record.body_hash) problems.push(`checkpoint ${record.seq}: the ledger's differs from the witness's (fork)`);
  const newer = local.filter((c) => c.seq > record.seq);
  if (newer.length) problems.push(`checkpoint ${newer[0].seq}: cosigned in the ledger but newer than the witness's latest (${record.seq})`);
  return { checkpoint: { seq: record.seq, body, body_hash: record.body_hash, witnessed: record.witnessed }, problems };
}

/**
 * @param {import("better-sqlite3").Database} db  read-only ledger
 * @param {{lease_id: string, witnessKeyPem?: string|null, witnessLatest?: object|null}} opts
 *   witnessLatest: the witness's GET /v1/ledgers/:id/latest record
 */
export function proveRevocation(db, { lease_id, witnessKeyPem = null, witnessLatest = null } = {}) {
  const out = { lease_id, verdict: null, problems: [] };
  if (!has(db, "authority_log")) {
    out.verdict = VERDICT.broken;
    out.problems.push("no authority_log");
    return out;
  }
  const rows = db.prepare("SELECT * FROM authority_log ORDER BY seq").all();
  const chain = verifyAuthorityRows(rows);
  if (!chain.ok) {
    out.verdict = VERDICT.broken;
    out.problems.push(chain.error);
    return out;
  }
  const revoke = rows.find((r) => r.type === "revoke" && r.lease_id === lease_id);
  if (!revoke) {
    out.verdict = VERDICT.noRevoke;
    return out;
  }
  const r = revoke.seq;
  out.revoke = { seq: r, head: revoke.head, state: revoke.state, time: revoke.time };

  const checkpoints = cosigned(db);
  let latest = checkpoints.at(-1) ?? null;
  out.witness_latest = null;
  if (witnessLatest) {
    const w = fromWitness(witnessLatest, { ledger_id: ledgerId(db), witnessKeyPem, local: checkpoints });
    out.problems.push(...w.problems);
    if (w.checkpoint) {
      latest = w.checkpoint;
      if (!checkpoints.some((c) => c.seq === latest.seq)) checkpoints.push(latest);
      out.witness_latest = { seq: latest.seq, witnessed_at: latest.witnessed?.statement?.witnessed_at ?? null };
    }
  }
  const covering = checkpoints.find((c) => c.body.logs?.authority?.size >= r) ?? null;
  for (const c of [covering, latest]) {
    if (!c) continue;
    if (checkpointHash(c.body) !== c.body_hash) out.problems.push(`checkpoint ${c.seq}: body does not match its hash`);
    if (witnessKeyPem && !cosignatureOk(witnessKeyPem, c.witnessed, { ledger_id: c.body.ledger_id, seq: c.seq, body_hash: c.body_hash })) {
      out.problems.push(`checkpoint ${c.seq}: not cosigned by the pinned witness key`);
    }
  }
  if (latest) {
    const audit = auditLedger(db, latest.body.logs);
    if (!audit.ok) out.problems.push(...audit.problems.map((p) => `against witnessed checkpoint ${latest.seq}: ${p}`));
  }
  out.witness = covering
    ? {
        checkpoint: covering.seq,
        reason: covering.body.reason,
        witnessed_at: covering.witnessed?.statement?.witnessed_at ?? null,
        revoke_to_witness_s:
          covering.witnessed?.statement?.witnessed_at != null ? covering.witnessed.statement.witnessed_at - revoke.time : null,
        key_pinned: Boolean(witnessKeyPem),
      }
    : null;
  const witnessedEvents = latest?.body.logs?.events?.size ?? 0;
  const witnessedAuthority = latest?.body.logs?.authority?.size ?? 0;

  const headAt = new Map(rows.map((row) => [row.seq, row.head]));
  const { cone, hops } = coneOf(rows, lease_id);
  out.cone = [...cone];
  // A grant's leases from its grant.mint / grant.adopt records, which the
  // witness backs. publish_grants is outside every checkpoint, so it can only
  // add leases to a grant here, never take one away.
  const grantLeases = new Map();
  const addGrant = (key, ...ids) => {
    if (!key) return;
    const set = grantLeases.get(key) ?? new Set();
    for (const id of ids) if (id) set.add(id);
    grantLeases.set(key, set);
  };
  for (const row of rows) {
    if (row.type !== "admission") continue;
    const p = JSON.parse(row.payload);
    if (p.kind !== "grant.mint" && p.kind !== "grant.adopt") continue;
    addGrant(`command:${p.command_id}`, row.lease_id, p.writer_lease_id);
    addGrant(p.grant_id && `grant:${p.grant_id}`, row.lease_id, p.writer_lease_id);
  }
  if (has(db, "publish_grants")) {
    for (const g of db.prepare("SELECT command_id, grant_id, publish_lease_id, writer_lease_id FROM publish_grants").all()) {
      addGrant(`command:${g.command_id}`, g.publish_lease_id, g.writer_lease_id);
      addGrant(g.grant_id && `grant:${g.grant_id}`, g.publish_lease_id, g.writer_lease_id);
    }
  }
  const leasesOfTicket = (data) => [
    ...(grantLeases.get(`command:${data.command_id}`) ?? []),
    ...(data.grant_id ? grantLeases.get(`grant:${data.grant_id}`) ?? [] : []),
  ];
  const inCone = (...ids) => ids.some((id) => id && cone.has(id));

  const violations = [];
  for (const h of hops) {
    if (h.seq > r) violations.push({ kind: "mint_after_revoke", authority_seq: h.seq, lease_id: h.lease_id });
  }

  // Checks that let something through, and when each command was last checked.
  const rank = db.prepare("SELECT COUNT(*) AS n FROM events WHERE id <= ?");
  const lastCheck = new Map();
  let checked = 0;
  let unstamped = 0;
  let unwitnessed = 0;
  // The event's name is read from data, which the witness backs, not from the
  // events.event column, which no checkpoint covers.
  const marks = CHECK_EVENTS.map(() => "?").join(", ");
  const checks = db.prepare(
    `SELECT id, data FROM events WHERE json_valid(data) AND json_extract(data, '$.event') IN (${marks}) ORDER BY id`,
  );
  for (const ev of checks.all(...CHECK_EVENTS)) {
    const data = JSON.parse(ev.data);
    const ticket = data.event === "axis.ticket.checked";
    if (ticket && data.ok !== true) continue;
    const fence = data.event === "axis.staging.fence";
    const at = data.authority?.seq;
    // Any check's stamp, in the cone or not: a log rewritten under it no
    // longer has the head the check was taken at.
    if (Number.isInteger(at)) {
      const logHead = at === 0 ? GENESIS_PREV : headAt.get(at);
      if (logHead !== data.authority.head) {
        out.problems.push(`event ${ev.id}: stamped at authority seq ${at} head ${data.authority.head}, the log has ${logHead ?? "no such seq"}`);
      }
    }
    const leases = ticket ? leasesOfTicket(data) : fence ? [data.asking, ...(data.sources ?? []), ...(data.writers ?? [])] : [];
    if (!inCone(data.lease_id, ...leases)) continue;
    checked += 1;
    if (rank.get(ev.id).n > witnessedEvents) unwitnessed += 1;
    if (!Number.isInteger(at)) {
      unstamped += 1;
      continue;
    }
    if (at >= r) violations.push({ kind: "admitted_after_revoke", event: data.event, event_id: ev.id, command_id: data.command_id ?? null, authority_seq: at });
    const key = data.command_id ?? `event:${ev.id}`;
    lastCheck.set(key, Math.max(lastCheck.get(key) ?? 0, at));
  }

  // Effects recorded after the revoke whose last check came before it.
  const inFlight = [];
  for (const row of rows) {
    if (row.seq <= r || row.type !== "admission") continue;
    const p = JSON.parse(row.payload);
    if (p.kind !== "grant.apply" || !inCone(row.lease_id, p.writer_lease_id)) continue;
    const at = lastCheck.get(p.command_id);
    if (at == null) violations.push({ kind: "apply_without_check", authority_seq: row.seq, command_id: p.command_id });
    else inFlight.push({ kind: "grant.apply", command_id: p.command_id, effect_type: p.effect_type, checked_at: at, recorded_at: row.seq });
  }
  if (unstamped) out.problems.push(`${unstamped} check(s) in the cone carry no authority position`);
  out.effects = { checked, unstamped, unwitnessed, in_flight: inFlight, violations };
  out.witnessed_up_to = { authority: witnessedAuthority, events: witnessedEvents };
  if (out.problems.length) out.verdict = VERDICT.broken;
  else if (violations.length) out.verdict = VERDICT.violated;
  else if (!covering || unwitnessed > 0) out.verdict = VERDICT.notWitnessed;
  else out.verdict = VERDICT.holds;
  return out;
}
