// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The proof for one revocation, from a read-only ledger, the witness's pinned
// key and the witness's own latest checkpoint: that lease R's revoke record
// (authority log seq r) was in the witness's hands by a cosigned time, and
// that no check on R or any lease under it let anything through at or after r.
//
// `holds` is earned, never a default. Each of CONDITIONS has to be shown; one
// that was not, or was never looked at, leaves the verdict at `not_proven`
// with the reason in `gaps`. The worst verdict wins:
//   broken      the evidence contradicts itself or the witness
//   violated    something was let through after the revoke
//   not_proven  nothing contradicts the revoke, but a condition is not shown
//   no_revoke   the complete, witnessed ledger has no revoke of this lease
//   holds
//
// Every check that lets work through records the authority log position it was
// taken at (`authority: {seq, head}`), see CHECKS. One at seq >= r that said
// yes is a violation. One with no position (written before the desk recorded
// them) is ordered by the witness instead: a cosigned checkpoint that has the
// check and not the revoke shows it came first. Otherwise its order is not
// known. An apply recorded after r whose last check came before it was in
// flight when the revoke landed: allowed, and reported with both positions. An
// apply that landed after the broker had refused it, or with no check at all,
// is a violation.
//
// A turn's end is a revoke too, and the one kind that leaves something allowed:
// the next turn may release what the ended turn had staged, while the lease it
// was minted under is live (stagingAuthority). Such a release is reported in
// `turn_releases`, not as a violation; see turnRelease for what it takes. Once
// the turn is over, a mail it had confirmed may still be sent; that check is
// reported in `turn_mails` (turnMail).
//
// The cone is R and every lease minted under it (mint and hop records):
// turns, sub-agents and their turns alike.
//
// What the witness backs: every row up to a checkpoint it cosigned, as
// written. It cosigns only a checkpoint that extends the ones it holds, so
// rows matching a cosigned checkpoint are an exact prefix of its history.
// What it does not: that the broker stamped honestly. A broker that records
// false history from now on is outside this proof (TELEMETRY_CONTRACT.md §17).

import { createHash, createPublicKey } from "node:crypto";

import { GENESIS_PREV, grantApplyDigest, verifyAuthorityRows } from "./authority_log.js";
import { APPLY_STATUS, parseApplyReceipt } from "./effect_grant.js";
import { LOG_NAMES, auditLedger, checkpointHash, cosignatureOk } from "./ledger_checkpoint.js";

/** Events that record a check that let work through (`axis.ticket.checked` also records refusals). */
export const CHECKS = new Set([
  "axis.toolcall.intent", // the admit (gateway/tool_plane/broker.js)
  "axis.receipt.redeemed", // the helper's redeem right before exec (broker/checks.js)
  "axis.harness.intent", // a receipt to start the session's harness
  "axis.harness.redeemed", // its redeem right before the start
  "axis.service.intent", // a receipt to start a service
  "axis.service.redeemed", // its redeem right before the start
  "axis.terminal.attach", // a person's terminal let onto the harness
  "axis.ticket.checked", // the credential proxy's and file hop's question (broker/server.js)
  "axis.staging.fence", // the writer's order of a staged version against revocation
]);

/**
 * The other events only the broker writes, and why none lets work through by
 * itself. revocation_proof.test.js fails when one of BROKER_EVENTS is in
 * neither list, so a new kind of check cannot be left out unnoticed.
 */
export const NOT_CHECKS = Object.freeze({
  "axis.approval.recorded": "a person's answer; what it allows is minted, admitted or asked for separately",
  "axis.approval.used": "written with the mint (authority log) or the ticket answer it was spent on",
  "axis.authority.changed": "a revoke, in the authority log",
  "axis.authority.carried": "a mint and a revoke, both in the authority log",
  "axis.policy_probe.admitted": "mints its own leases, in the authority log; each run redeems a receipt",
  "axis.row.withdrawn": "a withdrawal, in the authority log (row.withdraw); it allows nothing",
  "axis.row.restored": "a restore, in the authority log; what it allows is minted separately",
  "axis.row.withdrawal_kept": "the broker's start",
  "axis.row.refused": "a refusal; it allows nothing",
  "axis.lineage.campaign_mismatch": "a report",
  "axis.terminal.detach": "an end",
  "broker.authority_manifest": "the broker's start",
  "broker.attestation.measured": "a measurement of the broker, for the witness; it allows nothing",
  "broker.attestation.unattested": "a report",
  "axis.ledger.audit_failed": "a report",
  "axis.ledger.integrity": "a report",
  "axis.ledger.revoke_unwitnessed": "a report",
  "axis.ledger.rollback_override": "a report",
  "axis.ledger.state_mismatch": "a report",
  "axis.ledger.witness_refused": "a report",
  "axis.ledger.witness_unreachable": "a report",
  "axis.ledger.witness_untrusted": "a report",
});

export const VERDICT = Object.freeze({
  holds: "holds",
  noRevoke: "no_revoke",
  notProven: "not_proven",
  violated: "violated",
  broken: "broken",
});

/** What has to be shown for the ledger to be complete and the witness's. `no_revoke` needs these. */
const LEDGER_CONDITIONS = ["witness_key", "witness_latest", "latest_current", "ledger_complete"];
/** What has to be shown, all of it, for `holds`. */
export const CONDITIONS = Object.freeze([
  ...LEDGER_CONDITIONS,
  "revoke_witnessed",
  "checks_attributed",
  "checks_ordered",
  "checks_witnessed",
]);

/** The witness key as given, or a TypeError: an empty or unreadable key is never "no key". */
export function witnessKeyId(pem) {
  let key;
  try {
    key = createPublicKey(pem);
  } catch (e) {
    throw new TypeError(`the witness key is not a public key (${e.message})`);
  }
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError(`the witness key is ${key.asymmetricKeyType}, not ed25519`);
  return createHash("sha256").update(key.export({ type: "spki", format: "der" })).digest("hex");
}

function has(db, table) {
  return Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(table));
}

function meta(db, key) {
  if (!has(db, "ledger_meta")) return null;
  return db.prepare("SELECT value FROM ledger_meta WHERE key = ?").get(key)?.value ?? null;
}

/** The ledger's checkpoints that carry a witness cosignature, unchecked, by seq. */
function cosigned(db) {
  if (!has(db, "ledger_checkpoints")) return [];
  return db
    .prepare("SELECT seq, body, body_hash, witness FROM ledger_checkpoints WHERE witness IS NOT NULL AND witness != 'null' ORDER BY seq")
    .all()
    .map((r) => {
      try {
        return { seq: r.seq, body: JSON.parse(r.body), body_hash: r.body_hash, witnessed: JSON.parse(r.witness) };
      } catch {
        return { seq: r.seq, body: null, body_hash: r.body_hash, witnessed: null };
      }
    });
}

/** Why `c` is not a checkpoint of ledger `ledger_id` the pinned key cosigned; [] when it is. */
function checkpointProblems(c, { ledger_id, witnessKeyPem, name = `checkpoint ${c.seq}` }) {
  if (!c.body || c.body.seq !== c.seq || !LOG_NAMES.every((n) => Number.isInteger(c.body.logs?.[n]?.size))) {
    return [`${name}: no checkpoint body for that seq`];
  }
  const problems = [];
  if (!ledger_id || c.body.ledger_id !== ledger_id) problems.push(`${name}: is for ledger ${c.body.ledger_id}, not ${ledger_id}`);
  if (checkpointHash(c.body) !== c.body_hash) problems.push(`${name}: body does not match its hash`);
  if (witnessKeyPem && !cosignatureOk(witnessKeyPem, c.witnessed, { ledger_id, seq: c.seq, body_hash: c.body_hash })) {
    problems.push(`${name}: not cosigned by the pinned witness key`);
  }
  return problems;
}

/** The ledger's rows against a checkpoint: logs too `short` to compare, and rows that differ. */
function compareRows(db, c) {
  const audit = auditLedger(db, c.body.logs);
  const short = LOG_NAMES.filter((n) => audit.logs[n] && audit.logs[n].size < audit.logs[n].expected_size);
  if (!short.length) return { short, problems: audit.problems.map((p) => `against checkpoint ${c.seq}: ${p}`) };
  const differ = LOG_NAMES.filter((n) => audit.logs[n] && !audit.logs[n].ok && !short.includes(n));
  return { short, problems: differ.map((n) => `against checkpoint ${c.seq}: ${n}: rows differ from the ones witnessed`) };
}

/** A copy (LEDGER_SNAPSHOT_DIR's, or any in rollback-journal mode, which a live ledger never is) lags by design. */
function isCopy(db) {
  return Boolean(meta(db, "snapshot_at")) || db.pragma("journal_mode", { simple: true }) !== "wal";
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

function addTo(map, key, ...values) {
  if (!key) return;
  const set = map.get(key) ?? new Set();
  for (const v of values) if (v) set.add(v);
  map.set(key, set);
}

/**
 * @param {import("better-sqlite3").Database} db  read-only ledger
 * @param {object} opts
 * @param {string} opts.lease_id
 * @param {string|null} [opts.witnessKeyPem]  the witness key the caller trusts; from its own
 *   configuration, never from beside the ledger. A key that does not parse throws.
 * @param {object|null} [opts.witnessLatest]  the witness's GET /v1/ledgers/:id/latest record,
 *   fetched before this call
 * @param {number|null} [opts.latestMaxAgeS]  for a saved `witnessLatest`: the oldest its
 *   cosignature may be. null when the witness itself just answered it.
 * @param {number} [opts.now]
 */
export function proveRevocation(db, opts = {}) {
  // One read transaction, so a ledger in use is judged as it was at one moment.
  return db.transaction(() => prove(db, opts))();
}

function prove(db, { lease_id, witnessKeyPem = null, witnessLatest = null, latestMaxAgeS = null, now = Date.now() / 1000 } = {}) {
  const out = { lease_id, verdict: VERDICT.notProven, problems: [], gaps: [] };
  const shown = new Set();
  /** Record whether a condition is shown; a false one says why not. */
  const show = (condition, ok, detail) => {
    if (ok) shown.add(condition);
    else out.gaps.push({ condition, detail });
  };
  const judge = (violations = []) => {
    const all = (conditions) => conditions.every((c) => shown.has(c));
    if (out.problems.length) out.verdict = VERDICT.broken;
    else if (violations.length) out.verdict = VERDICT.violated;
    else if (out.revoke) out.verdict = all(CONDITIONS) ? VERDICT.holds : VERDICT.notProven;
    else out.verdict = all(LEDGER_CONDITIONS) ? VERDICT.noRevoke : VERDICT.notProven;
    return out;
  };

  if (!has(db, "authority_log")) {
    out.problems.push("no authority_log");
    return judge();
  }
  const rows = db.prepare("SELECT * FROM authority_log ORDER BY seq").all();
  const chain = verifyAuthorityRows(rows);
  if (!chain.ok) {
    out.problems.push(chain.error);
    return judge();
  }

  // The witness, before anything the ledger says about itself.
  const ledger_id = meta(db, "ledger_id");
  out.witness_key_id = witnessKeyPem == null ? null : witnessKeyId(witnessKeyPem);
  show("witness_key", witnessKeyPem != null, "the witness key was not pinned, so cosignatures were not checked");
  const ctx = { ledger_id, witnessKeyPem };
  const local = cosigned(db);
  const newestLocal = local.at(-1) ?? null;
  let latest = null;
  out.witness_latest = null;
  if (witnessLatest) {
    const c = { seq: witnessLatest.seq, body: witnessLatest.body ?? null, body_hash: witnessLatest.body_hash, witnessed: witnessLatest.witnessed };
    const problems = checkpointProblems(c, { ...ctx, name: `the witness's latest checkpoint (${c.seq})` });
    const same = local.find((l) => l.seq === c.seq);
    if (same && same.body_hash !== c.body_hash) problems.push(`checkpoint ${c.seq}: the ledger's differs from the witness's (fork)`);
    out.problems.push(...problems);
    if (!problems.length) latest = c;
  }
  show(
    "witness_latest",
    Boolean(latest),
    "the witness's latest checkpoint was not consulted, so a ledger cut back to an older one is not detected",
  );
  // The desk may have gone on since the witness answered: a newer checkpoint
  // it cosigned is as good, once checked like any other.
  let reference = latest;
  if (newestLocal && (!latest || newestLocal.seq > latest.seq)) {
    const problems = checkpointProblems(newestLocal, ctx);
    out.problems.push(...problems);
    if (!problems.length) reference = newestLocal;
  }
  if (latest) {
    const witnessed_at = reference.witnessed?.statement?.witnessed_at ?? null;
    const age_s = witnessed_at == null ? null : Math.max(0, now - witnessed_at);
    out.witness_latest = { seq: reference.seq, witnessed_at, age_s };
    show(
      "latest_current",
      latestMaxAgeS == null || (age_s != null && age_s <= latestMaxAgeS),
      `the saved checkpoint was cosigned ${age_s == null ? "at an unknown time" : `${Math.round(age_s)} s ago`}, more than the ${latestMaxAgeS} s allowed: fetch the witness's latest again`,
    );
  }

  // The newest checkpoint the ledger's rows were compared with and match.
  let backed = null;
  if (reference) {
    const cmp = compareRows(db, reference);
    out.problems.push(...cmp.problems);
    if (!cmp.short.length) {
      if (!cmp.problems.length) backed = reference;
      show("ledger_complete", Boolean(latest) && Boolean(backed), "the ledger was compared only with its own checkpoints");
    } else if (reference !== newestLocal && isCopy(db)) {
      const own = newestLocal ? checkpointProblems(newestLocal, ctx) : [];
      const prefix = newestLocal && !own.length ? compareRows(db, newestLocal) : null;
      out.problems.push(...own, ...(prefix?.problems ?? []));
      if (prefix?.short.length) out.problems.push(`${prefix.short.join(", ")}: fewer rows than the ledger's own checkpoint ${newestLocal.seq}`);
      else if (prefix && !prefix.problems.length) backed = newestLocal;
      show(
        "ledger_complete",
        false,
        `this copy ends at witnessed checkpoint ${newestLocal?.seq ?? "none"}, the witness holds ${reference.seq}: take a newer copy`,
      );
    } else {
      out.problems.push(`${cmp.short.join(", ")}: fewer rows than checkpoint ${reference.seq}, which the witness holds (cut back)`);
    }
  }
  const backedAuthority = backed?.body.logs.authority.size ?? 0;
  const backedEvents = backed?.body.logs.events.size ?? 0;
  out.witnessed_up_to = { checkpoint: backed?.seq ?? null, authority: backedAuthority, events: backedEvents };

  const revoke = rows.find((r) => r.type === "revoke" && r.lease_id === lease_id);
  if (!revoke) return judge();
  const r = revoke.seq;
  // `time` is in no hash: it is what the desk says, and nothing vouches for it.
  out.revoke = { seq: r, head: revoke.head, state: revoke.state, desk_time: revoke.time };

  const known = reference && !local.some((c) => c.seq === reference.seq) ? [...local, reference] : local;
  const sizeOf = (c) => c.body?.logs?.authority?.size;
  const covering = known.find((c) => sizeOf(c) >= r) ?? null;
  const before = known.findLast((c) => sizeOf(c) < r) ?? null;
  for (const c of [covering, before]) {
    if (!c || c === reference || (c === newestLocal && backed === newestLocal)) continue;
    const problems = checkpointProblems(c, ctx);
    if (!problems.length) {
      const cmp = compareRows(db, c);
      problems.push(...cmp.problems);
      if (cmp.short.length && backed) problems.push(`checkpoint ${c.seq}: has more rows than the newer checkpoint ${backed.seq}`);
    }
    out.problems.push(...problems);
  }
  const witnessedAt = covering?.witnessed?.statement?.witnessed_at ?? null;
  out.witness = covering
    ? {
        checkpoint: covering.seq,
        reason: covering.body.reason,
        witnessed_at: witnessedAt,
        after_desk_time_s: witnessedAt == null ? null : witnessedAt - revoke.time,
        key_pinned: Boolean(witnessKeyPem),
      }
    : null;
  show("revoke_witnessed", Boolean(covering) && backedAuthority >= r, "no checkpoint the witness cosigned, and these rows match, has the revoke yet");

  const headAt = new Map(rows.map((row) => [row.seq, row.head]));
  const { cone, hops } = coneOf(rows, lease_id);
  out.cone = [...cone];
  const inCone = (ids) => ids.some((id) => id && cone.has(id));

  const violations = [];
  for (const h of hops) {
    if (h.seq > r) violations.push({ kind: "mint_after_revoke", authority_seq: h.seq, lease_id: h.lease_id });
  }

  // A grant's leases and command from its grant.mint / grant.adopt records,
  // which the witness backs. publish_grants is outside every checkpoint, so it
  // can only add leases to a grant here, never take one away.
  const grantLeases = new Map();
  const grantCommands = new Map();
  const applies = [];
  for (const row of rows) {
    if (row.type !== "admission") continue;
    const p = JSON.parse(row.payload);
    const leases = [row.lease_id, p.writer_lease_id];
    if (p.kind === "grant.apply") {
      if (row.seq > r && inCone(leases)) applies.push({ seq: row.seq, ...p });
    } else if (p.kind === "grant.mint" || p.kind === "grant.adopt") {
      addTo(grantLeases, `command:${p.command_id}`, ...leases);
      addTo(grantLeases, p.grant_id && `grant:${p.grant_id}`, ...leases);
      addTo(grantCommands, p.grant_id, p.command_id);
      if (p.kind === "grant.mint" && row.seq > r && inCone(leases)) {
        violations.push({ kind: "grant_after_revoke", authority_seq: row.seq, command_id: p.command_id });
      }
    }
  }
  const grantRow = has(db, "publish_grants") ? db.prepare("SELECT * FROM publish_grants WHERE command_id = ?") : null;
  if (grantRow) {
    for (const g of db.prepare("SELECT command_id, grant_id, publish_lease_id, writer_lease_id FROM publish_grants").all()) {
      addTo(grantLeases, `command:${g.command_id}`, g.publish_lease_id, g.writer_lease_id);
      addTo(grantLeases, g.grant_id && `grant:${g.grant_id}`, g.publish_lease_id, g.writer_lease_id);
    }
  }

  // Whether a staging fence at log position `at` is the one thing a turn's end
  // leaves allowed: R's revoke is that end, by the command its witnessed record
  // names; the fence names R only as a source, never as who asked; and nothing R
  // was minted under was revoked by then. A lease under R never qualifies: its
  // minter was. A stop after the turn's end changes no state, so only
  // lease_commands has it, which no checkpoint covers: it can take the
  // allowance away, and its absence is the desk's word.
  const parentOf = new Map(rows.filter((row) => row.type === "mint" || row.type === "hop").map((row) => [row.lease_id, row.parent_lease_id]));
  // The turn's end while it goes on (turn-end) or once it is over (turn-over).
  const turnEnd = `turn-end:${lease_id}`;
  const turnOver = `turn-over:${lease_id}`;
  const endedBy = JSON.parse(revoke.payload).command_id;
  const stoppedAt = has(db, "lease_commands")
    ? db.prepare("SELECT MIN(created_at) AS t FROM lease_commands WHERE lease_id = ? AND op = 'revoke' AND ok = 1 AND command_id NOT IN (?, ?)").get(lease_id, turnEnd, turnOver).t
    : null;
  const above = new Set();
  for (let id = parentOf.get(lease_id); id && !above.has(id); id = parentOf.get(id)) above.add(id);
  // Nothing else stopped R before `time`, and nothing R was minted under by `at`.
  const onlyTheTurn = (time, at) =>
    (stoppedAt === null || stoppedAt > time) && !rows.some((row) => row.type === "revoke" && row.seq <= at && above.has(row.lease_id));
  const turnRelease = (data, at) => {
    if (endedBy !== turnEnd && endedBy !== turnOver) return false;
    if (!(data.sources ?? []).includes(lease_id)) return false;
    if ([data.lease_id, data.asking].some((id) => id && cone.has(id))) return false;
    if ([...data.sources, ...(data.writers ?? [])].some((id) => id !== lease_id && cone.has(id))) return false;
    return onlyTheTurn(data.time, at);
  };
  // A confirmed mail sent after its turn was over (broker/checks.js
  // checkMailGrant): the broker's yes names R in `turn_over`, and R alone of
  // the cone. A lease under R never qualifies.
  const turnMail = (data, at, leases) =>
    endedBy === turnOver &&
    data.kind === "mail" &&
    (data.turn_over ?? []).includes(lease_id) &&
    leases.every((id) => !id || id === lease_id || !cone.has(id)) &&
    onlyTheTurn(data.time, at);
  const turnReleases = [];
  const turnMails = [];

  // Every check, in the order written. `n` is the event's place in the log,
  // which is what a checkpoint's size counts. The name is read from data,
  // which the witness backs, not from the events.event column.
  const runLeases = new Map();
  const approvalLeases = new Map();
  const answers = new Map();
  const answersOf = (command) => {
    if (!answers.has(command)) answers.set(command, { yes: null, unordered: false, refused: [] });
    return answers.get(command);
  };
  const count = { checked: 0, unstamped: 0, unordered: 0, unwitnessed: 0, unattributed: 0 };
  let n = 0;
  const events = db.prepare(
    "SELECT id, CASE WHEN json_valid(data) THEN json_extract(data, '$.event') END AS name, data FROM events ORDER BY id",
  );
  for (const ev of events.iterate()) {
    n += 1;
    if (ev.name === "axis.approval.recorded") {
      const a = JSON.parse(ev.data);
      addTo(approvalLeases, a.approval_id, a.lease_id);
    }
    if (!CHECKS.has(ev.name)) continue;
    const data = JSON.parse(ev.data);
    const at = Number.isInteger(data.authority?.seq) ? data.authority.seq : null;
    // Any check's stamp, in the cone or not: a log rewritten under it no
    // longer has the head the check was taken at.
    if (at !== null) {
      const logHead = at === 0 ? GENESIS_PREV : headAt.get(at);
      if (logHead !== data.authority.head) {
        out.problems.push(`event ${ev.id}: stamped at authority seq ${at} head ${data.authority.head}, the log has ${logHead ?? "no such seq"}`);
      }
    }
    if (ev.name === "axis.toolcall.intent") addTo(runLeases, data.command_id, data.lease_id);

    const ticket = ev.name === "axis.ticket.checked";
    // A file check names its grant, not the command: only a grant id of one command names it.
    const commands = data.command_id ? [data.command_id] : [...(grantCommands.get(data.grant_id) ?? [])];
    if (ticket && data.ok !== true) {
      if (at !== null) for (const c of commands) answersOf(c).refused.push(at);
      continue;
    }
    const leases = [data.lease_id];
    if (ticket) {
      leases.push(
        ...(Array.isArray(data.leases) ? data.leases : []),
        ...commands.flatMap((c) => [...(grantLeases.get(`command:${c}`) ?? []), ...(runLeases.get(c) ?? [])]),
        ...(data.grant_id ? grantLeases.get(`grant:${data.grant_id}`) ?? [] : []),
        ...(data.approval_id ? approvalLeases.get(data.approval_id) ?? [] : []),
      );
    } else if (ev.name === "axis.staging.fence") {
      leases.push(data.asking, ...(data.sources ?? []), ...(data.writers ?? []));
    }
    // Shown to come before the revoke by a cosigned checkpoint that has it and not the revoke.
    const witnessedBefore = before !== null && n <= before.body.logs.events.size;
    if (!leases.some(Boolean)) {
      if (at === null ? !witnessedBefore : at >= r) count.unattributed += 1;
      continue;
    }
    if (!inCone(leases)) continue;
    count.checked += 1;
    if (n > backedEvents) count.unwitnessed += 1;
    if (commands.length > 1) count.unattributed += 1;
    const command = commands.length === 1 ? commands[0] : null;
    if (at === null) {
      count.unstamped += 1;
      if (!witnessedBefore) {
        count.unordered += 1;
        if (command) answersOf(command).unordered = true;
        continue;
      }
    } else if (at >= r && ev.name === "axis.staging.fence" && turnRelease(data, at)) {
      turnReleases.push({ event_id: ev.id, authority_seq: at, staging_id: data.staging_id, generation: data.generation, digest: data.digest });
    } else if (at >= r && ticket && turnMail(data, at, leases)) {
      turnMails.push({ event_id: ev.id, authority_seq: at, grant_id: data.grant_id ?? null, check_id: data.check_id ?? null });
    } else if (at >= r) {
      violations.push({ kind: "admitted_after_revoke", event: ev.name, event_id: ev.id, command_id: command, authority_seq: at });
    }
    if (command) answersOf(command).yes = Math.max(answersOf(command).yes ?? 0, at ?? 0);
  }

  // Effects recorded after the revoke. A grant is also spent, and recorded, by
  // a push the destination turned down: that one landed nothing. Its outcome
  // is the grant row's, held to the digest in the log; anything else landed.
  const landed = (p) => {
    const row = grantRow?.get(p.command_id);
    if (!row || grantApplyDigest(row) !== p.apply_digest) return true;
    const status = parseApplyReceipt(row.apply_receipt)?.status;
    return status !== APPLY_STATUS.stale && status !== APPLY_STATUS.rejected;
  };
  const inFlight = [];
  const notLanded = [];
  for (const p of applies) {
    const a = answers.get(p.command_id) ?? { yes: null, unordered: false, refused: [] };
    const what = { command_id: p.command_id, effect_type: p.effect_type };
    // Order is by log position: refused at or after the revoke, recorded as applied after that.
    const refused_at = a.refused.find((at) => at >= r && at < p.seq);
    if (!landed(p)) notLanded.push({ kind: "grant.apply", ...what, recorded_at: p.seq });
    else if (refused_at !== undefined) violations.push({ kind: "applied_after_refusal", authority_seq: p.seq, refused_at, ...what });
    else if (a.yes !== null) inFlight.push({ kind: "grant.apply", ...what, checked_at: a.yes, recorded_at: p.seq });
    else if (!a.unordered) violations.push({ kind: "apply_without_check", authority_seq: p.seq, ...what });
  }

  show(
    "checks_attributed",
    count.unattributed === 0,
    `${count.unattributed} check(s) that said yes, not shown to come before the revoke, name no lease or more than one command`,
  );
  show(
    "checks_ordered",
    count.unordered === 0,
    `${count.unordered} check(s) in the cone carry no authority position, and no checkpoint from before the revoke has them`,
  );
  show("checks_witnessed", count.unwitnessed === 0, `${count.unwitnessed} check(s) in the cone are after the last witnessed checkpoint these rows match`);
  out.effects = { ...count, in_flight: inFlight, not_landed: notLanded, turn_releases: turnReleases, turn_mails: turnMails, violations };
  return judge(violations);
}
