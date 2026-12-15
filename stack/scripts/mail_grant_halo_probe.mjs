#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: mail.send hop. Catalog pins From/To. Ticket is a slot index.
// apply reserves a hold; confirm is a second channel; send does not need
// a live ticket. Fake SMTP proves grant+hold+cap-To, not credential isolation.

import { execFileSync } from "node:child_process";
import { chmodSync, existsSync, linkSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE } from "../shared/envelope_policy.js";
import { APPLY_STATUS, EFFECT_TYPE, MAIL_APPLY_STATUS } from "../shared/effect_grant.js";
import { applyMail, executeMailGrant, freezeMail } from "../shared/effect_mail.js";
import {
  exclusiveRename,
  issueMailTicket,
  mailApplierApply,
  mailApplierConfirm,
  startFakeSmtp,
  startMailApplier,
} from "../shared/mail_applier.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));

if (typeof process.getuid === "function") {
  process.env.CONFIRM_PEER_UID ||= String(process.getuid());
} else {
  process.env.CONFIRM_PEER_UID ||= "0";
}

function fail(msg) {
  console.error(`FAIL ${msg}`);
  process.exit(1);
}

const isolate = resolve(process.env.MAIL_HALO_ISOLATE || join(STACK, "artifacts", "mail-hop-halo"));
await rm(isolate, { recursive: true, force: true });
await mkdir(isolate, { recursive: true });

function mailEgress(slot, from, to) {
  return { audience: "mail", slot, from, to, scopes: ["mail.send"] };
}

const catalog = {
  source: "halo-mail-hop",
  note: "Operator-pinned From/To. Jev never sees egress.",
  rows: [
    {
      label: "MailPublish",
      role_id: 0,
      description: "Named ops-notice on the operator recipient.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [mailEgress("ops-notice", "gas@example.com", "alice@example.com")],
    },
    {
      label: "MailOther",
      role_id: 1,
      description: "Second operator recipient.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [mailEgress("other-notice", "gas@example.com", "bob@example.com")],
    },
  ],
};

try {
  await startMailApplier({ catalog });
  fail("auto smtp");
} catch (e) {
  if (!String(e?.message || e).includes("no_smtp")) fail(`no_smtp ${e}`);
}

const fake = await startFakeSmtp();
try {
  await startMailApplier({ catalog, smtp: { host: fake.host, port: fake.port } });
  fail("auto holdRoot");
} catch (e) {
  if (!String(e?.message || e).includes("no_hold_root")) fail(`no_hold_root ${e}`);
}
const holdRoot = join(isolate, "hold");
const savedPin = process.env.CONFIRM_PEER_UID;
delete process.env.CONFIRM_PEER_UID;
try {
  await startMailApplier({
    catalog,
    smtp: { host: fake.host, port: fake.port },
    holdRoot,
  });
  fail("auto confirm pin");
} catch (e) {
  if (!String(e?.message || e).includes("no_confirm_peer_uid")) fail(`no_confirm_peer_uid ${e}`);
} finally {
  if (savedPin != null) process.env.CONFIRM_PEER_UID = savedPin;
}
const applier = await startMailApplier({
  catalog,
  smtp: { host: fake.host, port: fake.port },
  holdMs: 0,
  holdRoot,
  autoDrain: false,
});
if (process.platform === "linux") {
  try {
    await startMailApplier({
      catalog,
      smtp: { host: fake.host, port: fake.port },
      holdMs: 0,
      holdRoot,
      autoDrain: false,
    });
    fail("second start");
  } catch (e) {
    if (!String(e?.message || e).includes("hold_root_in_use")) fail(`hold_root_in_use ${e}`);
  }
}
if (process.platform === "linux") {
  if (applier.ticketSock !== join(holdRoot, "applier.sock")) fail("socket not in run dir");
  if (applier.confirmSock !== join(holdRoot, "confirm.sock")) fail("confirm sock not in run dir");
  if ((statSync(holdRoot).mode & 0o777) !== 0o700) fail("run dir mode");
}
const sink = new SqliteEventSink({ dbPath: join(isolate, "audit.db") });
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
  egress: catalog.rows[0].egress,
});

const dest = { slot: "ops-notice" };
const frozen = freezeMail({ dest, subject: "halo", body: "halo-mail-hop" });
if (!frozen.ok) fail("freeze");
const noSlot = freezeMail({ subject: "halo", body: "halo-mail-hop" });
if (noSlot.reason !== "bad_dest") fail(`freeze without slot ${noSlot.reason}`);
const callerTo = freezeMail({ dest, subject: "halo", body: "halo-mail-hop", to: "eve@example.com" });
if (callerTo.reason !== "to_not_allowed") fail(`caller to ${callerTo.reason}`);
const smtpFreeze = freezeMail({ dest, subject: "halo", body: "halo-mail-hop", smtp: "smtp://x" });
if (smtpFreeze.reason !== "smtp_not_allowed") fail(`smtp freeze ${smtpFreeze.reason}`);
const headerSub = freezeMail({ dest, subject: "halo\r\nBcc: eve@example.com", body: "halo-mail-hop" });
if (headerSub.reason !== "usage") fail(`subject header ${headerSub.reason}`);

const minted = sink.recordPublishGrant({
  command_id: "C-mail",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest,
  approval: "approved",
  named_approver: "alice@example.com",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: "0".repeat(40),
  effect_type: EFFECT_TYPE.mailSend,
});
if (!minted.ok) fail(`grant ${minted.reason}`);
if (JSON.stringify(minted.grant.dest).includes("alice@example.com")) fail("grant dest leaked To");
if (JSON.stringify(minted.grant.dest).includes("smtp")) fail("grant dest leaked smtp");
const wrongSlot = sink.recordPublishGrant({
  command_id: "C-mail-slot",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest: { slot: "other-notice" },
  approval: "approved",
  named_approver: "alice@example.com",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: "0".repeat(40),
  effect_type: EFFECT_TYPE.mailSend,
});
if (wrongSlot.ok) fail("mint unchecked slot");

const grant_id = minted.grant.grant_id;
const held = await executeMailGrant({
  grant: minted.grant,
  subject: "halo",
  body: "halo-mail-hop",
  ticketSock: applier.ticketSock,
  consumeGrant: (id, receipt) => sink.consumePublishGrant(id, receipt),
});
if (!held.ok || held.status !== MAIL_APPLY_STATUS.held) fail(`hold ${held.reason}`);
if (held.status === APPLY_STATUS.applied) fail("hold stamped applied");
const spent = sink.publishGrant("C-mail");
if (!spent?.consumed_at) fail("hold did not consume");
if (spent.apply_receipt?.status !== MAIL_APPLY_STATUS.held) fail(`receipt ${spent.apply_receipt?.status}`);
if (spent.apply_receipt?.status === APPLY_STATUS.applied) fail("receipt applied");
if (fake.messages.length !== 0) fail("apply sent");
const noConsume = () => {
  throw new Error("should not consume");
};
const swapped = await executeMailGrant({
  grant: sink.publishGrant("C-mail"),
  subject: "halo",
  body: "attacker",
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (swapped.reason !== "hash_mismatch") fail(`hash-before-replay ${swapped.reason}`);
const skipped = await executeMailGrant({
  grant: {
    ...minted.grant,
    command_id: "C-skip",
    grant_id: "99".repeat(32),
    consumed_at: null,
    apply_receipt: null,
  },
  subject: "halo",
  body: "halo-mail-hop",
  ticketSock: applier.ticketSock,
});
if (skipped.reason !== "grant_mismatch") fail(`missing consumeGrant ${skipped.reason}`);
if (existsSync(join(applier.dirs.held, "99".repeat(32)))) fail("held without consumeGrant");
const replayGrant = await executeMailGrant({
  grant: sink.publishGrant("C-mail"),
  subject: "halo",
  body: "halo-mail-hop",
  ticketSock: applier.ticketSock,
  consumeGrant: noConsume,
});
if (!replayGrant.ok || replayGrant.reason !== "replay") fail(`execute replay ${replayGrant.reason}`);
if (replayGrant.status !== MAIL_APPLY_STATUS.held) fail("execute replay status");

const noGid = await applyMail({
  dest,
  subject: "halo",
  body: "halo-mail-hop",
  ticketSock: applier.ticketSock,
});
if (noGid.reason !== "invalid_grant") fail(`grant_id required ${noGid.reason}`);
const rooted = await applyMail({
  dest,
  subject: "halo",
  body: "halo-mail-hop",
  to: "eve@example.com",
  grant_id: "11".repeat(32),
  ticketSock: applier.ticketSock,
});
if (rooted.reason !== "to_not_allowed") fail(`apply to ${rooted.reason}`);

const tkt = await issueMailTicket(applier.ticketSock, "ops-notice");
const smtpBody = await mailApplierApply(applier.ticketSock, {
  ticket: tkt.ticket,
  grant_id: "22".repeat(32),
  subject: "x",
  body: "y",
  smtp: "smtp://127.0.0.1:25",
});
if (smtpBody.reason !== "smtp_not_allowed") fail(`body smtp ${smtpBody.reason}`);
const extra = await mailApplierApply(applier.ticketSock, {
  ticket: tkt.ticket,
  grant_id: "22".repeat(32),
  subject: "x",
  body: "y",
  extra: true,
});
if (extra.reason !== "dest_root_not_allowed") fail(`extra key ${extra.reason}`);

const GRANT_LATE = "55".repeat(32);
const lateHold = await applyMail({
  dest,
  subject: "late",
  body: "late",
  grant_id: GRANT_LATE,
  valid_until: 1,
  ticketSock: applier.ticketSock,
});
if (!lateHold.ok) fail("late hold");
const late = await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_LATE, digest: lateHold.digest });
if (late.reason !== "grant_expired") fail(`late confirm ${late.reason}`);
if (!existsSync(join(applier.dirs.held, GRANT_LATE))) fail("late hold swept");

if (process.platform === "linux") {
  const GRANT_F = "44".repeat(32);
  execFileSync("mkfifo", [join(applier.dirs.held, GRANT_F)]);
  const fifo = await Promise.race([
    applyMail({
      dest,
      subject: "fifo",
      body: "fifo",
      grant_id: GRANT_F,
      ticketSock: applier.ticketSock,
    }),
    new Promise((resolve) => setTimeout(() => resolve({ reason: "hung" }), 1500)),
  ]);
  if (fifo.reason !== "not_a_file") fail(`fifo ${fifo.reason}`);
}

const confirmed = await mailApplierConfirm(applier.confirmSock, { grant_id, digest: held.digest });
if (!confirmed.ok || confirmed.status !== "confirmed") fail(`confirm ${confirmed.reason}`);

const drained = await applier.drain();
if (!drained[0]?.ok || drained[0].status !== "receipted") fail(`send ${drained[0]?.reason}`);
if (fake.messages.length !== 1) fail("cap To: extra send");
if (fake.messages[0].to.join(",") !== "alice@example.com") fail("recipient");
if (fake.messages[0].to.length !== 1) fail("extra recipient");
const replaySent = await applyMail({
  dest,
  subject: "halo",
  body: "halo-mail-hop",
  grant_id,
  ticketSock: applier.ticketSock,
});
if (!replaySent.ok || replaySent.status !== "receipted") fail(`replay ${replaySent.status}`);
if (replaySent.status === "held") fail("relabeled held");
if (replaySent.status === "applied") fail("replay applied");
if (fake.messages.length !== 1) fail("replay resent");
const afterSend = sink.publishGrant("C-mail");
if (afterSend.apply_receipt?.status !== MAIL_APPLY_STATUS.held) fail("drain relabeled receipt");
if (afterSend.apply_receipt?.status === APPLY_STATUS.applied) fail("drain stamped applied");
const badDigest = await mailApplierConfirm(applier.confirmSock, { grant_id, digest: "00".repeat(31) + "\n0" });
if (badDigest.reason !== "digest_mismatch") fail(`newline digest ${badDigest.reason}`);

const GRANT_Q = "33".repeat(32);
const inflight = await applyMail({
  dest,
  subject: "q",
  body: "in-flight",
  grant_id: GRANT_Q,
  ticketSock: applier.ticketSock,
});
if (!inflight.ok) fail("inflight hold");
await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_Q, digest: inflight.digest });
exclusiveRename(join(applier.dirs.confirmed, GRANT_Q), join(applier.dirs.attempting, GRANT_Q));
await applier.close();
await fake.close();

const fake2 = await startFakeSmtp();
const second = await startMailApplier({
  catalog,
  smtp: { host: fake2.host, port: fake2.port },
  holdMs: 0,
  holdRoot,
  autoDrain: false,
});
if (existsSync(join(second.dirs.attempting, GRANT_Q))) fail("attempting survived rescan");
if (!existsSync(join(second.dirs.quarantined, GRANT_Q))) fail("not quarantined");
const again = await second.drain();
if (again.length !== 0) fail("rescan resent");
if (fake2.messages.length !== 0) fail("quarantine send");

const log = readFileSync(join(holdRoot, "log"), "utf8");
if (!log.includes("held") || !log.includes("confirmed") || !log.includes("receipted")) fail("journal");
if (!log.includes("rescan_attempting")) fail("rescan journal");
if (!log.includes(applier.catalog_id) && !log.includes(second.catalog_id)) fail("catalog_id");
const leaves = log.split("\n").filter(Boolean).map((line) => JSON.parse(line));
const confirmedLeaf = leaves.find((leaf) => leaf.kind === "confirmed" && leaf.grant_id === grant_id);
if (!confirmedLeaf) fail("confirm journal");
if (typeof confirmedLeaf.at !== "number" || typeof confirmedLeaf.until !== "number") fail("confirm at/until");
if (process.platform === "linux") {
  if (confirmedLeaf.peer_uid !== process.getuid()) fail(`confirm peer_uid ${confirmedLeaf.peer_uid}`);
  if (!Number.isInteger(confirmedLeaf.peer_pid)) fail("confirm peer_pid");
}
if (!leaves.some((leaf) => leaf.kind === "terminator_armed")) fail("terminator journal");

await second.close();
await fake2.close();

if (process.platform === "linux") {
  const repairRoot = join(isolate, "repair");
  await mkdir(repairRoot, { recursive: true });
  const fake3 = await startFakeSmtp();
  const GRANT_R = "66".repeat(32);
  const firstR = await startMailApplier({
    catalog,
    smtp: { host: fake3.host, port: fake3.port },
    holdMs: 0,
    holdRoot: repairRoot,
    autoDrain: false,
  });
  const heldR = await applyMail({
    dest,
    subject: "repair",
    body: "two-names",
    grant_id: GRANT_R,
    ticketSock: firstR.ticketSock,
  });
  if (!heldR.ok) fail(`repair hold ${heldR.reason}`);
  await firstR.close();
  linkSync(join(repairRoot, "held", GRANT_R), join(repairRoot, "confirmed", GRANT_R));
  const secondR = await startMailApplier({
    catalog,
    smtp: { host: fake3.host, port: fake3.port },
    holdMs: 0,
    holdRoot: repairRoot,
    autoDrain: false,
  });
  if (existsSync(join(repairRoot, "held", GRANT_R))) fail("two names not repaired");
  const sentR = await secondR.drain();
  if (sentR[0]?.status !== "receipted") fail(`repair send ${sentR[0]?.reason}`);
  if (fake3.messages.length !== 1) fail("repair extra send");
  const logR = readFileSync(join(repairRoot, "log"), "utf8");
  if (!logR.includes('"kind":"repair_intent"')) fail("repair intent");
  if (!logR.includes('"kind":"repaired"')) fail("repair journal");
  if (logR.indexOf('"kind":"repair_intent"') > logR.indexOf('"kind":"repaired"')) fail("repair journal order");
  if (!logR.includes('"kind":"terminator_armed"')) fail("repair terminator");

  const GRANT_U = "77".repeat(32);
  const firstU = await startMailApplier({
    catalog,
    smtp: { host: fake3.host, port: fake3.port },
    holdMs: 0,
    holdRoot: join(isolate, "unordered"),
    autoDrain: false,
  });
  const heldU = await applyMail({
    dest,
    subject: "unordered",
    body: "two-names",
    grant_id: GRANT_U,
    ticketSock: firstU.ticketSock,
  });
  if (!heldU.ok) fail(`unordered hold ${heldU.reason}`);
  await firstU.close();
  const unorderedRoot = join(isolate, "unordered");
  linkSync(join(unorderedRoot, "held", GRANT_U), join(unorderedRoot, "receipted", GRANT_U));
  const secondU = await startMailApplier({
    catalog,
    smtp: { host: fake3.host, port: fake3.port },
    holdMs: 0,
    holdRoot: unorderedRoot,
    autoDrain: false,
  });
  if (existsSync(join(unorderedRoot, "held", GRANT_U))) fail("unordered held remained");
  if (!existsSync(join(unorderedRoot, "quarantined", GRANT_U))) fail("unordered not quarantined");
  if ((await secondU.drain()).length !== 0) fail("unordered resent");
  if (fake3.messages.length !== 1) fail("unordered extra send");
  const logU = readFileSync(join(unorderedRoot, "log"), "utf8");
  if (!logU.includes("two_names_unordered")) fail("unordered journal");
  await secondU.close();
  await secondR.close();
  await fake3.close();

  const linked = join(isolate, "linked");
  await mkdir(linked, { recursive: true, mode: 0o700 });
  chmodSync(linked, 0o700);
  writeFileSync(join(isolate, "victim"), "keep\n");
  symlinkSync(join(isolate, "victim"), join(linked, "registry"));
  const fake4 = await startFakeSmtp();
  try {
    await startMailApplier({
      catalog,
      smtp: { host: fake4.host, port: fake4.port },
      holdRoot: linked,
      autoDrain: false,
    });
    fail("registry follow");
  } catch {
    /* ELOOP — registry was a symlink */
  }
  if (readFileSync(join(isolate, "victim"), "utf8") !== "keep\n") fail("registry overwrote victim");
  await fake4.close();
}

console.log("PASS mail hop");
console.log(`HOLD ${holdRoot}`);
console.log(`GRANT ${grant_id}`);
