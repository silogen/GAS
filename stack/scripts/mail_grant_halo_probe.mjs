#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Halo: mail.send hop. Catalog pins From/To. Ticket is a slot index.
// apply reserves a hold; confirm is a second channel; send does not need
// a live ticket. Fake SMTP proves grant+hold+cap-To, not credential isolation.

import { existsSync, readFileSync } from "node:fs";
import { mkdir, rm } from "node:fs/promises";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteEventSink } from "../gateway/tool_plane/sqlite_events.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { ENVELOPE } from "../shared/envelope_policy.js";
import { EFFECT_TYPE } from "../shared/effect_grant.js";
import { applyMail, freezeMail } from "../shared/effect_mail.js";
import {
  exclusiveRename,
  issueMailTicket,
  mailApplierApply,
  mailApplierConfirm,
  startFakeSmtp,
  startMailApplier,
} from "../shared/mail_applier.js";

const STACK = resolve(fileURLToPath(new URL("..", import.meta.url)));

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
      description: "Named ops-notice on the operator recipient.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [mailEgress("ops-notice", "gas@amd.com", "alice@amd.com")],
    },
    {
      label: "MailOther",
      description: "Second operator recipient.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [mailEgress("other-notice", "gas@amd.com", "bob@amd.com")],
    },
  ],
};

const fake = await startFakeSmtp();
const holdRoot = join(isolate, "hold");
const applier = await startMailApplier({
  catalog,
  smtp: { host: fake.host, port: fake.port },
  holdMs: 0,
  holdRoot,
  autoDrain: false,
});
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
const callerTo = freezeMail({ dest, subject: "halo", body: "halo-mail-hop", to: "eve@amd.com" });
if (callerTo.reason !== "to_not_allowed") fail(`caller to ${callerTo.reason}`);
const smtpFreeze = freezeMail({ dest, subject: "halo", body: "halo-mail-hop", smtp: "smtp://x" });
if (smtpFreeze.reason !== "smtp_not_allowed") fail(`smtp freeze ${smtpFreeze.reason}`);

const minted = sink.recordPublishGrant({
  command_id: "C-mail",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest,
  approval: "approved",
  named_approver: "alice@amd.com",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: "0".repeat(40),
  effect_type: EFFECT_TYPE.mailSend,
});
if (!minted.ok) fail(`grant ${minted.reason}`);
if (JSON.stringify(minted.grant.dest).includes("alice@amd.com")) fail("grant dest leaked To");
if (JSON.stringify(minted.grant.dest).includes("smtp")) fail("grant dest leaked smtp");
const wrongSlot = sink.recordPublishGrant({
  command_id: "C-mail-slot",
  publish_lease_id: "L-PUB",
  writer_lease_id: "L-TEST",
  dest: { slot: "other-notice" },
  approval: "approved",
  named_approver: "alice@amd.com",
  manifest: frozen.manifest,
  effect_id: frozen.hash,
  precondition: "0".repeat(40),
  effect_type: EFFECT_TYPE.mailSend,
});
if (wrongSlot.ok) fail("mint unchecked slot");

const grant_id = minted.grant.grant_id;
const held = await applyMail({
  dest,
  subject: "halo",
  body: "halo-mail-hop",
  grant_id,
  ticketSock: applier.ticketSock,
});
if (!held.ok || held.status !== "held") fail(`hold ${held.reason}`);
if (held.status === "applied") fail("hold stamped applied");
if (sink.publishGrant("C-mail")?.consumed_at) fail("hold consumed grant");
if (fake.messages.length !== 0) fail("apply sent");

const rooted = await applyMail({
  dest,
  subject: "halo",
  body: "halo-mail-hop",
  to: "eve@amd.com",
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

const confirmed = await mailApplierConfirm(applier.ticketSock, { grant_id, digest: held.digest });
if (!confirmed.ok || confirmed.status !== "confirmed") fail(`confirm ${confirmed.reason}`);

const drained = await applier.drain();
if (!drained[0]?.ok || drained[0].status !== "receipted") fail(`send ${drained[0]?.reason}`);
if (fake.messages.length !== 1) fail("cap To: extra send");
if (fake.messages[0].to.join(",") !== "alice@amd.com") fail("recipient");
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
const badDigest = await mailApplierConfirm(applier.ticketSock, { grant_id, digest: "00".repeat(31) + "\n0" });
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
await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT_Q, digest: inflight.digest });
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

await second.close();
await fake2.close();

console.log("PASS mail hop");
console.log(`HOLD ${holdRoot}`);
console.log(`GRANT ${grant_id}`);
