// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { normalizeEgress, proposerView } from "../../../shared/catalog.js";
import { APPLY_STATUS, EFFECT_TYPE, canonicalDest } from "../../../shared/effect_grant.js";
import { applyMail, freezeMail } from "../../../shared/effect_mail.js";
import {
  MAIL_STATES,
  exclusiveRename,
  holdDigest,
  issueMailTicket,
  mailApplierApply,
  mailApplierCancel,
  mailApplierConfirm,
  mailSlotOnLease,
  mailSlotsFromCatalog,
  rescanAttempting,
  startFakeSmtp,
  startMailApplier,
} from "../../../shared/mail_applier.js";

function catalogFor(slots) {
  return {
    source: "test",
    rows: slots.map(([slot, from, to], i) => ({
      label: `Mail${i}`,
      description: "Send an approved notice.",
      envelope: "WriteCapable",
      authority_boundary: true,
      approval: "require_approval",
      egress: [{ audience: "mail", slot, from, to, scopes: ["mail.send"] }],
    })),
  };
}

const GRANT_A = "ab".repeat(32);
const GRANT_B = "cd".repeat(32);

test("catalog pins From and To; ticket index is the slot; To is not a grant field", () => {
  const row = normalizeEgress([
    { audience: "mail", slot: "ops-notice", from: "gas@amd.com", to: "alice@amd.com" },
  ])[0];
  assert.equal(row.to, "alice@amd.com");
  assert.equal(row.from, "gas@amd.com");
  assert.throws(() => normalizeEgress(["mail"]));
  assert.throws(() =>
    normalizeEgress([{ audience: "mail", slot: "ops-notice", from: "gas@amd.com", to: "alice@amd.com", smtp: "smtp://x" }]),
  );
  assert.throws(() =>
    normalizeEgress([{ audience: "mail", slot: "ops-notice", from: "gas@amd.com", to: ["a@amd.com", "b@amd.com"] }]),
  );
  const slots = mailSlotsFromCatalog(catalogFor([["ops-notice", "gas@amd.com", "alice@amd.com"]]));
  assert.equal(slots.get("ops-notice").to, "alice@amd.com");
  const mailEgress = [{ audience: "mail", slot: "ops-notice", from: "gas@amd.com", to: "alice@amd.com" }];
  assert.equal(mailSlotOnLease(mailEgress, "ops-notice"), true);
  assert.equal(mailSlotOnLease(mailEgress, "other-notice"), false);
  assert.equal(mailSlotOnLease([], "ops-notice"), false);
  assert.deepEqual(
    canonicalDest({ dest: { slot: "ops-notice" }, effect_type: EFFECT_TYPE.mailSend }),
    { slot: "ops-notice" },
  );
  assert.equal(
    canonicalDest({ dest: { slot: "ops-notice", to: "alice@amd.com" }, effect_type: EFFECT_TYPE.mailSend }),
    null,
  );
  assert.equal(canonicalDest({ dest: { to: "alice@amd.com" }, effect_type: EFFECT_TYPE.mailSend }), null);
  assert.equal(freezeMail({ subject: "pub", body: "ok" }).reason, "bad_dest");
  assert.equal(freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "ok", to: "eve@amd.com" }).reason, "to_not_allowed");
  assert.equal(freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "ok", smtp: "smtp://x" }).reason, "smtp_not_allowed");
  const frozen = freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "ok" });
  assert.equal(frozen.ok, true);
  assert.match(frozen.hash, /^sha256:/);
  assert.equal(JSON.parse(frozen.canonical).slot, "ops-notice");
  const src = readFileSync(new URL("../../../shared/mail_applier.js", import.meta.url), "utf8");
  assert.match(src, /rescanAttempting/);
  assert.match(src, /attempting/);
  assert.match(src, /O_EXCL/);
  assert.match(src, /exclusiveRename/);
  assert.match(src, /authenticates nobody/);
  assert.match(src, /does not check named_approver/);
  assert.match(src, /Send does not/);
  assert.match(src, /redeem a live ticket/);
  assert.match(src, /no renameSync/);
  assert.equal(/\brenameSync\s*\(/.test(src), false);
  const adapter = readFileSync(new URL("../../../shared/effect_mail.js", import.meta.url), "utf8");
  assert.equal(adapter.includes("mailApplierConfirm"), false);
  assert.equal(adapter.includes("/confirm"), false);
  assert.equal(adapter.includes("not_wired"), false);
  assert.equal(adapter.includes("executeMailGrant"), false);
  assert.equal(adapter.includes("consumeGrant"), false);
  assert.equal(adapter.includes("APPLY_STATUS"), false);
  assert.match(adapter, /status: out\.status/);
  assert.equal(adapter.includes('status: "held"'), false);
  const sinkSrc = readFileSync(new URL("../../../shared/sqlite_sink.js", import.meta.url), "utf8");
  assert.match(sinkSrc, /mailSlotOnLease/);
  const view = proposerView(catalogFor([["ops-notice", "gas@amd.com", "alice@amd.com"]]));
  assert.equal(JSON.stringify(view).includes("alice@amd.com"), false);
});

test("mail hop hold, confirm authority, cap To, cancel, O_EXCL replay", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-mail-"));
  const fake = await startFakeSmtp();
  const catalog = catalogFor([
    ["ops-notice", "gas@amd.com", "alice@amd.com"],
    ["other-notice", "gas@amd.com", "bob@amd.com"],
  ]);
  const applier = await startMailApplier({
    catalog,
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    const dest = { slot: "ops-notice" };
    const frozen = freezeMail({ dest, subject: "pub", body: "hello-mail" });
    assert.equal(frozen.ok, true);
    const held = await applyMail({
      dest,
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(held.ok, true);
    assert.equal(held.status, MAIL_STATES.held);
    assert.notEqual(held.status, APPLY_STATUS.applied);
    assert.equal(fake.messages.length, 0);
    const wantDigest = holdDigest({
      slot: "ops-notice",
      from: "gas@amd.com",
      to: "alice@amd.com",
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
    });
    assert.equal(held.digest, wantDigest);

    const replay = await applyMail({
      dest,
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(replay.status, MAIL_STATES.held);
    assert.equal(replay.digest, wantDigest);

    const conflict = await applyMail({
      dest,
      subject: "other",
      body: "hello-mail",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(conflict.reason, "conflict");

    const callerTo = await applyMail({
      dest,
      subject: "pub",
      body: "hello-mail",
      to: "eve@amd.com",
      grant_id: GRANT_B,
      ticketSock: applier.ticketSock,
    });
    assert.equal(callerTo.reason, "to_not_allowed");

    const wrong = await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT_A, digest: "00".repeat(32) });
    assert.equal(wrong.reason, "digest_mismatch");
    assert.equal(existsSync(join(applier.dirs.held, GRANT_A)), true);

    const confirmed = await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT_A, digest: wantDigest });
    assert.equal(confirmed.ok, true);
    assert.equal(confirmed.status, MAIL_STATES.confirmed);
    assert.equal(existsSync(join(applier.dirs.held, GRANT_A)), false);
    assert.equal(existsSync(join(applier.dirs.confirmed, GRANT_A)), true);

    const drained = await applier.drain();
    assert.equal(drained.length, 1);
    assert.equal(drained[0].status, MAIL_STATES.receipted);
    assert.equal(fake.messages.length, 1);
    assert.equal(fake.messages[0].to.join(","), "alice@amd.com");
    assert.equal(fake.messages[0].to.length, 1);
    assert.match(fake.messages[0].data, /hello-mail/);
    assert.equal(existsSync(join(applier.dirs.receipted, GRANT_A)), true);

    const replaySent = await applyMail({
      dest,
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(replaySent.ok, true);
    assert.equal(replaySent.status, MAIL_STATES.receipted);
    assert.notEqual(replaySent.status, MAIL_STATES.held);
    assert.notEqual(replaySent.status, APPLY_STATUS.applied);
    assert.equal(fake.messages.length, 1);

    const newlineDigest = await mailApplierConfirm(applier.ticketSock, {
      grant_id: GRANT_A,
      digest: "00".repeat(31) + "\n0",
    });
    assert.equal(newlineDigest.reason, "digest_mismatch");

    const tkt = await issueMailTicket(applier.ticketSock, "ops-notice");
    const cross = await mailApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      grant_id: GRANT_B,
      subject: "x",
      body: "y",
      slot: "other-notice",
    });
    assert.equal(cross.reason, "unknown_slot");

    const heldB = await applyMail({
      dest: { slot: "other-notice" },
      subject: "n",
      body: "b",
      grant_id: GRANT_B,
      ticketSock: applier.ticketSock,
    });
    const cancel = await mailApplierCancel(applier.ticketSock, { grant_id: GRANT_B, digest: heldB.digest });
    assert.equal(cancel.status, MAIL_STATES.canceled);
    const replayCancel = await applyMail({
      dest: { slot: "other-notice" },
      subject: "n",
      body: "b",
      grant_id: GRANT_B,
      ticketSock: applier.ticketSock,
    });
    assert.equal(replayCancel.ok, true);
    assert.equal(replayCancel.status, MAIL_STATES.canceled);
    assert.notEqual(replayCancel.status, MAIL_STATES.held);
    const afterCancel = await applier.drain();
    assert.equal(afterCancel.length, 0);
    assert.equal(fake.messages.length, 1);

    const GRANT_R = "ef".repeat(32);
    const raceHold = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "race",
      body: "cancel-vs-drain",
      grant_id: GRANT_R,
      ticketSock: applier.ticketSock,
    });
    await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT_R, digest: raceHold.digest });
    const beforeRace = fake.messages.length;
    const raced = await Promise.all([
      mailApplierCancel(applier.ticketSock, { grant_id: GRANT_R, digest: raceHold.digest }),
      applier.drain(),
    ]);
    const cancelOut = raced[0];
    const drainOut = raced[1];
    const sent = fake.messages.length - beforeRace;
    if (cancelOut.status === MAIL_STATES.canceled) {
      assert.equal(sent, 0);
    } else {
      assert.equal(["attempting", "receipted", "quarantined", "busy"].includes(cancelOut.reason || cancelOut.status), true);
      assert.equal(drainOut.length, 1);
    }

    const log = readFileSync(join(applier.holdRoot, "log"), "utf8");
    assert.equal(log.includes("eve@amd.com"), false);
    for (const line of log.split("\n").filter(Boolean)) {
      const leaf = JSON.parse(line);
      if (leaf.to) assert.equal(["alice@amd.com", "bob@amd.com"].includes(leaf.to), true);
      if (leaf.digest) assert.match(leaf.digest, /^[a-f0-9]{64}$/);
      if (leaf.grant_id) assert.match(leaf.grant_id, /^[a-f0-9]{64}$/);
    }
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("attempting is quarantined on rescan and never resent", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-mail-q-"));
  const holdRoot = join(dir, "hold");
  const fake1 = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@amd.com", "alice@amd.com"]]);
  const first = await startMailApplier({
    catalog,
    smtp: { host: fake1.host, port: fake1.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "in-flight",
      grant_id: GRANT_A,
      ticketSock: first.ticketSock,
    });
    assert.equal(held.ok, true);
    await mailApplierConfirm(first.ticketSock, { grant_id: GRANT_A, digest: held.digest });
    exclusiveRename(join(first.dirs.confirmed, GRANT_A), join(first.dirs.attempting, GRANT_A));
  } finally {
    await first.close();
    await fake1.close();
  }
  const fake2 = await startFakeSmtp();
  const second = await startMailApplier({
    catalog,
    smtp: { host: fake2.host, port: fake2.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
  });
  try {
    assert.equal(existsSync(join(second.dirs.attempting, GRANT_A)), false);
    assert.equal(existsSync(join(second.dirs.quarantined, GRANT_A)), true);
    const drained = await second.drain();
    assert.equal(drained.length, 0);
    assert.equal(fake2.messages.length, 0);
    const again = rescanAttempting({ dirs: second.dirs, holdRoot });
    assert.equal(again.length, 0);
  } finally {
    await second.close();
    await fake2.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("fake SMTP hang after the dot is timeout_indeterminate; 5xx quarantines", async () => {
  const dir = await mkdtemp(join(tmpdir(), "fx-mail-smtp-"));
  const hang = await startFakeSmtp({ hangAfterDot: true });
  const catalog = catalogFor([["ops-notice", "gas@amd.com", "alice@amd.com"]]);
  const hanging = await startMailApplier({
    catalog,
    smtp: { host: hang.host, port: hang.port },
    holdMs: 0,
    holdRoot: join(dir, "hang"),
    sendTimeoutMs: 200,
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "hang-me",
      grant_id: GRANT_A,
      ticketSock: hanging.ticketSock,
    });
    await mailApplierConfirm(hanging.ticketSock, { grant_id: GRANT_A, digest: held.digest });
    const out = await hanging.drain();
    assert.equal(out[0].reason, "timeout_indeterminate");
    assert.equal(out[0].status, MAIL_STATES.quarantined);
    assert.equal(existsSync(join(hanging.dirs.receipted, GRANT_A)), false);
    const again = await hanging.drain();
    assert.equal(again.length, 0);
  } finally {
    await hanging.close();
    await hang.close();
  }

  const reject = await startFakeSmtp({ dataCode: 550 });
  const rejecting = await startMailApplier({
    catalog,
    smtp: { host: reject.host, port: reject.port },
    holdMs: 0,
    holdRoot: join(dir, "rej"),
    sendTimeoutMs: 1000,
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "nope",
      grant_id: GRANT_B,
      ticketSock: rejecting.ticketSock,
    });
    await mailApplierConfirm(rejecting.ticketSock, { grant_id: GRANT_B, digest: held.digest });
    const out = await rejecting.drain();
    assert.equal(out[0].reason, "smtp_rejected");
    assert.equal(out[0].status, MAIL_STATES.quarantined);
    assert.equal(existsSync(join(rejecting.dirs.receipted, GRANT_B)), false);
  } finally {
    await rejecting.close();
    await reject.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("exclusiveRename refuses to overwrite; no renameSync fallback", () => {
  const dir = join(tmpdir(), `mail-excl-${process.pid}`);
  mkdirSync(dir, { recursive: true });
  const a = join(dir, "a");
  const b = join(dir, "b");
  writeFileSync(a, "one");
  writeFileSync(b, "two");
  assert.throws(() => exclusiveRename(a, b));
  assert.equal(readFileSync(b, "utf8"), "two");
});
