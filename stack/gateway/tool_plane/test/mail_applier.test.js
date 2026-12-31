// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs, { chmodSync, existsSync, linkSync, mkdirSync, readFileSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { egressDestDigest, normalizeEgress, proposerView } from "../../../shared/catalog.js";
import {
  APPLY_STATUS,
  EFFECT_TYPE,
  MAIL_APPLY_STATUS,
  canonicalDest,
  isMailApplyStatus,
  stampApplyReceipt,
} from "../../../shared/effect_grant.js";
import { applyMail, executeMailGrant, freezeMail } from "../../../shared/effect_mail.js";
import {
  MAIL_STATES,
  exclusiveRename,
  holdDigest,
  issueMailTicket,
  mailApplierApply,
  mailApplierCancel,
  mailApplierConfirm,
  mailEffectId,
  mailSlotOnLease,
  mailSlotsFromCatalog,
  rescanAttempting,
  startFakeSmtp,
  startMailApplier,
} from "../../../shared/mail_applier.js";

if (typeof process.getuid === "function") {
  process.env.CONFIRM_PEER_UID ??= String(process.getuid());
} else {
  process.env.CONFIRM_PEER_UID ??= "0";
}

// The applier's sockets live in the hold root, and a unix socket path holds
// 107 bytes, which a deep checkout overruns. /var/tmp is short and on disk
// (the applier refuses a tmpfs hold root).
const HOLD_BASE =
  process.platform === "linux"
    ? join("/var/tmp", `gas-mail-test-${process.getuid()}`)
    : join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "artifacts", "mail-test");

async function mailHoldDir(prefix) {
  mkdirSync(HOLD_BASE, { recursive: true });
  return mkdtemp(join(HOLD_BASE, prefix));
}

function catalogFor(slots) {
  return {
    source: "test",
    rows: slots.map(([slot, from, to], i) => ({
      label: `Mail${i}`,
      role_id: i,
      description: "Send an approved notice.",
      envelope: "WriteCapable",
      project: "local",
      approval: "require_approval",
      egress: [{ audience: "mail", slot, from, to, scopes: ["mail.send"] }],
    })),
  };
}

const GRANT_A = "ab".repeat(32);
const GRANT_B = "cd".repeat(32);
const linux = process.platform === "linux";

test("catalog pins From and To; ticket index is the slot; To is not a grant field", () => {
  const row = normalizeEgress([
    { audience: "mail", slot: "ops-notice", from: "gas@example.com", to: "alice@example.com" },
  ])[0];
  assert.equal(row.to, "alice@example.com");
  assert.equal(row.from, "gas@example.com");
  assert.throws(() => normalizeEgress(["mail"]));
  assert.throws(() =>
    normalizeEgress([{ audience: "mail", slot: "ops-notice", from: "gas@example.com", to: "alice@example.com", smtp: "smtp://x" }]),
  );
  assert.throws(() =>
    normalizeEgress([{ audience: "mail", slot: "ops-notice", from: "gas@example.com", to: ["a@example.com", "b@example.com"] }]),
  );
  assert.throws(() =>
    normalizeEgress([
      { audience: "mail", slot: "ops-notice", from: "gas@example.com", to: "alice@example.com\r\nBcc: eve@example.com" },
    ]),
  );
  const slots = mailSlotsFromCatalog(catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]));
  assert.equal(slots.get("ops-notice").to, "alice@example.com");
  const mailEgress = [{ audience: "mail", slot: "ops-notice", from: "gas@example.com", to: "alice@example.com" }];
  assert.equal(mailSlotOnLease(mailEgress, "ops-notice"), true);
  assert.equal(mailSlotOnLease(mailEgress, "other-notice"), false);
  assert.equal(mailSlotOnLease([], "ops-notice"), false);
  assert.deepEqual(
    canonicalDest({ dest: { slot: "ops-notice" }, effect_type: EFFECT_TYPE.mailSend }),
    { slot: "ops-notice" },
  );
  assert.equal(
    canonicalDest({ dest: { slot: "ops-notice", to: "alice@example.com" }, effect_type: EFFECT_TYPE.mailSend }),
    null,
  );
  assert.equal(canonicalDest({ dest: { to: "alice@example.com" }, effect_type: EFFECT_TYPE.mailSend }), null);
  assert.equal(freezeMail({ subject: "pub", body: "ok" }).reason, "bad_dest");
  assert.equal(freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "ok", to: "eve@example.com" }).reason, "to_not_allowed");
  assert.equal(freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "ok", smtp: "smtp://x" }).reason, "smtp_not_allowed");
  assert.equal(freezeMail({ dest: { slot: "ops-notice" }, subject: "pub\r\nBcc: eve@example.com", body: "ok" }).reason, "usage");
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
  assert.equal(adapter.includes(".update(frozen.hash)"), false);
  assert.match(adapter, /executeMailGrant/);
  assert.match(adapter, /consumeGrant/);
  assert.match(adapter, /isMailApplyStatus/);
  assert.match(adapter, /invalid_grant/);
  assert.equal(adapter.includes('status: "held"'), false);
  assert.equal(isMailApplyStatus(APPLY_STATUS.applied), false);
  assert.equal(isMailApplyStatus(MAIL_APPLY_STATUS.held), true);
  assert.equal(stampApplyReceipt(MAIL_APPLY_STATUS.held).status, MAIL_APPLY_STATUS.held);
  assert.equal(stampApplyReceipt(APPLY_STATUS.applied).status, APPLY_STATUS.applied);
  const sinkSrc = readFileSync(new URL("../../../shared/sqlite_sink.js", import.meta.url), "utf8");
  assert.match(sinkSrc, /slotOnLease\([\s\S]*?"mail"/);
  assert.match(src, /terminator_armed/);
  assert.match(src, /valid_until/);
  assert.match(src, /no_hold_root/);
  assert.match(src, /smtp_indeterminate/);
  assert.match(src, /not_sent/);
  assert.match(src, /CONFIRM_PEER_UID/);
  assert.match(src, /SO_PEERCRED/);
  assert.match(src, /hold_root_in_use/);
  assert.match(src, /peer_uid/);
  assert.match(src, /hold_root_not_private/);
  assert.match(src, /repairTwoNames/);
  assert.match(src, /repair_intent/);
  assert.match(src, /two_names_unordered/);
  assert.match(src, /mode & 0o077/);
  assert.match(src, /geteuid/);
  assert.match(src, /O_DIRECTORY/);
  assert.ok(src.indexOf("await listen(confirmServer") < src.indexOf("repairTwoNames(ctx);"));
  assert.equal(src.includes("writeHoldReplace"), false);
  const serverSrc = readFileSync(new URL("../../../scripts/mail_applier_server.mjs", import.meta.url), "utf8");
  assert.match(serverSrc, /MAIL_APPLIER_HOLD_ROOT/);
  assert.match(serverSrc, /CONFIRM_PEER_UID/);
  assert.equal(existsSync(fileURLToPath(new URL("../../../shared/peercred.c", import.meta.url))), true);
  const view = proposerView(catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]));
  assert.equal(JSON.stringify(view).includes("alice@example.com"), false);
});

test("mail hop hold, confirm authority, cap To, cancel, O_EXCL replay", async () => {
  const dir = await mailHoldDir("fx-mail-");
  const fake = await startFakeSmtp();
  const catalog = catalogFor([
    ["ops-notice", "gas@example.com", "alice@example.com"],
    ["other-notice", "gas@example.com", "bob@example.com"],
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
    const until = Math.floor(Date.now() / 1000) + 3600;
    const held = await applyMail({
      dest,
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
      valid_until: until,
      ticketSock: applier.ticketSock,
    });
    assert.equal(held.ok, true);
    assert.equal(held.status, MAIL_STATES.held);
    assert.notEqual(held.status, APPLY_STATUS.applied);
    assert.equal(fake.messages.length, 0);
    const wantDigest = holdDigest({
      slot: "ops-notice",
      from: "gas@example.com",
      to: "alice@example.com",
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
      valid_until: until,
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
      to: "eve@example.com",
      grant_id: GRANT_B,
      ticketSock: applier.ticketSock,
    });
    assert.equal(callerTo.reason, "to_not_allowed");

    const wrong = await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: "00".repeat(32) });
    assert.equal(wrong.reason, "digest_mismatch");
    assert.equal(existsSync(join(applier.dirs.held, GRANT_A)), true);

    const confirmed = await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: wantDigest });
    assert.equal(confirmed.ok, true);
    assert.equal(confirmed.status, MAIL_STATES.confirmed);
    assert.equal(existsSync(join(applier.dirs.held, GRANT_A)), false);
    assert.equal(existsSync(join(applier.dirs.confirmed, GRANT_A)), true);

    const drained = await applier.drain();
    assert.equal(drained.length, 1);
    assert.equal(drained[0].status, MAIL_STATES.receipted);
    assert.equal(fake.messages.length, 1);
    assert.equal(fake.messages[0].to.join(","), "alice@example.com");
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

    const newlineDigest = await mailApplierConfirm(applier.confirmSock, {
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
    const cancel = await mailApplierCancel(applier.confirmSock, { grant_id: GRANT_B, digest: heldB.digest });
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
    await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_R, digest: raceHold.digest });
    const beforeRace = fake.messages.length;
    const raced = await Promise.all([
      mailApplierCancel(applier.confirmSock, { grant_id: GRANT_R, digest: raceHold.digest }),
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
    assert.equal(log.includes("eve@example.com"), false);
    const leaves = log.split("\n").filter(Boolean).map((line) => JSON.parse(line));
    for (const leaf of leaves) {
      if (leaf.to) assert.equal(["alice@example.com", "bob@example.com"].includes(leaf.to), true);
      if (leaf.digest) assert.match(leaf.digest, /^[a-f0-9]{64}$/);
      if (leaf.grant_id) assert.match(leaf.grant_id, /^[a-f0-9]{64}$/);
    }
    const confirmedLeaf = leaves.find((leaf) => leaf.kind === "confirmed" && leaf.grant_id === GRANT_A);
    assert.equal(Boolean(confirmedLeaf), true);
    assert.equal(typeof confirmedLeaf.at, "number");
    assert.equal(typeof confirmedLeaf.until, "number");
    if (linux) {
      assert.equal(typeof confirmedLeaf.peer_uid, "number");
      assert.equal(typeof confirmedLeaf.peer_pid, "number");
      assert.equal(confirmedLeaf.peer_uid, process.getuid());
    }
    assert.equal(leaves.some((leaf) => leaf.kind === "terminator_armed" && leaf.grant_id === GRANT_A), true);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("attempting is quarantined on rescan and never resent", async () => {
  const dir = await mailHoldDir("fx-mail-q-");
  const holdRoot = join(dir, "hold");
  const fake1 = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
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
    await mailApplierConfirm(first.confirmSock, { grant_id: GRANT_A, digest: held.digest });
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

test("fake SMTP hang after the dot is smtp_indeterminate; 5xx quarantines", async () => {
  const dir = await mailHoldDir("fx-mail-smtp-");
  const hang = await startFakeSmtp({ hangAfterDot: true });
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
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
    await mailApplierConfirm(hanging.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    const out = await hanging.drain();
    assert.equal(out[0].reason, "smtp_indeterminate");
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
    await mailApplierConfirm(rejecting.confirmSock, { grant_id: GRANT_B, digest: held.digest });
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

test("executeMailGrant refuses missing consumeGrant before the helper", async () => {
  const dest = { slot: "ops-notice" };
  const frozen = freezeMail({ dest, subject: "pub", body: "gated-mail" });
  const out = await executeMailGrant({
    grant: {
      command_id: "C-mail-gated",
      dest,
      approval: "approved",
      valid_until: Date.now() / 1000 + 60,
      grant_id: "aa".repeat(32),
      effect_type: EFFECT_TYPE.mailSend,
      manifest: frozen.manifest,
      effect_id: frozen.hash,
    },
    subject: "pub",
    body: "gated-mail",
  });
  assert.equal(out.ok, false);
  assert.equal(out.reason, "grant_mismatch");
  assert.equal(out.status, null);
});

test("executeMailGrant checks approval, expiry, consumed_at, and bytes", async () => {
  const dest = { slot: "ops-notice" };
  const frozen = freezeMail({ dest, subject: "pub", body: "gated-mail" });
  const consumeGrant = () => {
    throw new Error("should not consume");
  };
  const base = {
    command_id: "C-mail-gated",
    dest,
    approval: "approved",
    valid_until: Date.now() / 1000 + 60,
    grant_id: "aa".repeat(32),
    effect_type: EFFECT_TYPE.mailSend,
    manifest: frozen.manifest,
    effect_id: frozen.hash,
  };
  assert.equal(
    (await executeMailGrant({ grant: { ...base, approval: "pending" }, subject: "pub", body: "gated-mail", consumeGrant })).reason,
    "invalid_grant",
  );
  assert.equal(
    (await executeMailGrant({ grant: { ...base, valid_until: 1 }, subject: "pub", body: "gated-mail", consumeGrant })).reason,
    "grant_expired",
  );
  const replay = await executeMailGrant({
    grant: {
      ...base,
      consumed_at: Date.now() / 1000,
      apply_receipt: { status: MAIL_APPLY_STATUS.held },
    },
    subject: "pub",
    body: "gated-mail",
    consumeGrant,
  });
  assert.equal(replay.ok, true);
  assert.equal(replay.reason, "replay");
  assert.equal(replay.status, MAIL_APPLY_STATUS.held);
  assert.notEqual(replay.status, APPLY_STATUS.applied);
  assert.equal(
    (
      await executeMailGrant({
        grant: {
          ...base,
          consumed_at: Date.now() / 1000,
          apply_receipt: { status: APPLY_STATUS.applied },
        },
        subject: "pub",
        body: "gated-mail",
        consumeGrant,
      })
    ).reason,
    "already_consumed",
  );
  assert.equal(
    (await executeMailGrant({ grant: base, subject: "pub", body: "other", consumeGrant })).reason,
    "hash_mismatch",
  );
  assert.equal(
    (
      await executeMailGrant({
        grant: {
          ...base,
          consumed_at: Date.now() / 1000,
          apply_receipt: { status: MAIL_APPLY_STATUS.held },
        },
        subject: "pub",
        body: "attacker",
        consumeGrant,
      })
    ).reason,
    "hash_mismatch",
  );

  const dir = await mailHoldDir("fx-mail-exec-");
  const fake = await startFakeSmtp();
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    let consumed = null;
    const held = await executeMailGrant({
      grant: base,
      subject: "pub",
      body: "gated-mail",
      ticketSock: applier.ticketSock,
      consumeGrant: (id, receipt) => {
        consumed = { id, receipt };
      },
    });
    assert.equal(held.ok, true);
    assert.equal(held.status, MAIL_STATES.held);
    assert.notEqual(held.status, APPLY_STATUS.applied);
    assert.equal(consumed.id, "C-mail-gated");
    assert.equal(consumed.receipt.status, MAIL_STATES.held);
    assert.notEqual(consumed.receipt.status, APPLY_STATUS.applied);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("start without smtp fails; extra apply keys and applied status are refused", async () => {
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  await assert.rejects(() => startMailApplier({ catalog }), /no_smtp/);
  const dir = await mailHoldDir("fx-mail-keys-");
  const fake = await startFakeSmtp();
  await assert.rejects(
    () => startMailApplier({ catalog, smtp: { host: fake.host, port: fake.port } }),
    /no_hold_root/,
  );
  const applier = await startMailApplier({
    catalog,
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    if (linux) {
      assert.equal(applier.ticketSock, join(applier.holdRoot, "applier.sock"));
      assert.equal(applier.confirmSock, join(applier.holdRoot, "confirm.sock"));
      assert.equal(statSync(applier.holdRoot).mode & 0o777, 0o700);
    }
    const tkt = await issueMailTicket(applier.ticketSock, "ops-notice");
    const extra = await mailApplierApply(applier.ticketSock, {
      ticket: tkt.ticket,
      grant_id: GRANT_A,
      subject: "pub",
      body: "ok",
      extra: true,
    });
    assert.equal(extra.reason, "dest_root_not_allowed");
    const src = readFileSync(new URL("../../../shared/effect_mail.js", import.meta.url), "utf8");
    assert.match(src, /isMailApplyStatus\(out\.status\)/);
    assert.match(src, /APPLY_STATUS\.applied/);
    assert.equal(src.includes(".update(frozen.hash)"), false);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("FIFO named as grant_id is not_a_file and does not hang", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-fifo-");
  const fake = await startFakeSmtp();
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    const fifo = join(applier.dirs.held, GRANT_A);
    execFileSync("mkfifo", [fifo]);
    const raced = await Promise.race([
      applyMail({
        dest: { slot: "ops-notice" },
        subject: "pub",
        body: "fifo",
        grant_id: GRANT_A,
        ticketSock: applier.ticketSock,
      }),
      new Promise((resolve) => setTimeout(() => resolve({ reason: "hung" }), 1500)),
    ]);
    assert.equal(raced.reason, "not_a_file");
    assert.notEqual(raced.reason, "hung");
    assert.equal(raced.ok, false);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("nlink > 1 hold file is not_a_file", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-nlink-");
  const fake = await startFakeSmtp();
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "nlink",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(held.ok, true);
    linkSync(join(applier.dirs.held, GRANT_A), join(applier.dirs.held, "alias"));
    const again = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "nlink",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(again.reason, "not_a_file");
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("thirty concurrent same grant_id: one O_EXCL create, all replay held", async () => {
  const dir = await mailHoldDir("fx-mail-cas-");
  const fake = await startFakeSmtp();
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    const GRANT_C = "11".repeat(32);
    const results = await Promise.all(
      Array.from({ length: 30 }, () =>
        applyMail({
          dest: { slot: "ops-notice" },
          subject: "pub",
          body: "same",
          grant_id: GRANT_C,
          ticketSock: applier.ticketSock,
        }),
      ),
    );
    assert.equal(results.every((r) => r.ok && r.status === MAIL_STATES.held), true);
    assert.equal(results.some((r) => r.status === APPLY_STATUS.applied), false);
    assert.equal(existsSync(join(applier.dirs.held, GRANT_C)), true);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("late confirm of an expired hold fails; leftover held is not swept", async () => {
  const dir = await mailHoldDir("fx-mail-late-");
  const holdRoot = join(dir, "hold");
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const fake1 = await startFakeSmtp();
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
      body: "late",
      grant_id: GRANT_A,
      valid_until: 1,
      ticketSock: first.ticketSock,
    });
    assert.equal(held.ok, true);
    const late = await mailApplierConfirm(first.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    assert.equal(late.ok, false);
    assert.equal(late.reason, "grant_expired");
    assert.equal(existsSync(join(first.dirs.held, GRANT_A)), true);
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
    assert.equal(existsSync(join(second.dirs.held, GRANT_A)), true);
    assert.equal(existsSync(join(second.dirs.quarantined, GRANT_A)), false);
    const again = await mailApplierConfirm(second.confirmSock, {
      grant_id: GRANT_A,
      digest: holdDigest({
        slot: "ops-notice",
        from: "gas@example.com",
        to: "alice@example.com",
        subject: "pub",
        body: "late",
        grant_id: GRANT_A,
        valid_until: 1,
      }),
    });
    assert.equal(again.reason, "grant_expired");
    const drained = await second.drain();
    assert.equal(drained.length, 0);
    assert.equal(fake2.messages.length, 0);
  } finally {
    await second.close();
    await fake2.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("editing hold bytes without the digest fails confirm", async () => {
  const dir = await mailHoldDir("fx-mail-edit-");
  const fake = await startFakeSmtp();
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "pin",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    const path = join(applier.dirs.held, GRANT_A);
    const row = JSON.parse(readFileSync(path, "utf8"));
    row.body = "tampered";
    writeFileSync(path, `${JSON.stringify(row)}\n`);
    const out = await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    assert.equal(out.reason, "digest_mismatch");
    assert.equal(existsSync(path), true);
    await applier.drain();
    assert.equal(fake.messages.length, 0);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("SMTP drop before the terminator is not_sent and returns to confirmed", async () => {
  const dir = await mailHoldDir("fx-mail-nosend-");
  const drop = await startFakeSmtp({ resetAfterRcpt: true });
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const dropping = await startMailApplier({
    catalog,
    smtp: { host: drop.host, port: drop.port },
    holdMs: 0,
    holdRoot: join(dir, "drop"),
    sendTimeoutMs: 200,
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "retry-me",
      grant_id: GRANT_A,
      ticketSock: dropping.ticketSock,
    });
    await mailApplierConfirm(dropping.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    const out = await dropping.drain();
    assert.equal(out[0].reason, "not_sent");
    assert.equal(out[0].status, MAIL_STATES.confirmed);
    assert.equal(existsSync(join(dropping.dirs.confirmed, GRANT_A)), true);
    assert.equal(existsSync(join(dropping.dirs.quarantined, GRANT_A)), false);
  } finally {
    await dropping.close();
    await drop.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("applyMail requires ledger grant_id; valid_until above the descriptor ceiling is usage", async () => {
  const dir = await mailHoldDir("fx-mail-gid-");
  const fake = await startFakeSmtp();
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    const dest = { slot: "ops-notice" };
    const missing = await applyMail({ dest, subject: "pub", body: "ok", ticketSock: applier.ticketSock });
    assert.equal(missing.reason, "invalid_grant");
    const far = await applyMail({
      dest,
      subject: "pub",
      body: "ok",
      grant_id: GRANT_A,
      valid_until: Math.floor(Date.now() / 1000) + 86400 * 365,
      ticketSock: applier.ticketSock,
    });
    assert.equal(far.reason, "usage");
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CONFIRM_PEER_UID is required; a mismatched peer is not confirm", async () => {
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const dir = await mailHoldDir("fx-mail-peer-");
  const fake = await startFakeSmtp();
  const saved = process.env.CONFIRM_PEER_UID;
  try {
    delete process.env.CONFIRM_PEER_UID;
    await assert.rejects(
      () =>
        startMailApplier({
          catalog,
          smtp: { host: fake.host, port: fake.port },
          holdRoot: join(dir, "missing-pin"),
        }),
      /no_confirm_peer_uid/,
    );
  } finally {
    if (saved != null) process.env.CONFIRM_PEER_UID = saved;
    else delete process.env.CONFIRM_PEER_UID;
  }
  const pin = typeof process.getuid === "function" ? process.getuid() + 1 : 1;
  const applier = await startMailApplier({
    catalog,
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
    confirmPeerUid: pin,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "peer",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    assert.equal(held.ok, true);
    const out = await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    if (linux) {
      assert.equal(out.reason, "peer_uid_mismatch");
      assert.equal(existsSync(join(applier.dirs.held, GRANT_A)), true);
    } else {
      assert.equal(out.ok, true);
    }
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("second start on a live hold root is hold_root_in_use", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-inuse-");
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const fake = await startFakeSmtp();
  const first = await startMailApplier({
    catalog,
    smtp: { host: fake.host, port: fake.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    autoDrain: false,
  });
  try {
    await assert.rejects(
      () =>
        startMailApplier({
          catalog,
          smtp: { host: fake.host, port: fake.port },
          holdMs: 0,
          holdRoot: join(dir, "hold"),
          autoDrain: false,
        }),
      /hold_root_in_use/,
    );
  } finally {
    await first.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("mail hop: one applier per hold root, two names repaired, registry is not followed", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-root-");
  const fake = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const smtp = { host: fake.host, port: fake.port };
  const root = join(dir, "hold");
  const until = Math.floor(Date.now() / 1000) + 3600;
  try {
    const first = await startMailApplier({ catalog, smtp, holdMs: 0, holdRoot: root, autoDrain: false });
    await assert.rejects(() => startMailApplier({ catalog, smtp, holdMs: 0, holdRoot: root, autoDrain: false }), /hold_root_in_use/);
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "hello-mail",
      grant_id: GRANT_A,
      valid_until: until,
      ticketSock: first.ticketSock,
    });
    assert.equal(held.ok, true);
    await first.close();

    linkSync(join(root, "held", GRANT_A), join(root, "confirmed", GRANT_A));
    const second = await startMailApplier({ catalog, smtp, holdMs: 0, holdRoot: root, autoDrain: false });
    try {
      assert.equal(existsSync(join(root, "held", GRANT_A)), false);
      const [sent] = await second.drain();
      assert.equal(sent.status, MAIL_STATES.receipted);
      assert.equal(fake.messages.length, 1);
      const log = readFileSync(join(root, "log"), "utf8");
      assert.match(log, /"kind":"repair_intent"/);
      assert.match(log, /"kind":"repaired"/);
      assert.ok(log.indexOf('"kind":"repair_intent"') < log.indexOf('"kind":"repaired"'));
      assert.match(log, /"kind":"terminator_armed"/);
    } finally {
      await second.close();
    }

    const linked = join(dir, "linked");
    mkdirSync(linked, { mode: 0o700 });
    chmodSync(linked, 0o700);
    writeFileSync(join(dir, "victim"), "keep\n");
    symlinkSync(join(dir, "victim"), join(linked, "registry"));
    await assert.rejects(() => startMailApplier({ catalog, smtp, holdMs: 0, holdRoot: linked, autoDrain: false }));
    assert.equal(readFileSync(join(dir, "victim"), "utf8"), "keep\n");
  } finally {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("unordered two names quarantine, they are not sent", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-unordered-");
  const fake = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const smtp = { host: fake.host, port: fake.port };
  const root = join(dir, "hold");
  try {
    const first = await startMailApplier({ catalog, smtp, holdMs: 0, holdRoot: root, autoDrain: false });
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "unordered",
      grant_id: GRANT_B,
      ticketSock: first.ticketSock,
    });
    assert.equal(held.ok, true);
    await first.close();
    linkSync(join(root, "held", GRANT_B), join(root, "receipted", GRANT_B));
    const second = await startMailApplier({ catalog, smtp, holdMs: 0, holdRoot: root, autoDrain: false });
    try {
      assert.equal(existsSync(join(root, "held", GRANT_B)), false);
      assert.equal(existsSync(join(root, "receipted", GRANT_B)), false);
      assert.equal(existsSync(join(root, "quarantined", GRANT_B)), true);
      assert.deepEqual(await second.drain(), []);
      assert.equal(fake.messages.length, 0);
      const log = readFileSync(join(root, "log"), "utf8");
      assert.match(log, /two_names_unordered/);
    } finally {
      await second.close();
    }
  } finally {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("hold root that is a symlink is hold_root_not_private", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-sym-");
  const real = join(dir, "real");
  const link = join(dir, "link");
  mkdirSync(real, { recursive: true });
  symlinkSync(real, link);
  const fake = await startFakeSmtp();
  try {
    await assert.rejects(
      () =>
        startMailApplier({
          catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
          smtp: { host: fake.host, port: fake.port },
          holdRoot: link,
        }),
      /hold_root_not_private/,
    );
  } finally {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("4xx RCPT is not_sent and returns to confirmed", async () => {
  const dir = await mailHoldDir("fx-mail-4xx-");
  const greylist = await startFakeSmtp({ rcptCode: 450 });
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const applier = await startMailApplier({
    catalog,
    smtp: { host: greylist.host, port: greylist.port },
    holdMs: 0,
    holdRoot: join(dir, "hold"),
    sendTimeoutMs: 1000,
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "greylist",
      grant_id: GRANT_A,
      ticketSock: applier.ticketSock,
    });
    await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    const out = await applier.drain();
    assert.equal(out[0].reason, "not_sent");
    assert.equal(out[0].status, MAIL_STATES.confirmed);
    assert.equal(existsSync(join(applier.dirs.confirmed, GRANT_A)), true);
    assert.equal(greylist.messages.length, 0);
  } finally {
    await applier.close();
    await greylist.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a hold root too deep for a unix socket path is hold_root_path_too_long", { skip: !linux }, async () => {
  const dir = await mailHoldDir("fx-mail-deep-");
  const fake = await startFakeSmtp();
  try {
    await assert.rejects(
      startMailApplier({
        catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
        smtp: { host: fake.host, port: fake.port },
        holdMs: 0,
        holdRoot: join(dir, "d".repeat(120)),
        autoDrain: false,
      }),
      (e) => e.reason === "hold_root_path_too_long",
    );
  } finally {
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

function mailJournal(holdRoot, grant_id) {
  return readFileSync(join(holdRoot, "log"), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l))
    .filter((l) => l.grant_id === grant_id);
}

/** A broker stub that says yes to every hold and answers each send with `send`. */
const holdYes = (send) => async (msg) => (msg.stage === "hold" ? { ok: true, check_id: "chk_hold", stage: "hold" } : send(msg));

test("with a broker, a confirmed hold is sent only on a yes asked right before SMTP", async () => {
  const dir = await mailHoldDir("fx-mail-broker-");
  const smtp = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const asked = [];
  let answer = (n) => ({ ok: true, check_id: `chk_${n}` });
  const broker = async (msg) => {
    asked.push(msg);
    const out = answer(asked.length);
    return out.ok ? { ...out, stage: msg.stage === "hold" ? "hold" : "effect" } : out;
  };
  const holdRoot = join(dir, "root");
  const applier = await startMailApplier({ catalog, smtp: { host: smtp.host, port: smtp.port }, holdMs: 0, holdRoot, autoDrain: false, broker });
  const until = Math.floor(Date.now() / 1000) + 600;
  const holdAndConfirm = async (grant_id, body) => {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body, grant_id, valid_until: until, ticketSock: applier.ticketSock });
    assert.equal(held.status, MAIL_STATES.held, held.reason);
    const confirmed = await mailApplierConfirm(applier.confirmSock, { grant_id, digest: held.digest });
    assert.equal(confirmed.status, MAIL_STATES.confirmed);
  };
  const ask = (stage, body) => ({
    op: "mail.check",
    stage,
    grant_id: GRANT_A,
    slot: "ops-notice",
    effect_id: freezeMail({ dest: { slot: "ops-notice" }, subject: "pub", body }).hash,
    valid_until: until,
    dest_digest: egressDestDigest({ audience: "mail", from: "gas@example.com", to: "alice@example.com" }),
  });
  try {
    await holdAndConfirm(GRANT_A, "live");
    assert.deepEqual(asked, [ask("hold", "live")], "the hold asks first; the confirm does not ask");
    assert.equal(mailJournal(holdRoot, GRANT_A).find((l) => l.kind === "held").check_id, "chk_1");
    const [sent] = await applier.drain();
    assert.equal(sent.status, MAIL_STATES.receipted);
    assert.equal(smtp.messages.length, 1);
    assert.deepEqual(asked[1], ask("send", "live"), "and the send asks again");
    assert.equal(asked[1].effect_id, mailEffectId({ slot: "ops-notice", subject: "pub", body: "live" }));
    const kinds = mailJournal(holdRoot, GRANT_A).map((l) => l.kind);
    assert.ok(kinds.indexOf("send_checked") >= 0 && kinds.indexOf("send_checked") < kinds.indexOf("terminator_armed"), kinds.join(","));
    assert.equal(mailJournal(holdRoot, GRANT_A).find((l) => l.kind === "send_checked").check_id, "chk_2");

    // A person confirmed; the lease stopped before the drain.
    await holdAndConfirm(GRANT_B, "revoked");
    answer = () => ({ ok: false, error: "lease_not_active", check_id: "chk_refused" });
    const [refused] = await applier.drain();
    assert.deepEqual([refused.ok, refused.reason, refused.status], [false, "lease_not_active", MAIL_STATES.canceled]);
    assert.equal(smtp.messages.length, 1, "nothing handed to SMTP");
    assert.equal(existsSync(join(applier.dirs.canceled, GRANT_B)), true);
    assert.equal(existsSync(join(applier.dirs.confirmed, GRANT_B)), false);
    const last = mailJournal(holdRoot, GRANT_B).at(-1);
    assert.deepEqual([last.kind, last.reason, last.check_id], ["refused", "lease_not_active", "chk_refused"]);
    assert.deepEqual(await applier.drain(), [], "a refused hold is not tried again");
  } finally {
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker, a hold is reserved only on a yes asked before it; a no or no answer reserves nothing", async () => {
  const dir = await mailHoldDir("fx-mail-hold-ask-");
  const smtp = await startFakeSmtp();
  const holdRoot = join(dir, "root");
  let answer;
  const asked = [];
  const applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: smtp.host, port: smtp.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
    broker: async (msg) => {
      asked.push(msg.stage);
      return answer();
    },
  });
  const hold = (grant_id) => applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "b", grant_id, ticketSock: applier.ticketSock });
  const nothingHeld = (grant_id) => Object.values(applier.dirs).every((d) => !existsSync(join(d, grant_id)));
  try {
    const refusals = [
      ["grant_spent", () => ({ ok: false, error: "grant_spent", check_id: "chk_spent" })],
      ["lease_not_active", () => ({ ok: false, error: "lease_not_active", check_id: "chk_stopped" })],
      ["broker_unavailable", () => {
        throw new Error("socket gone");
      }],
      ["broker_timeout", () => ({ ok: false, error: "broker_timeout" })],
      ["broker_refused", () => ({ ok: "yes" })],
      ["broker_too_old", () => ({ ok: true, check_id: "chk_send_only" })],
      ["broker_too_old", () => ({ ok: true, check_id: "chk_effect", stage: "effect" })],
    ];
    for (const [i, [reason, no]] of refusals.entries()) {
      const grant_id = `${i}f`.repeat(32);
      answer = no;
      const out = await hold(grant_id);
      assert.deepEqual([out.ok, out.reason, out.status], [false, reason, null], reason);
      assert.equal(nothingHeld(grant_id), true, `${reason}: nothing reserved`);
      const last = mailJournal(holdRoot, grant_id).at(-1);
      assert.deepEqual([last.kind, last.reason], ["hold_refused", reason], reason);
      answer = () => ({ ok: true, check_id: "chk_yes", stage: "hold" });
      assert.equal((await hold(grant_id)).status, MAIL_STATES.held, `${reason}: asked again, it is held`);
    }
    assert.ok(asked.every((stage) => stage === "hold"));
    assert.equal(smtp.messages.length, 0);
  } finally {
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a hold readdressed after the broker's yes is quarantined, not sent", async () => {
  const dir = await mailHoldDir("fx-mail-readdress-");
  const smtp = await startFakeSmtp();
  let applier;
  const broker = holdYes(async ({ grant_id }) => {
    // Rewritten with a digest that fits, so only the recipient tells.
    const path = join(applier.dirs.confirmed, grant_id);
    const hold = { ...JSON.parse(readFileSync(path, "utf8")), to: "bob@example.com" };
    writeFileSync(path, JSON.stringify({ ...hold, digest: holdDigest(hold) }));
    return { ok: true, check_id: "chk_yes" };
  });
  applier = await startMailApplier({
    catalog: catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]),
    smtp: { host: smtp.host, port: smtp.port }, holdMs: 0, holdRoot: join(dir, "root"), autoDrain: false, broker,
  });
  try {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "b", grant_id: GRANT_A, ticketSock: applier.ticketSock });
    await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    const past = new Date(Date.now() - 1000);
    utimesSync(join(applier.dirs.confirmed, GRANT_A), past, past);
    const [out] = await applier.drain();
    assert.deepEqual([out.reason, out.status, smtp.messages.length], ["changed_since_check", MAIL_STATES.quarantined, 0]);
  } finally {
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker, a confirmed hold that does not read is not sent unasked: it waits, or is quarantined when damaged", async () => {
  const dir = await mailHoldDir("fx-mail-unread-");
  const smtp = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const asked = [];
  let answer = { ok: false, error: "lease_not_active", check_id: "chk_no" };
  const holdRoot = join(dir, "root");
  const applier = await startMailApplier({
    catalog,
    smtp: { host: smtp.host, port: smtp.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
    broker: holdYes(async (msg) => {
      asked.push(msg.grant_id);
      return answer;
    }),
  });
  const confirmed = async (grant_id) => {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "x", grant_id, ticketSock: applier.ticketSock });
    await mailApplierConfirm(applier.confirmSock, { grant_id, digest: held.digest });
    return join(applier.dirs.confirmed, grant_id);
  };
  const realOpen = fs.openSync;
  const realRead = fs.readFileSync;
  try {
    // The process is out of file descriptors for the first reads only.
    const path = await confirmed(GRANT_A);
    const outOfFiles = (real) => (p, ...rest) => {
      if (p === path) throw Object.assign(new Error("EMFILE: too many open files"), { code: "EMFILE" });
      return real(p, ...rest);
    };
    fs.openSync = outOfFiles(realOpen);
    fs.readFileSync = outOfFiles(realRead);
    syncBuiltinESMExports();
    const [waits] = await applier.drain();
    fs.openSync = realOpen;
    fs.readFileSync = realRead;
    syncBuiltinESMExports();
    assert.deepEqual([waits.ok, waits.reason, waits.status], [false, "hold_unreadable", MAIL_STATES.confirmed]);
    assert.deepEqual(asked, []);
    assert.equal(existsSync(path), true, "kept for a later drain");
    assert.equal(mailJournal(holdRoot, GRANT_A).at(-1).reason, "hold_unreadable");
    const [refused] = await applier.drain();
    assert.deepEqual([refused.reason, refused.status, asked], ["lease_not_active", MAIL_STATES.canceled, [GRANT_A]], "asked once it reads");

    answer = { ok: true, check_id: "chk_yes" };
    const torn = await confirmed(GRANT_B);
    writeFileSync(torn, "{ not a hold");
    fs.utimesSync(torn, new Date(0), new Date(0));
    const [damaged] = await applier.drain();
    assert.deepEqual([damaged.ok, damaged.reason, damaged.status], [false, "unmatched", MAIL_STATES.quarantined]);
    assert.deepEqual(await applier.drain(), [], "a damaged hold is not tried again");
    assert.deepEqual(asked, [GRANT_A]);
    assert.equal(smtp.messages.length, 0);
  } finally {
    fs.openSync = realOpen;
    fs.readFileSync = realRead;
    syncBuiltinESMExports();
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a slow broker, each confirmed hold has one question open, its wait is kept, and at most four are handled at once", async () => {
  const dir = await mailHoldDir("fx-mail-slow-");
  const smtp = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const holdMs = 60_000;
  const open = new Map();
  const asked = [];
  let most = 0;
  const applier = await startMailApplier({
    catalog,
    smtp: { host: smtp.host, port: smtp.port },
    holdMs,
    holdRoot: join(dir, "root"),
    autoDrain: false,
    broker: holdYes((msg) =>
      new Promise((resolve) => {
        assert.equal(open.has(msg.grant_id), false, "a hold has one question open");
        asked.push(msg.grant_id);
        open.set(msg.grant_id, (answer) => {
          open.delete(msg.grant_id);
          resolve(answer);
        });
        most = Math.max(most, open.size);
      })),
  });
  const due = async (grant_id) => {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: grant_id, grant_id, ticketSock: applier.ticketSock });
    await mailApplierConfirm(applier.confirmSock, { grant_id, digest: held.digest });
    const past = new Date(Date.now() - holdMs - 1000);
    fs.utimesSync(join(applier.dirs.confirmed, grant_id), past, past);
  };
  const yes = { ok: true, check_id: "chk_yes" };
  try {
    // Two holds, and three passes while the broker is slow.
    await due(GRANT_A);
    await due(GRANT_B);
    const first = applier.drain();
    assert.deepEqual([...open.keys()].sort(), [GRANT_A, GRANT_B].sort(), "one slow answer does not hold back the other hold");
    assert.deepEqual(await applier.drain(), []);
    assert.deepEqual(await applier.drain(), []);
    assert.equal(asked.length, 2);
    open.get(GRANT_B)(yes);
    open.get(GRANT_A)({ ok: false, error: "broker_timeout" });
    const outcomes = Object.fromEntries((await first).map((out) => [out.grant_id, out.status]));
    assert.deepEqual(outcomes, { [GRANT_A]: MAIL_STATES.confirmed, [GRANT_B]: MAIL_STATES.receipted });
    assert.equal(smtp.messages.length, 1);
    assert.deepEqual(await applier.drain(), [], "the one without an answer waits its full time");
    assert.equal(asked.length, 2);
    const past = new Date(Date.now() - holdMs - 1000);
    fs.utimesSync(join(applier.dirs.confirmed, GRANT_A), past, past);
    const later = applier.drain();
    assert.equal(asked.length, 3, "and is then asked about again");
    open.get(GRANT_A)(yes);
    assert.equal((await later)[0].status, MAIL_STATES.receipted);

    // More holds than may be handled at once, over several passes.
    asked.length = 0;
    most = 0;
    const many = Array.from({ length: 10 }, (_, i) => `${i}c`.repeat(32));
    for (const grant_id of many) await due(grant_id);
    const passes = [applier.drain(), applier.drain()];
    assert.equal(open.size, 4);
    // A hold still being handled asks later: go on until all ten were asked and answered.
    const deadline = Date.now() + 20_000;
    while (asked.length < many.length || open.size) {
      assert.ok(Date.now() < deadline, `asked about ${asked.length} of ${many.length} holds`);
      if (open.size) open.values().next().value(yes);
      await new Promise((resolve) => setTimeout(resolve, 20));
      passes.push(applier.drain());
    }
    await Promise.all(passes);
    assert.equal(most, 4);
    assert.deepEqual([...asked].sort(), many, "each asked about once");
    assert.equal(smtp.messages.length, 12);
  } finally {
    for (const answer of [...open.values()]) answer({ ok: false, error: "broker_timeout" });
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker, only a refusal that will not change cancels a confirmed hold; after a passing fault it is sent", async () => {
  const dir = await mailHoldDir("fx-mail-final-");
  const smtp = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  let answer;
  const applier = await startMailApplier({
    catalog,
    smtp: { host: smtp.host, port: smtp.port },
    holdMs: 0,
    holdRoot: join(dir, "root"),
    autoDrain: false,
    broker: holdYes(async () => answer),
  });
  const due = async (grant_id) => {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "x", grant_id, ticketSock: applier.ticketSock });
    await mailApplierConfirm(applier.confirmSock, { grant_id, digest: held.digest });
  };
  const no = (error) => ({ ok: false, error, check_id: "chk_no" });
  try {
    for (const [i, reason] of ["unknown_grant", "unknown_lease", "store_unavailable", "writer_unknown_lease", "something_new"].entries()) {
      const grant_id = `${i}d`.repeat(32);
      const before = smtp.messages.length;
      await due(grant_id);
      answer = no(reason);
      const [waits] = await applier.drain();
      assert.deepEqual([waits.reason, waits.status], [reason, MAIL_STATES.confirmed]);
      assert.equal(smtp.messages.length, before, "never sent without a yes");
      answer = { ok: true, check_id: "chk_yes" };
      assert.equal((await applier.drain())[0].status, MAIL_STATES.receipted, `${reason} passed`);
    }
    const final = ["lease_not_active", "parent_not_active", "lease_expired", "parent_expired", "row_withdrawn"];
    const sent = smtp.messages.length;
    for (const [i, reason] of [...final, ...final.map((r) => `writer_${r}`), "not_a_mail_grant", "grant_mismatch"].entries()) {
      await due(`${i.toString(16)}e`.repeat(32));
      answer = no(reason);
      assert.deepEqual((await applier.drain()).map((out) => [out.reason, out.status]), [[reason, MAIL_STATES.canceled]]);
    }
    answer = { ok: true, check_id: "chk_yes" };
    assert.deepEqual(await applier.drain(), []);
    assert.equal(smtp.messages.length, sent);
  } finally {
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("a slow broker does not shorten the wait after a mail server says to try later", async () => {
  const dir = await mailHoldDir("fx-mail-later-");
  const smtp = await startFakeSmtp({ rcptCode: 451 });
  let connections = 0;
  const relay = net.createServer((sock) => {
    connections += 1;
    const up = net.connect(smtp.port, smtp.host);
    for (const [a, b] of [[sock, up], [up, sock]]) a.on("error", () => b.destroy()).pipe(b);
  });
  await new Promise((resolve) => relay.listen(0, "127.0.0.1", resolve));
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const holdMs = 60_000;
  let asked = 0;
  const applier = await startMailApplier({
    catalog,
    smtp: { host: "127.0.0.1", port: relay.address().port },
    holdMs,
    holdRoot: join(dir, "root"),
    autoDrain: true,
    broker: holdYes(async () => {
      asked += 1;
      await new Promise((resolve) => setTimeout(resolve, 600));
      return { ok: true, check_id: `chk_${asked}` };
    }),
  });
  try {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "x", grant_id: GRANT_A, ticketSock: applier.ticketSock });
    await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    connections = 0; // the applier's own check at its start
    const past = new Date(Date.now() - holdMs - 1000);
    fs.utimesSync(join(applier.dirs.confirmed, GRANT_A), past, past);
    await new Promise((resolve) => setTimeout(resolve, 2000));
    assert.deepEqual([asked, connections], [1, 1], "one question and one try, then the wait");
    assert.equal(existsSync(join(applier.dirs.confirmed, GRANT_A)), true);
  } finally {
    await applier.close();
    await new Promise((resolve) => relay.close(resolve));
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("with a broker that gives no recorded answer, a confirmed hold waits and is not sent", async () => {
  const dir = await mailHoldDir("fx-mail-nobroker-");
  const smtp = await startFakeSmtp();
  const catalog = catalogFor([["ops-notice", "gas@example.com", "alice@example.com"]]);
  const answers = [
    [
      "broker_unavailable",
      async () => {
        throw new Error("socket gone");
      },
    ],
    ["broker_timeout", async () => ({ ok: false, error: "broker_timeout" })],
    ["decision_not_recorded", async () => ({ ok: false, error: "decision_not_recorded" })],
    ["store_unavailable", async () => ({ ok: false, error: "store_unavailable", check_id: "chk_x" })],
  ];
  let current = null;
  const holdRoot = join(dir, "root");
  const applier = await startMailApplier({
    catalog,
    smtp: { host: smtp.host, port: smtp.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
    broker: holdYes((msg) => current(msg)),
  });
  try {
    const held = await applyMail({ dest: { slot: "ops-notice" }, subject: "pub", body: "wait", grant_id: GRANT_A, ticketSock: applier.ticketSock });
    await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_A, digest: held.digest });
    for (const [reason, broker] of answers) {
      current = broker;
      const [out] = await applier.drain();
      assert.deepEqual([out.ok, out.reason, out.status], [false, reason, MAIL_STATES.confirmed], reason);
      assert.equal(existsSync(join(applier.dirs.confirmed, GRANT_A)), true, reason);
      assert.equal(mailJournal(holdRoot, GRANT_A).at(-1).kind, "not_sent");
    }
    assert.equal(smtp.messages.length, 0);
    current = async () => ({ ok: true, check_id: "chk_back" });
    const [sent] = await applier.drain();
    assert.equal(sent.status, MAIL_STATES.receipted, "it is sent once the broker answers yes");
    assert.equal(smtp.messages.length, 1);
  } finally {
    await applier.close();
    await smtp.close();
    await rm(dir, { recursive: true, force: true });
  }
});
