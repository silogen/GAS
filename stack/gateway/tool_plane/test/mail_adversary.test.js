// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Adversary tests for the mail hop. Closed controls pass.
// Open holes fail — that is the finding, not a flake.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { applyMail, executeMailGrant, freezeMail } from "../../../shared/effect_mail.js";
import { EFFECT_TYPE } from "../../../shared/effect_grant.js";
import {
  MAIL_STATES,
  issueMailTicket,
  mailApplierApply,
  mailApplierConfirm,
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

function catalogFor(to = "alice@example.com") {
  return {
    source: "test",
    rows: [
      {
        label: "Mail0",
        role_id: 0,
        description: "Send an approved notice.",
        envelope: "WriteCapable",
        authority_boundary: true,
        project: "local",
        approval: "require_approval",
        egress: [{ audience: "mail", slot: "ops-notice", from: "gas@example.com", to, scopes: ["mail.send"] }],
      },
    ],
  };
}

const GRANT = "ab".repeat(32);
const GRANT_B = "cd".repeat(32);
const GRANT_C = "ef".repeat(32);
const GRANT_D = "11".repeat(32);

async function boot(dir, { to, holdMs = 0 } = {}) {
  const fake = await startFakeSmtp();
  try {
    const applier = await startMailApplier({
      catalog: catalogFor(to),
      smtp: { host: fake.host, port: fake.port },
      holdMs,
      holdRoot: join(dir, "hold"),
      autoDrain: false,
    });
    return { fake, applier };
  } catch (e) {
    // An open fake SMTP server would keep this file's process alive.
    await fake.close();
    throw e;
  }
}

test("CLOSED: caller To / SMTP / extra keys cannot steer the relay", async () => {
  const dir = await mailHoldDir("fx-mail-adv-closed-");
  const { fake, applier } = await boot(dir);
  try {
    assert.equal(
      (await applyMail({ dest: { slot: "ops-notice" }, subject: "p", body: "b", to: "eve@example.com", grant_id: GRANT, ticketSock: applier.ticketSock })).reason,
      "to_not_allowed",
    );
    const tkt = await issueMailTicket(applier.ticketSock, "ops-notice");
    assert.equal(
      (await mailApplierApply(applier.ticketSock, { ticket: tkt.ticket, grant_id: GRANT, subject: "p", body: "b", extra: 1 })).reason,
      "dest_root_not_allowed",
    );
    assert.equal(fake.messages.length, 0);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CLOSED: SMTP DATA terminator in body is usage; leading-dot lines are stuffed", async () => {
  const dir = await mailHoldDir("fx-mail-adv-dot-");
  const { fake, applier } = await boot(dir);
  try {
    const inject = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "hello\r\n.\r\nRCPT TO:<eve@example.com>\r\nDATA\r\n\r\nsmuggled",
      grant_id: GRANT,
      ticketSock: applier.ticketSock,
    });
    assert.equal(inject.reason, "usage");
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "hello\r\n.hidden",
      grant_id: GRANT_B,
      ticketSock: applier.ticketSock,
    });
    assert.equal(held.ok, true);
    await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT_B, digest: held.digest });
    await applier.drain();
    const recipients = fake.messages.flatMap((m) => m.to);
    assert.equal(recipients.includes("eve@example.com"), false);
    assert.equal(fake.messages.length, 1);
    assert.equal(fake.messages[0].to.join(","), "alice@example.com");
    assert.match(fake.messages[0].data, /\r\n\.\.hidden/);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CLOSED: confirm on the apply sock is operator_only; digest is not enough", async () => {
  const dir = await mailHoldDir("fx-mail-adv-confirm-");
  const { fake, applier } = await boot(dir);
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "hold-then-confirm",
      grant_id: GRANT_C,
      ticketSock: applier.ticketSock,
    });
    const stolen = await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT_C, digest: held.digest });
    assert.equal(stolen.reason, "operator_only");
    await applier.drain();
    assert.equal(fake.messages.length, 0);
    const applyOnConfirm = await mailApplierApply(applier.confirmSock, {
      ticket: "tkt_x",
      grant_id: GRANT_C,
      subject: "x",
      body: "y",
    });
    assert.equal(applyOnConfirm.reason, "apply_only");
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CLOSED: applyMail + confirm on apply sock cannot send (no executeMailGrant)", async () => {
  const dir = await mailHoldDir("fx-mail-adv-nogrant-");
  const { fake, applier } = await boot(dir);
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "no-ledger",
      grant_id: GRANT_D,
      ticketSock: applier.ticketSock,
    });
    await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT_D, digest: held.digest });
    await applier.drain();
    assert.equal(fake.messages.length, 0);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CLOSED: expired executeMailGrant does not hold; apply sock cannot confirm a raw hold", async () => {
  const dir = await mailHoldDir("fx-mail-adv-exp-");
  const { fake, applier } = await boot(dir);
  try {
    const dest = { slot: "ops-notice" };
    const frozen = freezeMail({ dest, subject: "pub", body: "expired" });
    const expired = await executeMailGrant({
      grant: {
        command_id: "C-exp",
        dest,
        approval: "approved",
        valid_until: 1,
        grant_id: GRANT,
        effect_type: EFFECT_TYPE.mailSend,
        manifest: frozen.manifest,
        effect_id: frozen.hash,
      },
      subject: "pub",
      body: "expired",
      ticketSock: applier.ticketSock,
      consumeGrant: () => {
        throw new Error("should not consume");
      },
    });
    assert.equal(expired.reason, "grant_expired");
    const raw = await applyMail({
      dest,
      subject: "pub",
      body: "expired",
      grant_id: GRANT,
      ticketSock: applier.ticketSock,
    });
    assert.equal(raw.status, MAIL_STATES.held);
    const stolen = await mailApplierConfirm(applier.ticketSock, { grant_id: GRANT, digest: raw.digest });
    assert.equal(stolen.reason, "operator_only");
    await applier.drain();
    assert.equal(fake.messages.length, 0);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("NOTE: confirm.sock stays beside applier.sock; CONFIRM_PEER_UID equal to this uid is not a uid boundary", async () => {
  const dir = await mailHoldDir("fx-mail-adv-sock-");
  const { fake, applier } = await boot(dir);
  try {
    if (process.platform === "linux") {
      assert.equal(applier.ticketSock, join(applier.holdRoot, "applier.sock"));
      assert.equal(applier.confirmSock, join(applier.holdRoot, "confirm.sock"));
    }
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "adjacent-confirm",
      grant_id: GRANT,
      ticketSock: applier.ticketSock,
    });
    const confirmed = await mailApplierConfirm(applier.confirmSock, { grant_id: GRANT, digest: held.digest });
    assert.equal(confirmed.status, MAIL_STATES.confirmed);
    await applier.drain();
    assert.equal(fake.messages.length, 1);
  } finally {
    await applier.close();
    await fake.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("NOTE: catalog swap does not rewrite a confirmed hold (freeze-at-reserve)", async () => {
  const dir = await mailHoldDir("fx-mail-adv-cat-");
  const holdRoot = join(dir, "hold");
  const fake1 = await startFakeSmtp();
  const first = await startMailApplier({
    catalog: catalogFor("alice@example.com"),
    smtp: { host: fake1.host, port: fake1.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
  });
  try {
    const held = await applyMail({
      dest: { slot: "ops-notice" },
      subject: "pub",
      body: "frozen-to",
      grant_id: GRANT,
      ticketSock: first.ticketSock,
    });
    await mailApplierConfirm(first.confirmSock, { grant_id: GRANT, digest: held.digest });
  } finally {
    await first.close();
    await fake1.close();
  }
  const fake2 = await startFakeSmtp();
  const second = await startMailApplier({
    catalog: catalogFor("bob@example.com"),
    smtp: { host: fake2.host, port: fake2.port },
    holdMs: 0,
    holdRoot,
    autoDrain: false,
  });
  try {
    const drained = await second.drain();
    assert.equal(drained[0]?.status, MAIL_STATES.receipted);
    assert.equal(fake2.messages[0].to.join(","), "alice@example.com");
  } finally {
    await second.close();
    await fake2.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("CLOSED: effect_mail.js still does not call confirm", () => {
  const adapter = readFileSync(new URL("../../../shared/effect_mail.js", import.meta.url), "utf8");
  assert.equal(adapter.includes("mailApplierConfirm"), false);
  assert.equal(adapter.includes("/confirm"), false);
  const broker = readFileSync(new URL("../broker.js", import.meta.url), "utf8");
  assert.equal(/smtp/i.test(broker), false);
  assert.equal(broker.includes("executeMailGrant"), false);
  assert.equal(broker.includes("applyMail"), false);
});
