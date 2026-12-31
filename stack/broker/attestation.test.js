// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { TpmAttestor, attestationFromEnv, codeDigest, measureStart, policyDigest, startMeasurements } from "./attestation.js";
import { fakeTpm } from "./test_support.js";
import { Challenges, judgeAttestation } from "../witness/attestation.js";
import { akKeyId, parsePublic, replayPcr } from "../shared/tpm_attest.js";

const digest = (s) => `sha256:${createHash("sha256").update(s).digest("hex")}`;

function witnessLedger(tpm, pins) {
  return { attestation: { pcr: 15, ak: { key_id: akKeyId(tpm.ak.publicKey), public: tpm.akPublic.toString("base64"), trust: "owner-pinned" }, pins, catalog_anchors: null } };
}

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "attest-"));
  return Promise.resolve(fn(dir)).finally(() => rmSync(dir, { recursive: true, force: true }));
}

const START = [
  { component: "code", digest: digest("code") },
  { component: "axis_policy", digest: digest("policy") },
  { component: "lease_limits", digest: digest("limits") },
];

test("a quote over the measured PCR satisfies the witness; a code change is measured before the next quote", async () => {
  await withDir(async (dir) => {
    const tpm = fakeTpm();
    let code = digest("code");
    const measured = [];
    const attestor = new TpmAttestor({
      akPublic: tpm.akPublic,
      eventLog: join(dir, "events.jsonl"),
      tools: tpm,
      watch: async () => [{ component: "code", digest: code }],
      onMeasured: (m) => measured.push(m),
    });
    await attestor.open();
    const m = await attestor.measure(START);
    assert.equal(m.gen, 1);
    assert.equal(m.pcr_value, (await tpm.pcrRead(15)));
    const pins = { code: [digest("code")], axis_policy: [digest("policy")], lease_limits: [digest("limits")] };
    const ledger = witnessLedger(tpm, pins);
    const challenges = new Challenges();
    const judge = async () => {
      const { nonce } = challenges.issue("L", 100);
      const att = await attestor.quote(nonce, "ab".repeat(32));
      return judgeAttestation(ledger, { ledgerId: "L", bodyHash: "ab".repeat(32), attestation: att, challenges, now: 100 });
    };
    assert.equal((await judge()).alarm, "measurement_incomplete", "no catalog was measured in this start");

    code = digest("patched");
    const after = await judge();
    assert.equal(after.alarm, "measurement_unpinned");
    assert.match(after.detail, /^code /);
    assert.equal(measured.length, 1);
    assert.equal(measured[0].remeasured, true);
    assert.equal(attestor.events.filter((e) => e.component === "code").length, 2);
  });
});

test("open refuses a PCR something else extended, drops a line whose extend never happened, and starts over at a reset", async () => {
  await withDir(async (dir) => {
    const tpm = fakeTpm();
    const log = join(dir, "events.jsonl");
    const make = () => new TpmAttestor({ akPublic: tpm.akPublic, eventLog: log, tools: tpm });
    const a = make();
    await a.open();
    await a.measure(START);
    assert.equal((await make().open()).events, 3);

    appendFileSync(log, `${JSON.stringify({ gen: 2, component: "code", digest: digest("never extended") })}\n`);
    const recovered = await make().open();
    assert.equal(recovered.dropped, 1);
    assert.equal(readFileSync(log, "utf8").trim().split("\n").length, 3);

    await tpm.pcrExtend(15, "11".repeat(32));
    await assert.rejects(make().open(), /something else extended it/);

    tpm.pcrs.clear();
    assert.equal((await make().open()).events, 0);
    assert.equal(readFileSync(log, "utf8"), "");

    tpm.missing = true;
    await assert.rejects(make().open(), /not loaded/);
    tpm.missing = false;
    const other = fakeTpm();
    await assert.rejects(new TpmAttestor({ akPublic: other.akPublic, eventLog: log, tools: tpm }).open(), /not GAS_ATTEST_AK_PUB_FILE's/);
  });
});

function recordingSink() {
  const events = [];
  return { events, emit: (e) => events.push(e), health: () => ({ dropped: 0 }) };
}

function policyTree(dir) {
  const stack = join(dir, "stack");
  for (const d of ["broker", "shared", "gateway"]) mkdirSync(join(stack, d), { recursive: true });
  writeFileSync(join(stack, "broker", "a.js"), "broker\n");
  writeFileSync(join(stack, "shared", "b.js"), "shared\n");
  writeFileSync(join(stack, "gateway", "c d.js"), "gateway\n");
  writeFileSync(join(stack, "package.json"), "{}\n");
  const policies = join(dir, "policies");
  mkdirSync(policies);
  for (const f of ["axis-policy-readonly.yaml", "axis-policy-execlocal.yaml", "axis-capabilities.yaml", "lease-limits.yaml"]) writeFileSync(join(policies, f), `${f}\n`);
  writeFileSync(join(dir, "catalog.json"), "{}\n");
  return { stack, env: { AXIS_POLICY_DIR: policies, AXIS_CATALOG: join(dir, "catalog.json"), BROKER_AUDIT_DB: join(dir, "audit.db") } };
}

test("measureStart records the four measurements and the PCR; production refuses without the AK, dev records why it is unattested", async () => {
  await withDir(async (dir) => {
    const tpm = fakeTpm();
    const { stack, env } = policyTree(dir);
    writeFileSync(join(dir, "ak.pub"), tpm.akPublic);
    const attestEnv = { ...env, GAS_ATTEST: "tpm", GAS_ATTEST_AK_PUB_FILE: join(dir, "ak.pub") };
    const handed = [];
    const checkpointer = { attest: (a) => handed.push(a) };

    const sink = recordingSink();
    const attestor = await measureStart({ sink, env: attestEnv, checkpointer, production: true, tools: tpm, stackDir: stack });
    assert.ok(attestor);
    const [rec] = sink.events;
    assert.equal(rec.event, "broker.attestation.measured");
    assert.deepEqual(Object.keys(rec.components), ["code", "catalog", "axis_policy", "lease_limits"]);
    assert.equal(rec.components.code, codeDigest(stack).digest);
    assert.equal(rec.pcr_value, await tpm.pcrRead(15));
    assert.equal(handed[0].attestor, attestor);

    tpm.missing = true;
    await assert.rejects(measureStart({ sink: recordingSink(), env: attestEnv, checkpointer, production: true, tools: tpm, stackDir: stack }), /attestation: .*not loaded/);
    await assert.rejects(measureStart({ sink: recordingSink(), env, checkpointer, production: true, tools: tpm, stackDir: stack }), /attestation: production needs GAS_ATTEST=tpm/, "production with attestation off");

    const dev = recordingSink();
    assert.equal(await measureStart({ sink: dev, env: attestEnv, checkpointer, production: false, tools: tpm, stackDir: stack }), null);
    assert.equal(dev.events[0].event, "broker.attestation.unattested");
    assert.match(dev.events[0].reason, /not loaded/);
    assert.equal(handed.at(-1).attestor, null);
    assert.match(handed.at(-1).reason, /attestation failed/);
  });
});

test("a catalog or policy edited while the broker runs is extended into the PCR before the next quote", async () => {
  await withDir(async (dir) => {
    const tpm = fakeTpm();
    const { stack, env } = policyTree(dir);
    writeFileSync(join(dir, "ak.pub"), tpm.akPublic);
    const measured = [];
    const { attestor } = attestationFromEnv(
      { ...env, GAS_ATTEST: "tpm", GAS_ATTEST_AK_PUB_FILE: join(dir, "ak.pub") },
      { dbPath: join(dir, "audit.db"), tools: tpm, stackDir: stack, onMeasured: (m) => measured.push(m) },
    );
    await attestor.open();
    await attestor.measure(startMeasurements(env, { stackDir: stack }));
    await attestor.quote("00".repeat(32), "ab".repeat(32));
    assert.equal(measured.length, 0, "nothing changed");

    writeFileSync(join(dir, "catalog.json"), '{"edited": true}\n');
    writeFileSync(join(dir, "policies", "lease-limits.yaml"), "edited\n");
    const q = await attestor.quote("11".repeat(32), "ab".repeat(32));
    assert.deepEqual(Object.keys(measured[0].components).sort(), ["catalog", "lease_limits"]);
    assert.equal(measured[0].gen, 1, "the same start");
    assert.deepEqual(q.events.map((e) => e.component), ["code", "catalog", "axis_policy", "lease_limits", "catalog", "lease_limits"]);
    assert.equal(replayPcr(q.events).toString("hex"), await tpm.pcrRead(15));
    assert.equal(readFileSync(join(dir, "attest-events.jsonl"), "utf8").trim().split("\n").length, 6, "the log next to the ledger");
  });
});

test("the code digest is the documented sha256sum pipeline over the release's paths", async () => {
  await withDir(async (dir) => {
    const { stack } = policyTree(dir);
    writeFileSync(join(stack, "shared", "left-behind.db"), "a local ledger\n");
    const shell = execFileSync(
      "bash",
      ["-c", "cd \"$1\" && find stack/approver stack/broker stack/gateway stack/isolation_sandbox/client stack/mcp_launcher stack/package-lock.json stack/package.json stack/scripts stack/shared -type f ! -name '*.db' ! -name '*.db-wal' ! -name '*.db-shm' ! -name '*.wallet.json' ! -name '*.state' -print0 2>/dev/null | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | cut -d' ' -f1", "_", dir],
      { encoding: "utf8" },
    ).trim();
    assert.equal(codeDigest(stack).digest, `sha256:${shell}`);
    assert.equal(codeDigest(stack).files, 4);
    writeFileSync(join(stack, "gateway", "c d.js"), "patched\n");
    assert.notEqual(codeDigest(stack).digest, `sha256:${shell}`);
  });
});

test("the AK key id is the SPKI digest the witness pins", () => {
  const tpm = fakeTpm();
  assert.equal(akKeyId(parsePublic(tpm.akPublic).key), akKeyId(tpm.ak.publicKey));
});

test("the admission rules are part of what is measured", async () => {
  await withDir(async (dir) => {
    const { env } = policyTree(dir);
    const rules = join(dir, "rules.yaml");
    writeFileSync(rules, "rules: [a, b]\n");
    const before = policyDigest({ ...env, ADMISSION_RULES: rules });
    assert.notEqual(before, policyDigest(env), "the file ADMISSION_RULES names, else the installed one");
    writeFileSync(rules, "rules: [a]\n");
    assert.notEqual(policyDigest({ ...env, ADMISSION_RULES: rules }), before);
  });
});

test("GAS_ATTEST_PCR takes only a PCR a reboot alone resets", () => {
  const tpm = fakeTpm();
  for (const pcr of [7, 16, 23]) assert.throws(() => new TpmAttestor({ akPublic: tpm.akPublic, eventLog: "unused", tools: tpm, pcr }), /8 to 15/);
});

test("an extend the TPM refused leaves no event, one it took before failing keeps it, and the next quote replays either way", async () => {
  await withDir(async (dir) => {
    const tpm = fakeTpm();
    const log = join(dir, "events.jsonl");
    let code = digest("code");
    const attestor = new TpmAttestor({ akPublic: tpm.akPublic, eventLog: log, tools: tpm, watch: async () => [{ component: "code", digest: code }] });
    await attestor.open();
    await attestor.measure(START);
    const { pcrExtend, pcrRead } = tpm;
    const lines = () => readFileSync(log, "utf8").trim().split("\n").length;
    const replays = async () => {
      const q = await attestor.quote("00".repeat(32), "ab".repeat(32));
      assert.equal(replayPcr(q.events).toString("hex"), await pcrRead.call(tpm, 15));
      assert.equal(q.events.filter((e) => e.component === "code").at(-1).digest, code);
    };

    code = digest("second");
    tpm.pcrExtend = async () => { throw new Error("tpm2_pcrextend: busy"); };
    await assert.rejects(attestor.quote("00".repeat(32), "ab".repeat(32)), /busy/);
    assert.equal(lines(), 3, "the event it did not take is gone");
    tpm.pcrExtend = pcrExtend;
    await replays();
    assert.equal(lines(), 4);

    code = digest("third");
    tpm.pcrExtend = async (...a) => { await pcrExtend.apply(tpm, a); throw new Error("timed out"); };
    tpm.pcrRead = async () => { throw new Error("tpm2_pcrread: busy"); };
    await assert.rejects(attestor.state(), /timed out/);
    Object.assign(tpm, { pcrExtend, pcrRead });
    await replays();
    assert.equal(lines(), 5, "taken once, though the call failed");
    assert.equal((await new TpmAttestor({ akPublic: tpm.akPublic, eventLog: log, tools: tpm }).open()).events, 5);
  });
});

test("a last line cut short is dropped, and after a reboot the log starts over whatever it holds", async () => {
  await withDir(async (dir) => {
    const tpm = fakeTpm();
    const log = join(dir, "events.jsonl");
    const make = () => new TpmAttestor({ akPublic: tpm.akPublic, eventLog: log, tools: tpm });
    const a = make();
    await a.open();
    await a.measure(START);
    appendFileSync(log, '{"gen":2,"component":"co');
    const b = make();
    assert.equal((await b.open()).events, 3);
    await b.measure(START);
    assert.equal((await make().open()).events, 6);

    writeFileSync(log, `not json\n${readFileSync(log, "utf8")}`);
    await assert.rejects(make().open(), /line 1 is not an event/);
    tpm.pcrs.clear();
    assert.equal((await make().open()).events, 0);
    assert.equal(readFileSync(log, "utf8"), "");
    rmSync(log);
    assert.equal((await make().open()).events, 0);
    assert.equal(existsSync(log), true);
  });
});
