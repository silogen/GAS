// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Attested checkpoints end to end on a software TPM (swtpm), with the real
// tpm2-tools: install_attestation_key.sh makes the AK under the EK, the
// witness checks the EK certificate and the credential round trip, the
// broker measures itself into PCR 15 and quotes it with every checkpoint, and
// a catalog changed without a new signed manifest is refused.
//
// Skipped without swtpm and tpm2-tools; CI sets GAS_REQUIRE_SWTPM=1, which
// makes their absence a failure.

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

import { startBroker } from "./server.js";
import { authorityFixture } from "../shared/authority_test_support.js";
import { writeSoftwareKey } from "../shared/ledger_signer.js";
import { confirmAk, enrollAk, pinMeasurements } from "../witness/attestation.js";
import { enroll } from "../witness/core.js";
import { WitnessStore } from "../witness/store.js";
import { createWitness } from "../witness/witnessd.mjs";

const run = promisify(execFile);
const HERE = fileURLToPath(new URL(".", import.meta.url));
const INSTALL = join(HERE, "../platforms/halo/install_attestation_key.sh");
const PINS = join(HERE, "../scripts/attestation_pins.mjs");
const VERIFY = join(HERE, "../scripts/ledger_checkpoint.mjs");
const TOOLS = ["swtpm", "swtpm_setup", "swtpm_localca", "tpm2_createek", "tpm2_createak", "tpm2_quote", "tpm2_checkquote", "tpm2_pcrextend", "tpm2_activatecredential", "openssl", "xxd"];
const missing = TOOLS.filter((t) => spawnSync("sh", ["-c", `command -v ${t}`]).status !== 0);
const required = process.env.GAS_REQUIRE_SWTPM === "1";
const skip = process.platform !== "linux" || (missing.length > 0 && !required) ? `needs ${missing.join(", ") || "linux"}` : false;

async function freePort() {
  const s = net.createServer();
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}

/** A fresh swtpm with an EK certificate from its own local CA; stopped when the test ends. */
async function softwareTpm(t, dir) {
  const ca = join(dir, "ca");
  mkdirSync(ca);
  mkdirSync(join(dir, "state"));
  writeFileSync(join(dir, "localca.options"), "--platform-manufacturer GAS\n--platform-version 2.1\n--platform-model swtpm\n");
  writeFileSync(
    join(dir, "localca.conf"),
    `statedir = ${ca}\nsigningkey = ${ca}/signkey.pem\nissuercert = ${ca}/issuercert.pem\ncertserial = ${ca}/certserial\n`,
  );
  const localca = spawnSync("sh", ["-c", "command -v swtpm_localca"], { encoding: "utf8" }).stdout.trim();
  writeFileSync(
    join(dir, "setup.conf"),
    `create_certs_tool = ${localca}\ncreate_certs_tool_config = ${join(dir, "localca.conf")}\ncreate_certs_tool_options = ${join(dir, "localca.options")}\nactive_pcr_banks = sha256\n`,
  );
  const setup = spawnSync(
    "swtpm_setup",
    ["--tpm2", "--tpmstate", join(dir, "state"), "--create-ek-cert", "--config", join(dir, "setup.conf"), "--pcr-banks", "sha256", "--overwrite"],
    { encoding: "utf8" },
  );
  assert.equal(setup.status, 0, `swtpm_setup: ${setup.stdout}${setup.stderr}`);
  const cas = [join(ca, "issuercert.pem"), join(ca, "swtpm-localca-rootca-cert.pem")];
  // swtpm takes the port and the next one; another process may hold either, so a few tries.
  for (let attempt = 0; attempt < 5; attempt += 1) {
    const port = await freePort();
    if (port >= 65535) continue;
    const swtpm = spawn(
      "swtpm",
      ["socket", "--tpm2", "--tpmstate", `dir=${join(dir, "state")}`, "--server", `type=tcp,port=${port},bindaddr=127.0.0.1`, "--ctrl", `type=tcp,port=${port + 1},bindaddr=127.0.0.1`, "--flags", "not-need-init,startup-clear"],
      { stdio: "ignore" },
    );
    let exited = false;
    swtpm.on("exit", () => {
      exited = true;
    });
    const tcti = `swtpm:host=127.0.0.1,port=${port}`;
    const env = { ...process.env, TPM2TOOLS_TCTI: tcti };
    for (let i = 0; i < 50 && !exited; i += 1) {
      if (spawnSync("tpm2_getcap", ["properties-fixed"], { env }).status === 0) {
        t.after(() => swtpm.kill());
        return { tcti, env, cas };
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    swtpm.kill();
  }
  assert.fail("swtpm did not answer on any port tried");
}

async function withWitness(t, dir) {
  const store = new WitnessStore(join(dir, "witness"));
  store.initKey();
  const server = createServer(createWitness({ store, maxSilenceS: 900 }).handle);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => new Promise((r) => server.close(r)));
  return { store, url: `http://127.0.0.1:${server.address().port}`, pub: join(dir, "witness", "witness-key.pub.pem") };
}

test("on a software TPM the witness cosigns attested checkpoints, then refuses a start whose catalog no manifest signed", { skip, timeout: 180_000 }, async (t) => {
  assert.deepEqual(missing, [], `GAS_REQUIRE_SWTPM=1 and these are missing: ${missing.join(", ")}`);
  const dir = mkdtempSync(join(tmpdir(), "gas-swtpm-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const tpm = await softwareTpm(t, dir);
  const etc = join(dir, "etc");

  const installed = spawnSync("bash", [INSTALL, "gas-broker", "--dir", etc], { env: tpm.env, encoding: "utf8" });
  assert.equal(installed.status, 0, installed.stderr);
  assert.match(installed.stdout, /self-test: a quote of PCR 15 verifies/);
  assert.match(installed.stdout, /EK certificate/);

  const w = await withWitness(t, dir);
  const f = authorityFixture(t);
  const keyFile = join(dir, "desk.key");
  const { publicKeyPem } = writeSoftwareKey(keyFile);
  const env = {
    ...f.env,
    LEDGER_SIGNER: "software",
    LEDGER_SIGNING_KEY_FILE: keyFile,
    LEDGER_WITNESS_URL: w.url,
    LEDGER_WITNESS_PUBKEY_FILE: w.pub,
    GAS_ATTEST: "tpm",
    GAS_ATTEST_AK_PUB_FILE: join(etc, "attest-ak.pub"),
    TPM2TOOLS_TCTI: tpm.tcti,
  };
  const dbPath = join(dir, "audit.db");
  let starts = 0;
  const once = async (check = () => {}) => {
    starts += 1;
    const broker = await startBroker({ dbPath, gatewaySocket: join(dir, `gateway-${starts}.sock`), env });
    const health = broker.checkpointer.health();
    await check(health);
    await broker.close();
    return health;
  };

  const first = await once();
  assert.equal(first.attested, true);
  const ledgerId = first.ledger_id;
  enroll(w.store, { ledgerId, publicKeyPem, desk: "swtpm", by: "it-test" });

  const pins = JSON.parse((await run(process.execPath, [PINS, "--policies", f.policies])).stdout);
  pinMeasurements(w.store, {
    ledgerId,
    code: [pins.code],
    axisPolicy: [pins.axis_policy],
    leaseLimits: [pins.lease_limits],
    anchors: JSON.parse(readFileSync(f.anchorsPath, "utf8")),
    by: "it-test",
  });
  const { credential, trust } = enrollAk(w.store, {
    ledgerId,
    akPublic: readFileSync(join(etc, "attest-ak.pub")),
    ekPublic: readFileSync(join(etc, "attest-ek.pub")),
    ekCert: readFileSync(join(etc, "attest-ek.crt")),
    ekCas: tpm.cas.map((p) => readFileSync(p)),
    by: "it-test",
  });
  assert.equal(trust, "ek-certified");
  writeFileSync(join(dir, "attest-ak.credential"), credential);
  const activated = spawnSync("bash", [INSTALL, "--activate", join(dir, "attest-ak.credential")], { env: tpm.env, encoding: "utf8" });
  assert.equal(activated.status, 0, activated.stderr);
  const secretHex = activated.stdout.match(/^secret: ([0-9a-f]{64})$/m)?.[1];
  assert.ok(secretHex, "the activation printed the secret");
  assert.equal(confirmAk(w.store, { ledgerId, secretHex, by: "it-test" }).trust, "ek-certified");

  const second = await once();
  assert.equal(second.refused, null);
  const latest = w.store.latest(ledgerId);
  assert.equal(latest.attestation.status, "attested");
  assert.equal(latest.attestation.trust, "ek-certified");
  assert.equal(latest.attestation.generation, 2);
  assert.deepEqual(latest.attestation.measurements, { code: pins.code, catalog: latest.attestation.measurements.catalog, axis_policy: pins.axis_policy, lease_limits: pins.lease_limits });
  const pcr = spawnSync("tpm2_pcrread", ["sha256:15"], { env: tpm.env, encoding: "utf8" }).stdout;
  assert.match(pcr, new RegExp(`0x${latest.attestation.pcr_value}`, "i"));

  f.tamperCatalog((doc) => {
    doc.description = "edited after the manifest was signed";
  });
  await once(async (h) => {
    assert.equal(h.refused?.alarm, "catalog_unsigned");
  });
  assert.equal(latest.body.reason, "stop");
  assert.equal(w.store.latest(ledgerId).seq, latest.seq, "nothing after the edit is cosigned");
  assert.ok(w.store.alarms({ ledgerId }).some((a) => a.alarm === "catalog_unsigned"));

  const verified = await run(process.execPath, [VERIFY, "verify"], {
    env: { ...process.env, AUDIT_DB: dbPath, LEDGER_WITNESS_URL: w.url, LEDGER_WITNESS_PUBKEY_FILE: w.pub },
  }).catch((e) => e);
  const report = JSON.parse(verified.stdout).attestation;
  assert.ok(report.counts.attested >= 2, JSON.stringify(report));
  assert.ok(report.runs.some((r) => r.verdict === "attested" && r.trust === "ek-certified"));
  assert.equal(report.runs.at(-1).verdict, "not_witnessed");
});
