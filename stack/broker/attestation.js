// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The desk side of attested checkpoints. Before the broker serves a call it
// measures what it runs under into one PCR and logs each measurement:
//
//   code          the installed broker and gateway code (codeDigest below)
//   catalog       the catalog in force, with the signed authority manifest
//                 that names it
//   axis_policy   the envelope policies, AXIS capabilities and admission
//                 rules (policyDigest)
//   lease_limits  the lease limits file
//
// Each start is a generation: its four measurements are extended into the
// PCR in that order (shared/tpm_attest.js). The PCR is one of 8-15, which
// only a reboot resets: after a measurement no one can return the PCR to a
// value without it, so a start under unpinned code or an unsigned catalog
// stays visible to every quote until the desk reboots. GAS_ATTEST_PCR
// defaults to 15 (systemd's "system identity" PCR, which systemd extends only
// when booted from a unified kernel image; GAS refuses to start if anything
// else extended it). PCR 16 stays the policy-digest demo's (resettable).
//
// With each checkpoint the witness sends a nonce and the broker answers with
// a quote over the PCR by the attestation key (install_attestation_key.sh),
// the qualifying data binding that nonce to the checkpoint, and this boot's
// event log. Before each quote all four are taken again; a change (a catalog
// or policy edited while the broker runs, changed code) is extended into the
// PCR first, so that quote shows it. Each checkpoint also names what it was
// made under (state()), so a quote from a later start does not vouch for it.
//
// What this proves, and what it does not: the TPM signs what was extended,
// and an extend cannot be undone before a reboot. The measuring is done by
// this code as it starts. Code that was changed together with what measures
// it can report the pinned digests instead; and nothing here sees the broker
// after it measured (a live compromise is out of scope). THREAT_MODEL.md.
//
//   GAS_ATTEST              tpm | off (unset = off; production requires tpm)
//   GAS_ATTEST_AK_HANDLE    0x81010022, the persistent attestation key
//   GAS_ATTEST_AK_PUB_FILE  its TPM2B_PUBLIC, as install_attestation_key.sh wrote it
//   GAS_ATTEST_PCR          15
//   GAS_ATTEST_EVENT_LOG    <ledger dir>/attest-events.jsonl: this boot's measurements
//   TPM2TOOLS_TCTI          passed to tpm2-tools (swtpm in tests)

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { closeSync, existsSync, fstatSync, fsyncSync, ftruncateSync, lstatSync, mkdtempSync, openSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { authorityConfigured } from "../shared/authority_manifest.js";
import { authorityFilePaths } from "../shared/authority_files.js";
import { canonicalJson } from "../shared/canonical_json.js";
import { catalogPathFromEnv } from "../shared/gas_profile.js";
import { leaseLimitsPath } from "../shared/lease_limits.js";
import { policyDir } from "../shared/envelope_policy.js";
import { digestFile } from "../shared/policy_digest.js";
import { rulesPathFromEnv } from "../shared/policy_versions.js";
import { akKeyId, parsePublic, qualifyingData, replayPcr, eventExtension } from "../shared/tpm_attest.js";

export const DEFAULT_AK_HANDLE = "0x81010022";
export const DEFAULT_PCR = 15;
export const STACK_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");
/** What the broker and the gateway load, under stack/. */
export const CODE_PATHS = Object.freeze([
  "approver",
  "broker",
  "gateway",
  "isolation_sandbox/client",
  "mcp_launcher",
  "package-lock.json",
  "package.json",
  "scripts",
  "shared",
]);
const POLICY_FILES = ["envelope/ReadOnly", "envelope/ExecuteLocal", "envelope/WriteCapable", "axis-capabilities"];
const ZERO = "0".repeat(64);

const sha256hex = (b) => createHash("sha256").update(b).digest("hex");

/** What install_service_accounts.sh leaves out of /opt/gas/stack: ledgers and local state. */
const NOT_INSTALLED = /\.(db|db-wal|db-shm|wallet\.json|state)$/;

function walk(root, rel, out) {
  const path = join(root, rel);
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st) return;
  if (st.isFile()) {
    if (!NOT_INSTALLED.test(rel)) out.push(rel);
  } else if (st.isDirectory()) for (const name of readdirSync(path)) walk(root, join(rel, name), out);
}

/**
 * The code digest: SHA-256 of a sha256sum listing of every regular file in
 * CODE_PATHS, paths from the stack's parent and in byte order, as the release
 * lists its files in SHA256SUMS. From a release's top directory the same is
 *   find stack/approver stack/broker ... -type f ! -name '*.db' ... -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum
 * (scripts/attestation_pins.mjs prints it for a tree). Installed dependencies
 * (node_modules) are pinned only through package-lock.json, not measured.
 */
export function codeDigest(stackDir = STACK_DIR) {
  const top = dirname(stackDir);
  const files = [];
  for (const p of CODE_PATHS) walk(top, relative(top, join(stackDir, p)), files);
  files.sort((a, b) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const listing = files.map((f) => `${sha256hex(readFileSync(join(top, f)))}  ${f}\n`).join("");
  return { digest: `sha256:${sha256hex(listing)}`, files: files.length };
}

/** The envelope policies, AXIS capabilities and admission rules, as one digest over their names and digests. */
export function policyDigest(env = process.env) {
  const paths = authorityFilePaths(env);
  const files = {};
  for (const name of POLICY_FILES) {
    const path = paths.get(name);
    files[name] = existsSync(path) ? digestFile(path) : null;
  }
  const rules = rulesPathFromEnv(env);
  files["admission-rules"] = existsSync(rules) ? digestFile(rules) : null;
  return `sha256:${sha256hex(canonicalJson(files))}`;
}

/** The four measurements of a start, in the order they are extended. Throws when one cannot be taken. */
export function startMeasurements(env = process.env, { stackDir = STACK_DIR } = {}) {
  const catalogPath = catalogPathFromEnv(env);
  let evidence = null;
  if (authorityConfigured(env)) {
    const manifest = String(env.GAS_AUTHORITY_MANIFEST).trim();
    evidence = { manifest: readFileSync(manifest).toString("base64"), signature: readFileSync(`${manifest}.sig`).toString("base64") };
  }
  const limits = leaseLimitsPath(policyDir(env));
  if (!existsSync(limits)) throw new Error(`no lease limits at ${limits}`);
  return [
    { component: "code", digest: codeDigest(stackDir).digest },
    { component: "catalog", digest: digestFile(catalogPath), evidence },
    { component: "axis_policy", digest: policyDigest(env) },
    { component: "lease_limits", digest: digestFile(limits) },
  ];
}

function run(bin, args, env, timeoutMs = 20_000) {
  return new Promise((resolvePromise, reject) => {
    execFile(bin, args, { env, timeout: timeoutMs, maxBuffer: 1 << 20 }, (err, stdout, stderr) => {
      if (err) reject(new Error(`${bin} ${args[0] ?? ""}: ${String(stderr || err.message).trim().split("\n").pop()}`));
      else resolvePromise(String(stdout));
    });
  });
}

/** The tpm2-tools this needs, behind one object so tests can stand in for them. */
export function tpmTools({ env: settings = process.env, bin = "" } = {}) {
  const tool = (name) => (bin ? join(bin, name) : name);
  const tcti = String(settings.TPM2TOOLS_TCTI || "").trim();
  const env = tcti ? { ...process.env, TPM2TOOLS_TCTI: tcti } : process.env;
  return {
    async pcrRead(pcr) {
      const out = await run(tool("tpm2_pcrread"), [`sha256:${pcr}`], env);
      const m = out.match(new RegExp(`^\\s*${pcr}\\s*:\\s*0x([0-9A-Fa-f]{64})`, "m"));
      if (!m) throw new Error(`tpm2_pcrread: no sha256 PCR ${pcr} in its answer`);
      return m[1].toLowerCase();
    },
    async pcrExtend(pcr, hex) {
      await run(tool("tpm2_pcrextend"), [`${pcr}:sha256=${hex}`], env);
    },
    async readPublic(handle) {
      const dir = mkdtempSync(join(tmpdir(), "gas-ak-"));
      try {
        await run(tool("tpm2_readpublic"), ["-c", handle, "-o", join(dir, "ak.pub")], env);
        return readFileSync(join(dir, "ak.pub"));
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
    async quote(handle, pcr, qualifyingHex) {
      const dir = mkdtempSync(join(tmpdir(), "gas-quote-"));
      try {
        const m = join(dir, "quote.msg");
        const s = join(dir, "quote.sig");
        await run(tool("tpm2_quote"), ["-c", handle, "-l", `sha256:${pcr}`, "-q", qualifyingHex, "-g", "sha256", "-m", m, "-s", s, "-o", join(dir, "quote.pcrs")], env);
        return { quote: readFileSync(m), signature: readFileSync(s) };
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}

/** The event log: this boot's measurements, one JSON line each, appended and synced before each extend. */
class EventLog {
  #path;
  events = [];

  constructor(path) {
    this.#path = path;
  }

  /** A last line cut short (a full disk, a power cut) is dropped: a line is extended only once it is whole and synced. */
  load() {
    const text = existsSync(this.#path) ? readFileSync(this.#path, "utf8") : "";
    const lines = text.split("\n").filter(Boolean);
    const events = [];
    for (const [i, line] of lines.entries()) {
      try {
        events.push(JSON.parse(line));
      } catch (e) {
        if (i < lines.length - 1 || text.endsWith("\n")) throw new Error(`${this.#path} line ${i + 1} is not an event: ${e.message}`);
      }
    }
    this.events = events;
    if (text && !text.endsWith("\n")) this.reset(events);
    return this.events;
  }

  reset(events = []) {
    const tmp = `${this.#path}.${process.pid}.tmp`;
    writeFileSync(tmp, events.map((e) => `${JSON.stringify(e)}\n`).join(""), { mode: 0o640 });
    renameSync(tmp, this.#path);
    this.events = [...events];
  }

  append(event) {
    const fd = openSync(this.#path, "a", 0o640);
    const { size } = fstatSync(fd);
    try {
      const line = Buffer.from(`${JSON.stringify(event)}\n`);
      for (let at = 0; at < line.length;) at += writeSync(fd, line, at);
      fsyncSync(fd);
    } catch (e) {
      ftruncateSync(fd, size);
      throw e;
    } finally {
      closeSync(fd);
    }
    this.events.push(event);
  }
}

export class TpmAttestor {
  #tools;
  #handle;
  #pcr;
  #akPublic;
  #log;
  #chain = Promise.resolve();
  #watch;
  #onMeasured;
  #unsure = false;
  keyId;

  constructor({ handle = DEFAULT_AK_HANDLE, pcr = DEFAULT_PCR, akPublic, eventLog, tools = tpmTools(), watch = null, onMeasured = () => {} }) {
    if (!Number.isInteger(pcr) || pcr < 8 || pcr > 15) throw new Error(`GAS_ATTEST_PCR must be 8 to 15, which only a reboot resets; got ${pcr}`);
    this.#tools = tools;
    this.#handle = handle;
    this.#pcr = pcr;
    this.#akPublic = parsePublic(akPublic);
    this.#log = new EventLog(eventLog);
    this.#watch = watch;
    this.#onMeasured = onMeasured;
    this.keyId = akKeyId(this.#akPublic.key);
  }

  get pcr() {
    return this.#pcr;
  }

  get events() {
    return [...this.#log.events];
  }

  #serial(fn) {
    const next = this.#chain.then(fn);
    this.#chain = next.catch(() => {});
    return next;
  }

  /**
   * Check the AK in the TPM is the pinned one, and the event log against the
   * PCR: a PCR at zero starts a new log; one the log does not replay to is
   * refused (something else extended it), except for a last line whose extend
   * never happened.
   */
  open() {
    return this.#serial(async () => {
      const inTpm = parsePublic(await this.#tools.readPublic(this.#handle));
      if (akKeyId(inTpm.key) !== this.keyId) throw new Error(`the key at ${this.#handle} is not GAS_ATTEST_AK_PUB_FILE's`);
      const pcr = await this.#tools.pcrRead(this.#pcr);
      if (pcr === ZERO) {
        // Whatever the log holds is from before the reboot, readable or not.
        this.#log.reset();
        return { pcr_value: pcr, events: 0 };
      }
      this.#log.load();
      return this.#settle(pcr);
    });
  }

  // The log against the PCR: they agree, or the last line was never extended and goes.
  #settle(pcr) {
    const events = this.#log.events;
    if (replayPcr(events).toString("hex") === pcr) return { pcr_value: pcr, events: events.length };
    if (events.length && replayPcr(events.slice(0, -1)).toString("hex") === pcr) {
      this.#log.reset(events.slice(0, -1));
      return { pcr_value: pcr, events: events.length - 1, dropped: 1 };
    }
    throw new Error(`PCR ${this.#pcr} is ${pcr}, which the event log does not replay to: something else extended it (set GAS_ATTEST_PCR, or reboot)`);
  }

  // After an extend that failed, whether the TPM took it is read from the PCR.
  async #resettle() {
    if (!this.#unsure) return;
    this.#settle(await this.#tools.pcrRead(this.#pcr));
    this.#unsure = false;
  }

  async #extend(measurements, gen) {
    for (const m of measurements) {
      const event = { gen, component: m.component, digest: m.digest, ...(m.evidence ? { evidence: m.evidence } : {}), time: Date.now() / 1000 };
      this.#log.append(event);
      try {
        await this.#tools.pcrExtend(this.#pcr, eventExtension(event).toString("hex"));
      } catch (e) {
        this.#unsure = true;
        // If the PCR cannot be read either, the next measurement or quote settles it.
        await this.#resettle().catch(() => {});
        throw e;
      }
    }
    const pcr = await this.#tools.pcrRead(this.#pcr);
    const want = replayPcr(this.#log.events).toString("hex");
    if (pcr !== want) throw new Error(`PCR ${this.#pcr} is ${pcr} after measuring, the event log replays to ${want}`);
    return pcr;
  }

  /** A new generation: extend each measurement and read the PCR back. Returns what was recorded. */
  measure(measurements) {
    return this.#serial(async () => {
      await this.#resettle();
      const gen = this.#gen() + 1;
      const pcr_value = await this.#extend(measurements, gen);
      return { gen, pcr: this.#pcr, pcr_value, ak_key_id: this.keyId, components: Object.fromEntries(measurements.map((m) => [m.component, m.digest])) };
    });
  }

  /** What the broker runs under now, for the checkpoint being made: { gen, pcr_value, components }. A change is extended first. */
  state() {
    return this.#serial(async () => {
      await this.#remeasure();
      const gen = this.#gen();
      const components = {};
      for (const e of this.#log.events) if (e.gen === gen) components[e.component] = e.digest;
      return { gen, pcr_value: replayPcr(this.#log.events).toString("hex"), components };
    });
  }

  #gen() {
    return Math.max(0, ...this.#log.events.map((e) => e.gen));
  }

  async #remeasure() {
    await this.#resettle();
    const changed = this.#watch ? await this.#changed() : [];
    if (!changed.length) return;
    const gen = this.#gen();
    const pcr_value = await this.#extend(changed, gen);
    this.#onMeasured({ gen, pcr: this.#pcr, pcr_value, ak_key_id: this.keyId, components: Object.fromEntries(changed.map((m) => [m.component, m.digest])), remeasured: true });
  }

  /** What the witness needs for this nonce and checkpoint: the quote, its signature and the event log. */
  quote(nonceHex, bodyHashHex) {
    return this.#serial(async () => {
      await this.#remeasure();
      const { quote, signature } = await this.#tools.quote(this.#handle, this.#pcr, qualifyingData(nonceHex, bodyHashHex).toString("hex"));
      return {
        status: "quoted",
        ak_key_id: this.keyId,
        nonce: nonceHex,
        pcr: this.#pcr,
        quote: quote.toString("base64"),
        signature: signature.toString("base64"),
        events: this.#log.events.map(({ time: _t, ...e }) => e),
      };
    });
  }

  async #changed() {
    const now = await this.#watch();
    const gen = this.#gen();
    const last = new Map();
    for (const e of this.#log.events) if (e.gen === gen) last.set(e.component, e.digest);
    return now.filter((m) => last.get(m.component) !== m.digest);
  }
}

/**
 * At start, before the first checkpoint and before any call: measure, record
 * what was measured in the ledger (broker.attestation.measured), and hand the
 * attestor to the checkpointer. Production refuses to start when it cannot;
 * dev runs unattested and records why (broker.attestation.unattested).
 */
export async function measureStart({ sink, env = process.env, dbPath = null, checkpointer = null, production = false, log = () => {}, tools = null, stackDir = STACK_DIR }) {
  if (!checkpointer && !production && !String(env.GAS_ATTEST || "").trim()) return null;
  const record = (event, fields) => {
    const dropped = sink.health().dropped;
    sink.emit({ event, time: Date.now() / 1000, ...fields });
    if (sink.health().dropped !== dropped) throw new Error(`the ledger did not record ${event}`);
  };
  let attestor = null;
  let reason = null;
  try {
    ({ attestor, reason } = attestationFromEnv(env, { dbPath, tools, stackDir, onMeasured: (m) => record("broker.attestation.measured", m) }));
    if (attestor) {
      await attestor.open();
      const m = await attestor.measure(startMeasurements(env, { stackDir }));
      record("broker.attestation.measured", m);
      log(`attestation: start ${m.gen} measured into PCR ${m.pcr}, now ${m.pcr_value} (AK ${m.ak_key_id.slice(0, 16)}…)`);
    }
  } catch (e) {
    if (production) throw new Error(`attestation: ${e.message || e}`);
    attestor = null;
    reason = `attestation failed: ${e.message || e}`;
  }
  if (!attestor && production) throw new Error(`attestation: production needs GAS_ATTEST=tpm (${reason})`);
  if (!attestor) {
    log(`attestation: off, every checkpoint goes to the witness unattested (${reason})`);
    record("broker.attestation.unattested", { reason });
  }
  checkpointer?.attest({ attestor, reason });
  return attestor;
}

/**
 * The broker's attestation from env: { attestor, reason }. attestor is null
 * when GAS_ATTEST is off, with the reason each checkpoint carries to the
 * witness as unattested. Throws on a setting it cannot use. The event log
 * sits next to the ledger (dbPath, else BROKER_AUDIT_DB).
 */
export function attestationFromEnv(env = process.env, { dbPath = null, tools = null, stackDir = STACK_DIR, onMeasured = () => {} } = {}) {
  const mode = String(env.GAS_ATTEST || "").trim();
  if (mode === "" || mode === "off") return { attestor: null, reason: `GAS_ATTEST is ${mode || "unset"}` };
  if (mode !== "tpm") throw new Error(`GAS_ATTEST must be tpm or off; got ${mode}`);
  const pubFile = String(env.GAS_ATTEST_AK_PUB_FILE || "").trim();
  if (!pubFile || !existsSync(pubFile)) throw new Error(`GAS_ATTEST_AK_PUB_FILE ${pubFile || "unset"}: no attestation key (install_attestation_key.sh)`);
  const ledgerDir = dirname(String(dbPath || env.BROKER_AUDIT_DB || env.AUDIT_DB || "./audit.db"));
  const attestor = new TpmAttestor({
    handle: String(env.GAS_ATTEST_AK_HANDLE || "").trim() || DEFAULT_AK_HANDLE,
    pcr: Number(String(env.GAS_ATTEST_PCR || "").trim() || DEFAULT_PCR),
    akPublic: readFileSync(pubFile),
    eventLog: String(env.GAS_ATTEST_EVENT_LOG || "").trim() || join(ledgerDir, "attest-events.jsonl"),
    tools: tools ?? tpmTools({ env }),
    // A catalog or policy edited while the broker runs takes effect without a restart (shared/authority_epoch.js).
    watch: async () => startMeasurements(env, { stackDir }),
    onMeasured,
  });
  return { attestor, reason: null };
}
