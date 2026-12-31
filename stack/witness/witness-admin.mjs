#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// IT's tool on the witness host. Desks never run this; enrollment is how a
// desk's key becomes trusted, so it must not be something a desk can do.
//
//   witness-admin init
//   witness-admin enroll --ledger <id> --pubkey <pem file> --by <you> [--desk <host>] [--owner <user>]
//   witness-admin revoke-key --ledger <id> --key <key_id> --by <you> --reason <text>
//   witness-admin enroll-ak --ledger <id> --ak-pub <attest-ak.pub> --by <you> [--pcr 15]
//                 (--ek-pub <attest-ek.pub> [--ek-cert <attest-ek.crt> --ek-ca <pem>...] --out <credential file>
//                  | --owner-pinned)
//   witness-admin confirm-ak --ledger <id> --secret <hex the desk recovered> --by <you>
//   witness-admin pin --ledger <id> --by <you> [--pins <attestation_pins.mjs output>]
//                 [--code <sha256:..>]... [--axis-policy <sha256:..>]... [--lease-limits <sha256:..>]...
//                 [--anchors <authority-anchors.json>] [--replace]
//   witness-admin list
//   witness-admin show --ledger <id>
//   witness-admin alarms [--since <unix s>] [--ledger <id>]
//   witness-admin check-silence [--max-silence <s>]
//
// State directory: --dir <path> or WITNESS_STATE_DIR.

import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { WitnessStore } from "./store.js";
import { checkSilence, enroll, revokeKey } from "./core.js";
import { DEFAULT_PCR, confirmAk, enrollAk, pinMeasurements } from "./attestation.js";

const { values: opts, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    dir: { type: "string" },
    ledger: { type: "string" },
    pubkey: { type: "string" },
    key: { type: "string" },
    by: { type: "string" },
    reason: { type: "string" },
    desk: { type: "string" },
    owner: { type: "string" },
    since: { type: "string" },
    "max-silence": { type: "string" },
    "ak-pub": { type: "string" },
    "ek-pub": { type: "string" },
    "ek-cert": { type: "string" },
    "ek-ca": { type: "string", multiple: true },
    "owner-pinned": { type: "boolean" },
    pcr: { type: "string" },
    out: { type: "string" },
    secret: { type: "string" },
    pins: { type: "string" },
    code: { type: "string", multiple: true },
    "axis-policy": { type: "string", multiple: true },
    "lease-limits": { type: "string", multiple: true },
    anchors: { type: "string" },
    replace: { type: "boolean" },
  },
});

const say = (o) => process.stdout.write(`${typeof o === "string" ? o : JSON.stringify(o, null, 2)}\n`);

function need(name) {
  if (!opts[name]) {
    process.stderr.write(`--${name} is required\n`);
    process.exit(64);
  }
  return opts[name];
}

const store = new WitnessStore(opts.dir || process.env.WITNESS_STATE_DIR);
const cmd = positionals[0];

try {
  switch (cmd) {
    case "init": {
      const { keyId } = store.initKey();
      say(`witness key ${keyId} written to ${store.dir}/witness-key.pem (public: witness-key.pub.pem)`);
      break;
    }
    case "enroll": {
      const out = enroll(store, {
        ledgerId: need("ledger"),
        publicKeyPem: readFileSync(need("pubkey"), "utf8"),
        desk: opts.desk || "",
        owner: opts.owner || "",
        by: need("by"),
      });
      say(`enrolled key ${out.key_id} for ledger ${out.ledger_id}`);
      break;
    }
    case "revoke-key": {
      revokeKey(store, { ledgerId: need("ledger"), keyId: need("key"), by: need("by"), reason: need("reason") });
      say(`revoked ${opts.key} for ${opts.ledger}`);
      break;
    }
    case "enroll-ak": {
      if (!opts["owner-pinned"] && !opts["ek-pub"]) throw new Error("give --ek-pub (and --out), or --owner-pinned for an AK outside the endorsement hierarchy");
      if (opts["ek-pub"] && !opts.out) throw new Error("--out <file> is where the credential for the desk goes");
      const out = enrollAk(store, {
        ledgerId: need("ledger"),
        akPublic: readFileSync(need("ak-pub")),
        ekPublic: opts["ek-pub"] ? readFileSync(opts["ek-pub"]) : null,
        ekCert: opts["ek-cert"] ? readFileSync(opts["ek-cert"]) : null,
        ekCas: (opts["ek-ca"] ?? []).map((p) => readFileSync(p)),
        pcr: opts.pcr ? Number(opts.pcr) : DEFAULT_PCR,
        by: need("by"),
      });
      if (out.credential) {
        writeFileSync(opts.out, out.credential, { mode: 0o644 });
        say(`AK ${out.key_id} (${out.trust}) waits for its credential: on the desk, sudo bash install_attestation_key.sh --activate ${opts.out}; then confirm-ak --secret <what it prints>`);
      } else {
        say(`AK ${out.key_id} pinned as owner-pinned: no endorsement key vouches that it is a TPM's`);
      }
      break;
    }
    case "confirm-ak": {
      const ak = confirmAk(store, { ledgerId: need("ledger"), secretHex: need("secret"), by: need("by") });
      say(`AK ${ak.key_id} pinned for ${opts.ledger} (${ak.trust}, PCR ${ak.pcr})`);
      break;
    }
    case "pin": {
      const file = opts.pins ? JSON.parse(readFileSync(opts.pins, "utf8")) : {};
      const list = (a, b) => [...(a ?? []), ...(b ? [b] : [])];
      const out = pinMeasurements(store, {
        ledgerId: need("ledger"),
        code: list(opts.code, file.code),
        axisPolicy: list(opts["axis-policy"], file.axis_policy),
        leaseLimits: list(opts["lease-limits"], file.lease_limits),
        anchors: opts.anchors ? JSON.parse(readFileSync(opts.anchors, "utf8")) : null,
        replace: Boolean(opts.replace),
        by: need("by"),
      });
      say(out);
      break;
    }
    case "list": {
      const rows = Object.entries(store.enrolled().ledgers).map(([id, l]) => {
        const last = store.latest(id);
        return {
          ledger_id: id,
          desk: l.desk,
          owner: l.owner,
          keys: l.keys.map((k) => `${k.key_id.slice(0, 16)}… ${k.status}`),
          attestation_key: l.attestation?.ak ? `${l.attestation.ak.key_id.slice(0, 16)}… ${l.attestation.ak.trust}` : null,
          last_seq: last?.seq ?? 0,
          last_attestation: last?.attestation?.status ?? null,
          last_reason: last?.body?.reason ?? null,
          last_seen_s_ago: last ? Math.round(Date.now() / 1000 - last.received_at) : null,
        };
      });
      say(rows);
      break;
    }
    case "show": {
      const id = need("ledger");
      const last = store.latest(id);
      say({ ledger: store.enrolled().ledgers[id] ?? null, latest: last ? { seq: last.seq, body: last.body, received_at: last.received_at } : null });
      break;
    }
    case "alarms": {
      say(store.alarms({ since: Number(opts.since || 0), ledgerId: opts.ledger || null }));
      break;
    }
    case "check-silence": {
      const found = checkSilence(store, { maxSilenceS: Number(opts["max-silence"] || 900) });
      for (const a of found) store.alarm(a);
      say(found);
      break;
    }
    default:
      process.stderr.write("usage: witness-admin init|enroll|revoke-key|enroll-ak|confirm-ak|pin|list|show|alarms|check-silence (see header)\n");
      process.exit(64);
  }
} catch (e) {
  process.stderr.write(`witness-admin: ${e.message || e}\n`);
  process.exit(1);
}
