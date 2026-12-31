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
//   witness-admin list
//   witness-admin show --ledger <id>
//   witness-admin alarms [--since <unix s>] [--ledger <id>]
//   witness-admin check-silence [--max-silence <s>]
//   witness-admin recover --ledger <id> --seq <n> [--body-hash <sha256>] --by <you> --reason <text>
//                         [--valid-for <s>] [--out <file>]
//
// State directory: --dir <path> or WITNESS_STATE_DIR.

import { readFileSync, writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { WitnessStore } from "./store.js";
import { checkSilence, enroll, recover, revokeKey } from "./core.js";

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
    seq: { type: "string" },
    "body-hash": { type: "string" },
    "valid-for": { type: "string" },
    out: { type: "string" },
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
    case "list": {
      const rows = Object.entries(store.enrolled().ledgers).map(([id, l]) => {
        const last = store.latest(id);
        return {
          ledger_id: id,
          desk: l.desk,
          owner: l.owner,
          keys: l.keys.map((k) => `${k.key_id.slice(0, 16)}… ${k.status}`),
          last_seq: last?.seq ?? 0,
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
    case "recover": {
      const out = recover(store, {
        ledgerId: need("ledger"),
        seq: Number(need("seq")),
        bodyHash: opts["body-hash"] ?? null,
        by: need("by"),
        reason: need("reason"),
        validForS: Number(opts["valid-for"] || 3600),
      });
      const text = `${JSON.stringify({ statement: out.statement, signature: out.signature }, null, 2)}\n`;
      if (opts.out) writeFileSync(opts.out, text, { mode: 0o644 });
      else process.stdout.write(text);
      process.stderr.write(
        `recovery ${out.statement.recovery_id} for ${opts.ledger} at checkpoint ${opts.seq}, valid until ${new Date(out.statement.expires_at * 1000).toISOString()}` +
          (out.rewound ? `; checkpoints ${out.rewound.to + 1}..${out.rewound.from} set aside` : "") +
          "\n",
      );
      break;
    }
    default:
      process.stderr.write("usage: witness-admin init|enroll|revoke-key|list|show|alarms|check-silence|recover (see header)\n");
      process.exit(64);
  }
} catch (e) {
  process.stderr.write(`witness-admin: ${e.message || e}\n`);
  process.exit(1);
}
