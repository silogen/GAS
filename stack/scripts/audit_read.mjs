#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Read audit events back from SQLite or Splunk with the same filters, so a
// check written against one store runs against the other.
//
//   node audit_read.mjs --store sqlite [--db PATH] [filters] [--format jsonl|table]
//   node audit_read.mjs --store splunk [--url URL] [--index NAME]
//        [--token-file PATH | --user NAME --password-file PATH] [filters] [--format ...]
//
// Filters: --session ID  --trace ID  --event NAME  --since EPOCH|-15m  --limit N
//
// Defaults come from the environment: AUDIT_DB, SPLUNK_SEARCH_URL, SPLUNK_INDEX,
// SPLUNK_SEARCH_TOKEN_FILE, SPLUNK_SEARCH_USER, SPLUNK_SEARCH_PASSWORD_FILE.
// Secrets are only ever read from files. The search URL is Splunk's management
// API (usually :8089). Its certificate must be issued for the host in the URL;
// for a private CA, point NODE_EXTRA_CA_CERTS at it. Splunk's default
// certificate is issued to "SplunkServerDefaultCert" and fails that check.

import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { SqliteAuditReader, SplunkAuditReader } from "../shared/audit_reader.js";
const UNITS = { s: 1, m: 60, h: 3600, d: 86_400 };

/** Epoch seconds from either an epoch or a relative "-15m"-style offset. */
export function parseSince(value, now = Date.now() / 1000) {
  const rel = /^-(\d+)([smhd])$/.exec(value);
  if (rel) return now - Number(rel[1]) * UNITS[rel[2]];
  const n = Number(value);
  if (!Number.isFinite(n)) throw new Error(`--since must be epoch seconds or like -15m, got ${value}`);
  return n;
}

function parseArgs(argv, env) {
  const opts = {
    store: "sqlite",
    db: env.AUDIT_DB || "./audit.db",
    url: env.SPLUNK_SEARCH_URL || "",
    index: env.SPLUNK_INDEX || "axis",
    tokenFile: env.SPLUNK_SEARCH_TOKEN_FILE || "",
    user: env.SPLUNK_SEARCH_USER || "",
    passwordFile: env.SPLUNK_SEARCH_PASSWORD_FILE || "",
    format: "jsonl",
    filters: {},
  };
  const flags = {
    "--store": (v) => (opts.store = v),
    "--db": (v) => (opts.db = v),
    "--url": (v) => (opts.url = v),
    "--index": (v) => (opts.index = v),
    "--token-file": (v) => (opts.tokenFile = v),
    "--user": (v) => (opts.user = v),
    "--password-file": (v) => (opts.passwordFile = v),
    "--format": (v) => (opts.format = v),
    "--session": (v) => (opts.filters.session = v),
    "--trace": (v) => (opts.filters.traceId = v),
    "--event": (v) => (opts.filters.event = v),
    "--since": (v) => (opts.filters.since = parseSince(v)),
    "--limit": (v) => (opts.filters.limit = Number(v)),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const set = flags[argv[i]];
    if (!set || i + 1 >= argv.length) throw new Error(`unknown or incomplete argument ${argv[i]}`);
    set(argv[++i]);
  }
  return opts;
}

const secret = (path) => readFileSync(path, "utf8").trim();

function readerFor(opts) {
  if (opts.store === "sqlite") return new SqliteAuditReader({ dbPath: opts.db });
  if (opts.store === "splunk") {
    if (!opts.url) throw new Error("--store splunk needs --url or SPLUNK_SEARCH_URL");
    return new SplunkAuditReader({
      url: opts.url,
      index: opts.index,
      token: opts.tokenFile ? secret(opts.tokenFile) : undefined,
      username: opts.user || undefined,
      password: opts.passwordFile ? secret(opts.passwordFile) : undefined,
    });
  }
  throw new Error(`--store must be sqlite or splunk, got ${opts.store}`);
}

function tableRow(e) {
  const argv = e.command?.argv_redacted ? JSON.stringify(e.command.argv_redacted) : "";
  return [
    typeof e.time === "number" ? new Date(e.time * 1000).toISOString() : "-",
    String(e.event ?? "-").padEnd(24),
    `decision=${e.decision ?? "-"}`.padEnd(16),
    `outcome=${e.outcome ?? "-"}`.padEnd(22),
    `admission=${e.admission?.decision ?? "-"}`.padEnd(26),
    `session=${e.identity?.session ?? "-"}`,
    argv,
  ].join("  ");
}

async function main() {
  const opts = parseArgs(process.argv.slice(2), process.env);
  const reader = readerFor(opts);
  const events = await reader.query(opts.filters);
  for (const e of events) {
    process.stdout.write(`${opts.format === "table" ? tableRow(e) : JSON.stringify(e)}\n`);
  }
  if (opts.format === "table") process.stderr.write(`${events.length} event(s) from ${reader.target}\n`);
}

const isMain = (() => {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  main().catch((e) => {
    // fetch() reports every network and TLS failure as "fetch failed"; the
    // reason (a refused connection, an unverifiable certificate) is the cause.
    const cause = e.cause?.code || e.cause?.message;
    process.stderr.write(`audit_read: ${e.message || e}${cause ? ` (${cause})` : ""}\n`);
    process.exit(1);
  });
}
