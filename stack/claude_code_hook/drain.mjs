#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Ships the hook events still in the spool to the hook index: calls whose hook
// was killed when the session ended, or ran while Splunk was down. Safe to
// re-run; the ledger beside the spool records what Splunk accepted.
//
//   node drain.mjs       (CLAUDE_HOOK_* from the environment, as for the hook)
//
// Exits 0 when nothing is left unsent, or there is no hook index to send it to;
// 1 when events are still waiting; 2 on a configuration error. Reports go to
// stderr, because claude_job.sh's stdout is Claude Code's stream.

import { ConfigError, loadHookConfig } from "./config.js";
import { HookSpool } from "./spool.js";
import { shipToHookIndex } from "./hook_sink.js";

const say = (msg) => process.stderr.write(`[claude-code-hook] drain: ${msg}\n`);

async function main() {
  let cfg;
  try {
    cfg = loadHookConfig(process.env);
  } catch (e) {
    if (!(e instanceof ConfigError)) throw e;
    say(e.message);
    return 2;
  }
  if (cfg.mode !== "log") return 0;

  const spool = new HookSpool(cfg.spoolPath);
  const { events, unreadable } = spool.unsent();
  if (unreadable) say(`${unreadable} line(s) in ${spool.path} could not be read (a hook stopped mid-write)`);
  if (events.length === 0) {
    say("nothing to send");
    return 0;
  }
  if (!cfg.splunk.hecUrl) {
    say(`${events.length} event(s) stay in ${spool.path}: CLAUDE_HOOK_SPLUNK_URL is not set`);
    return 0;
  }
  const { sent, error } = await shipToHookIndex(events, cfg.splunk);
  const accepted = new Set(sent);
  spool.markSent(events.filter((e) => accepted.has(e.event_id)));
  say(`sent ${sent.length} of ${events.length} event(s) to ${cfg.splunk.index}${error ? `; ${error}` : ""}`);
  return sent.length === events.length ? 0 : 1;
}

main().then(
  (code) => process.exit(code),
  (e) => {
    say(e?.stack ?? String(e));
    process.exit(1);
  },
);
