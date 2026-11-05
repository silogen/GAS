#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Node-level device sampler, run as a service (platforms/halo/install_service.sh)
// so `device_samples` and runtime health keep coming while no agent session
// and no gateway is running. Same sampler, same ledger as the unified gateway
// (AUDIT_DB, or the broker process's with GAS_BROKER_SOCKET, and then AUDIT_DB
// is not opened); rows carry source=service and no lease attribution.
//
// The gateway keeps sampling while it runs (source=gateway, attributed to the
// acting lease). A node-level series or energy total should use one source.
//
// Config: AUDIT_DB, GAS_BROKER_SOCKET, AXIS_DEVICE_ID, DEVICE_SAMPLE_INTERVAL_MS,
// GPU_TELEMETRY, GPU_SYSFS_PATH, RUNTIME_HEALTH, LEMON_UPSTREAM, LEMON_ROUTER,
// SEMANTIC_ROUTER_URL (as for the gateway).

import { dirname, resolve } from "node:path";

import { brokerLedgerFromEnv } from "../broker/client.js";
import { startDeviceSampler } from "./inference_plane/device_sampler.js";
import { createRuntimeHealth } from "./inference_plane/runtime_health.js";
import { SqliteSink } from "../shared/sqlite_sink.js";
import { SAMPLE_SOURCE } from "../shared/device_samples.js";
import { isProduction } from "../shared/gas_profile.js";
import { hostnameSafe } from "../shared/identity_utils.js";

/** Start the service sampler. Returns { sampler, sink, close }. */
export function startDeviceDaemon({ env = process.env, log = (...a) => console.error("[device-daemon]", ...a), ...opts } = {}) {
  const auditDb = env.AUDIT_DB || "./audit.db";
  const sink = brokerLedgerFromEnv(env, { production: isProduction(env) }) ?? new SqliteSink({ dbPath: auditDb });
  const sampler = startDeviceSampler({
    sink,
    deviceId: (env.AXIS_DEVICE_ID || "").trim() || hostnameSafe(),
    env,
    diskPath: dirname(resolve(auditDb)),
    source: SAMPLE_SOURCE.service,
    health: createRuntimeHealth({ env }),
    log,
    ...opts,
  });
  async function close() {
    sampler.stop();
    await sampler.settled?.();
    sink.close();
  }
  return { sampler, sink, auditDb, close };
}

function invokedAsMain() {
  return process.argv[1] && import.meta.url === new URL(`file://${process.argv[1]}`).href;
}

if (invokedAsMain()) {
  const d = startDeviceDaemon();
  const ledger = d.sink.health().target;
  if (!d.sink.ok() || !d.sampler.running) {
    console.error(`[device-daemon] not sampling: ${d.sink.ok() ? "sampler disabled or nothing readable" : `cannot open ${ledger}`}`);
    await d.close();
    process.exit(1);
  }
  console.error(`[device-daemon] ledger=${ledger}`);
  // The sampler's timer is unref'd; this keeps the process alive.
  const keepAlive = setInterval(() => {}, 1 << 30);
  const shutdown = () => {
    clearInterval(keepAlive);
    d.close().finally(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
