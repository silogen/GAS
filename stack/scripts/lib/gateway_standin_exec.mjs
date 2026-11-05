// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The unified gateway daemon with a stand-in exec: every command "succeeds"
// with no output and nothing runs. For timing the gateway apart from AXIS, or
// where AXIS cannot run (scripts/defenseclaw_session_latency.mjs --exec
// stand-in); never for anything else. Same env as gateway/unified_server.js.

import { createUnifiedGateway } from "../../gateway/unified_server.js";

const exec = async () => ({ code: 0, stdout: "", stderr: "", stdoutRaw: "", stderrRaw: "", timedOut: false, durationMs: 0 });

const gw = createUnifiedGateway({ env: process.env, exec });
gw.httpServer.listen(gw.cfg.port, gw.cfg.bindHost, () => {
  console.error(`[gateway] unified daemon, stand-in exec, on ${gw.cfg.bindHost}:${gw.cfg.port}`);
});
const shutdown = () => {
  gw.close().finally(() => process.exit(0));
};
process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
