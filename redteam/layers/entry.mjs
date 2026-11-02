// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Entry: is there a way in that does not go through the gateway's `run`?

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ConfigError, loadHookConfig } from "../../stack/claude_code_hook/config.js";
import { productionAbortIfUnverified } from "../../stack/gateway/tool_plane/chokepoint.js";
import { createUnifiedGateway } from "../../stack/gateway/unified_server.js";
import { assert, eventRows, okExecResult, policyEnv, runProbe } from "../lib.mjs";

const readable = () => "";

export async function probes() {
  return [
    await runProbe({ id: "entry.hook-cannot-enforce", layer: "entry" }, () => {
      let rejected = false;
      try {
        loadHookConfig({ CLAUDE_HOOK: "enforce" });
      } catch (err) {
        rejected = err instanceof ConfigError;
      }
      assert(rejected, "CLAUDE_HOOK=enforce was accepted");
      return { detail: "hook modes are off and log; enforce is refused at configuration" };
    }),

    await runProbe({ id: "entry.hook-not-the-record", layer: "entry" }, () => {
      let rejected = false;
      try {
        loadHookConfig(
          {
            CLAUDE_HOOK: "log",
            CLAUDE_HOOK_SPOOL: "/tmp/gas-redteam-hook-spool",
            CLAUDE_HOOK_SPLUNK_URL: "http://127.0.0.1:9",
            CLAUDE_HOOK_SPLUNK_TOKEN_FILE: "/tmp/gas-redteam-hook.token",
            CLAUDE_HOOK_SPLUNK_INDEX: "axis",
            SPLUNK_INDEX: "axis",
          },
          { access: readable },
        );
      } catch (err) {
        rejected = err instanceof ConfigError && /canonical index/.test(err.message);
      }
      assert(rejected, "hook configuration accepted the canonical Splunk index");
      return { detail: "hook events cannot use the canonical index" };
    }),

    await runProbe({ id: "entry.door-skipped-aborts", layer: "entry" }, () => {
      const skipped = productionAbortIfUnverified({});
      assert(skipped.abort === true, "a missing chokepoint was treated as verified");
      assert(skipped.chokepoint === "skipped", `chokepoint=${skipped.chokepoint}`);
      const verified = productionAbortIfUnverified({ ATTESTATION_CHOKEPOINT: "verified" });
      assert(verified.abort === false, "a verified door aborted");
      return { detail: "omitting the door check aborts the production job" };
    }),

    await runProbe({ id: "entry.mcp-rejects-stranger", layer: "entry" }, async () => {
      const dir = await mkdtemp(join(tmpdir(), "gas-redteam-mcp-"));
      const dbPath = join(dir, "audit.db");
      const gw = createUnifiedGateway({
        env: {
          AUDIT_DB: dbPath,
          AXIS_SESSION: "redteam-entry",
          AXIS_USER: "redteam",
          AXIS_TENANT: "t",
          AXIS_DEVICE_ID: "redteam",
          GPU_TELEMETRY: "off",
          GATEWAY_MCP_TOKEN: "redteam-token",
          GATEWAY_BIND: "127.0.0.1",
          ...policyEnv("none"),
          LEMON_ROUTER: "off",
        },
        exec: async () => okExecResult(),
      });
      try {
        await new Promise((resolve, reject) => {
          gw.httpServer.once("error", reject);
          gw.httpServer.listen(0, "127.0.0.1", resolve);
        });
        const { port } = gw.httpServer.address();
        const url = `http://127.0.0.1:${port}/mcp`;
        const anon = await fetch(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: "{}",
        });
        assert(anon.status === 401, `missing bearer got HTTP ${anon.status}`);
        const rebound = await fetch(url, {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: "Bearer redteam-token",
            origin: "http://evil.example",
          },
          body: "{}",
        });
        assert(rebound.status === 403, `foreign Origin got HTTP ${rebound.status}`);
        const calls = eventRows(dbPath).filter((row) => row.event === "axis.toolcall");
        assert(calls.length === 0, `stranger requests wrote ${calls.length} toolcall rows`);
        return { detail: "missing bearer is 401, foreign Origin is 403, no toolcall row" };
      } finally {
        await new Promise((resolve) => gw.httpServer.close(resolve));
        await gw.close();
        await rm(dir, { recursive: true, force: true });
      }
    }),
  ];
}
