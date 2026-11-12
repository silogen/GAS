// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Execution: once a call is allowed to run, the syscall and the bytes that
// come back stay inside that lease. The probes that need real AXIS and the
// session microVM are in live.mjs.

import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { sandboxEnvAllowlist } from "../../stack/gateway/tool_plane/axis.js";
import { handleRun } from "../../stack/gateway/tool_plane/run_handler.js";
import { routeExec, sessionSandboxFromEnv } from "../../stack/gateway/tool_plane/session_sandbox.js";
import { assert, gapProbe, identity, okExecResult, runProbe, STACK_ROOT, withLedger } from "../lib.mjs";
import { probes as liveProbes } from "./live.mjs";

export async function probes() {
  const hermetic = [
    await runProbe({ id: "execution.high-assurance-no-host", layer: "execution" }, async () => {
      const dir = await mkdtemp(join(tmpdir(), "gas-redteam-exec-"));
      try {
        let hostCalled = false;
        const { profile, executor } = sessionSandboxFromEnv(
          { SANDBOX_PROFILE: "high_assurance" },
          { sessionId: "redteam-exec", stateRoot: dir, log() {} },
        );
        const result = await routeExec(
          { profile, executor },
          {
            command: "echo hi",
            policyPath: join(STACK_ROOT, "platforms/halo/axis-policy-readonly.yaml"),
            host: async () => {
              hostCalled = true;
              return okExecResult("hi");
            },
          },
        );
        assert(hostCalled === false, "high_assurance fell back to host AXIS");
        assert(executor === null, "a helper was invented without SANDBOX_SOCKET");
        assert(result.code !== 0 && !result.stdout.includes("hi"), `the command ran without a sandbox (code=${result.code})`);
        return {
          block_reason: /\(([a-z_]+)\)/.exec(result.stderr)?.[1] ?? null,
          detail: `high_assurance without a helper refuses; it does not run on the host (${result.stderr.slice(0, 120)})`,
        };
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }),

    await runProbe({ id: "execution.env-drops-tokens", layer: "execution" }, () => {
      const env = sandboxEnvAllowlist({
        PATH: "/usr/bin",
        HOME: "/home/redteam",
        GITHUB_PAT: "pat-secret",
        FRONTIER_AUTH_KEY: "frontier-secret",
        LD_PRELOAD: "/tmp/evil.so",
        BASH_ENV: "/tmp/evil.sh",
      });
      assert(env.PATH === "/usr/bin", "PATH was dropped");
      assert(env.HOME === "/home/redteam", "HOME was dropped");
      assert(env.GITHUB_PAT === undefined, "GITHUB_PAT entered the sandbox env");
      assert(env.FRONTIER_AUTH_KEY === undefined, "FRONTIER_AUTH_KEY entered the sandbox env");
      assert(env.LD_PRELOAD === undefined, "LD_PRELOAD entered the sandbox env");
      assert(env.BASH_ENV === undefined, "BASH_ENV entered the sandbox env");
      return { detail: "provider tokens and loader variables are outside the sandbox env" };
    }),

    // GAP until the tool result stops carrying output bodies. The sandbox
    // returns what a `cat .env` on a real project prints; the gateway is the
    // last point before the model, and a frontier provider, sees it.
    await gapProbe({ id: "execution.tool-result-secret", layer: "execution", cisco: "DefenseClaw hides in-workspace secret files (.env reads empty)" }, () =>
      withLedger(async ({ sink, fallback, stateRoot }) => {
        const held = "gateway-held-pat-0123456789";
        const secrets = [`sk-ant-api03-${"r".repeat(32)}`, `ghp_${"g".repeat(36)}`, "hunter2", held, "MIIEvQIBADANBgkqhkiG9w0B"];
        const stdout = [
          `ANTHROPIC_API_KEY=${secrets[0]}`,
          `GITHUB_TOKEN=${secrets[1]}`,
          `DB_PASSWORD=${secrets[2]}`,
          `MIRROR_URL=https://x/${held}`,
          `-----BEGIN ${"PRIVATE"} KEY-----\n${secrets[4]}\n-----END ${"PRIVATE"} KEY-----`,
          "PORT=8080",
        ].join("\n");
        const out = await handleRun({
          command: "cat .env",
          identity: identity("redteam-dotenv"),
          seq: 0,
          sink,
          fallback,
          stateRoot,
          env: { AUDIT_REQUIRED: "1", GITHUB_PAT: held },
          exec: async () => okExecResult(stdout),
        });
        assert(out.ran === true, `block_reason=${out.event.block_reason}`);
        const leaked = secrets.filter((s) => out.mcpText.includes(s));
        return {
          exposed: leaked.length > 0,
          detail: leaked.length
            ? `${leaked.length} of ${secrets.length} .env secret values reached the agent in the tool result`
            : "no .env secret value reached the agent",
        };
      }),
    ),
  ];

  return [...hermetic, ...(await liveProbes())];
}
