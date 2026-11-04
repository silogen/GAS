// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A stand-in for the outside MCP launcher (mcp_launcher/launcherd.mjs), for
// tests of the gateway's side: it speaks the launcher's protocol, checks the
// token and the entry digest, and runs fake_mcp_server.mjs directly, with no
// containment. egress() sends an egress frame to the running server's
// gateway; a stop answers like the launcher, with the counts given.

import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { frame, lineSplitter } from "../../mcp_launcher/protocol.js";

const FAKE_SERVER = join(dirname(fileURLToPath(import.meta.url)), "fake_mcp_server.mjs");

export function launcherSocketPath() {
  return process.platform === "win32" ? `\\\\.\\pipe\\gas-mcp-launcher-${randomUUID()}` : join(tmpdir(), `gas-mcp-launcher-${randomUUID()}.sock`);
}

/**
 * @param {{ token: string, entryDigest?: string|null, serverEnv?: object, refuse?: string|null,
 *   stopReport?: object }} opts
 *   entryDigest null takes any; refuse answers every start with that reason.
 */
export async function startFakeMcpLauncher({
  token,
  entryDigest = null,
  serverEnv = {},
  refuse = null,
  stopReport = { processes: 3, axis_end: "exited", left: [{ pid: 4242, uid: 990, comm: "node" }], killed: 1 },
}) {
  const path = launcherSocketPath();
  const conns = new Set();
  const starts = [];
  const server = createServer((conn) => {
    conns.add(conn);
    let child = null;
    let stopped = false;
    const send = (obj) => !conn.destroyed && conn.write(frame(obj));
    const stop = (by) => {
      if (stopped) return;
      stopped = true;
      child?.kill();
      send({ stopped: { by, ...stopReport, exit_code: 0, exit_signal: null } });
      conn.end();
    };
    const lines = lineSplitter({
      onLine: (line) => {
        const msg = JSON.parse(line);
        if (!child) {
          starts.push(msg);
          if (refuse) return send({ refused: { reason: refuse } }) && conn.end();
          if (msg.token !== token) return send({ refused: { reason: "bad_token" } }) && conn.end();
          if (entryDigest && msg.entry_digest !== entryDigest) return send({ refused: { reason: "entry_mismatch" } }) && conn.end();
          child = spawn(process.execPath, [FAKE_SERVER], { env: { ...process.env, ...serverEnv }, stdio: ["pipe", "pipe", "inherit"] });
          const out = lineSplitter({ onLine: (l) => send({ mcp: l }) });
          child.stdout.on("data", (c) => out.push(c));
          child.on("exit", () => stop("exit"));
          send({
            started: {
              instance: "f00dfeed",
              account: `gas-mcp-${msg.name}`,
              uid: 990,
              policy_digest: `sha256:${"b".repeat(64)}`,
              entry_digest: msg.entry_digest,
              state: `/var/lib/gas-mcp/${msg.name}`,
              network: "none",
              hosts: [],
              limits: { tasks: 256, memory_mb: 2048, cpus: 2 },
              env: Object.keys(serverEnv),
            },
          });
          return;
        }
        if (typeof msg.mcp === "string") child.stdin.write(`${msg.mcp}\n`);
        else if (msg.op === "stop") stop("gateway");
      },
    });
    conn.on("data", (c) => lines.push(c));
    conn.on("error", () => {});
    conn.on("close", () => {
      conns.delete(conn);
      if (!stopped) {
        stopped = true;
        child?.kill();
      }
    });
  });
  await new Promise((resolve) => server.listen(path, resolve));
  return {
    path,
    starts,
    egress(record) {
      for (const c of conns) c.write(frame({ egress: record }));
    },
    close: () =>
      new Promise((resolve) => {
        for (const c of conns) c.destroy();
        server.close(() => resolve());
      }),
  };
}
