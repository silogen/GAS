// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the delegate tests share (delegate.test.js, delegate_lifecycle.test.js):
// a unified gateway with GAS_DELEGATE=on in front of a scripted model, and a
// harness (a stand-in, shared/testing/fake_subagent.mjs) that runs each
// subagent against a gateway of its own on its lease.

import { createServer } from "node:http";
import { cpSync, existsSync, mkdirSync, mkdtempSync, renameSync, rmSync } from "node:fs";
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import Database from "better-sqlite3";

import { createUnifiedGateway } from "./unified_server.js";
import { startFakeDefenseClaw } from "../shared/testing/fake_defenseclaw.js";
import { perCallEvidence, perCallPin } from "../shared/testing/sandbox_evidence.js";

export const HARNESS = fileURLToPath(new URL("../shared/testing/fake_subagent.mjs", import.meta.url));
export const FIX = "apply the fix and patch the production file";
export const done = (stdout) => ({ code: 0, stdout, stderr: "", stderrRaw: "", stdoutRaw: "", timedOut: false, durationMs: 1 });
export const echoExec = async (command) => done(`ran ${command}`);
/** Works on the lease's directory: write <path> <text>, rm <path>, cat <path>,
 *  and cp -R <dir>/. . as a delegate result says to take a subagent's files. */
export const fileExec = async (command, { cwd }) => {
  const [verb, path, ...rest] = command.split(" ");
  const at = join(cwd, path ?? "");
  if (verb === "write") {
    await mkdir(dirname(at), { recursive: true });
    await writeFile(at, rest.join(" "));
  } else if (verb === "rm") {
    await rm(at, { force: true });
  } else if (verb === "cat") {
    return done(await readFile(at, "utf8").catch(() => "missing"));
  } else if (verb === "cp" && path === "-R" && rest[1] === ".") {
    await cp(join(cwd, rest[0]), cwd, { recursive: true });
  }
  return done(`ran ${command}`);
};
/** A session-sandbox helper whose sandboxes keep their own copy of each
 *  imported lease directory, running fileExec there: a file a command writes
 *  reaches the host only when it is synced back. `onSyncBack(path)` runs
 *  before each sync back. */
export function emulatedHelper(stateRoot, { onSyncBack = () => {} } = {}) {
  const disks = mkdtempSync(join(tmpdir(), "delegate-vm-"));
  let n = 0;
  const create = async () => {
    const disk = join(disks, `sbx-${++n}`);
    const active = new Set();
    mkdirSync(disk);
    return {
      handle: { ...perCallPin, sandbox_id: `sbx-${n}` },
      bindInfo: () => ({ ...perCallPin, sandbox_id: `sbx-${n}`, backend: "emulated", assurance: "high", boot_ms: 1, enforcing: true }),
      importPath: async (path) => cpSync(join(stateRoot, path), join(disk, path), { recursive: true, force: true }),
      exec: async ({ command, cwd, leaseId, policy }) => {
        if (leaseId !== cwd) throw new Error("wrong lease");
        active.add(leaseId);
        const result = await fileExec(command.replace(/^(ulimit [^;]*; )+/, ""), { cwd: join(disk, cwd) });
        return { ...result, ...perCallEvidence(leaseId, policy) };
      },
      releaseLease: async (leaseId) => active.delete(leaseId),
      syncBack: async ({ path, keep }) => {
        if (active.has(path)) throw new Error("sync before lease release");
        await onSyncBack(path);
        const host = join(stateRoot, path);
        const fresh = `${host}.sync`;
        cpSync(join(disk, path), fresh, { recursive: true });
        for (const k of keep) {
          rmSync(join(fresh, k), { recursive: true, force: true });
          if (existsSync(join(host, k))) cpSync(join(host, k), join(fresh, k), { recursive: true });
        }
        rmSync(host, { recursive: true, force: true });
        renameSync(fresh, host);
        return { files: 1, bytes: 0, skipped: [] };
      },
      close: async () => {},
    };
  };
  return { create, cleanup: () => rmSync(disks, { recursive: true, force: true }) };
}
/** A delegate result's answer: what follows its first paragraph. */
export const answerOf = (text) => JSON.parse(text.slice(text.indexOf("\n\n") + 2));
export const until = async (check, ms = 10_000) => {
  const end = Date.now() + ms;
  while (!check() && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
};

export function startUpstream() {
  const server = createServer((req, res) => {
    req.resume();
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({
        type: "message", role: "assistant", content: [{ type: "text", text: "ok" }],
        stop_reason: "end_turn", usage: { input_tokens: 1, output_tokens: 1 },
      }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${server.address().port}` })));
}

export function conversation(userText, calls = []) {
  const messages = [{ role: "user", content: userText }];
  for (const c of calls) {
    messages.push({ role: "assistant", content: [{ type: "tool_use", id: c.id, name: c.tool, input: {} }] });
    messages.push({ role: "user", content: [{ type: "tool_result", tool_use_id: c.id, content: c.text }] });
  }
  return { messages };
}

/** A session door at which the kernel names `desk` for every caller, as alice. */
export function deskDoor(dir, desk) {
  return {
    path: process.platform === "win32" ? `\\\\.\\pipe\\gas-delegate-door-${process.pid}-${Math.random().toString(16).slice(2)}` : join(dir, "door.sock"),
    sessionDoor: { readPeer: () => desk, lookupAccount: (uid) => (uid === desk.uid ? { name: "alice", uid } : null) },
  };
}

export async function withDelegation(fn, { env: extra = {}, exec = echoExec, desk = null, sandboxed = false, onSyncBack } = {}) {
  const dir = await mkdtemp(join(tmpdir(), "delegate-"));
  const door = desk ? deskDoor(dir, desk) : null;
  const dc = await startFakeDefenseClaw({ mode: "enforce" });
  const tokenFile = join(dir, "dc.token");
  await writeFile(tokenFile, dc.token);
  const up = await startUpstream();
  const env = {
    PATH: process.env.PATH,
    HOME: process.env.HOME ?? dir,
    AUDIT_DB: join(dir, "audit.db"),
    AXIS_WORKSPACE: dir,
    AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "parent",
    AXIS_USER: "alice",
    GAS_POLICY_ENGINES: "none",
    GAS_SELECTOR: "keyword",
    LEMON_UPSTREAM: up.url,
    LEMON_TRANSLATE_LOCAL: "0",
    DEVICE_SAMPLE_INTERVAL_MS: "0",
    GAS_INGRESS: "on",
    DEFENSECLAW_CONSULT: "enforce",
    DEFENSECLAW_URL: dc.url,
    DEFENSECLAW_TOKEN_FILE: tokenFile,
    GAS_DELEGATE: "on",
    GAS_DELEGATE_HARNESS: HARNESS,
    GATEWAY_MCP_TOKEN: "parent-token",
    ...(door ? { GATEWAY_SESSION_DOOR: door.path } : {}),
    ...(sandboxed ? { SANDBOX_SOCKET: "/nonexistent/helper.sock" } : {}),
    ...extra,
  };
  const helper = sandboxed ? emulatedHelper(env.AXIS_STATE_ROOT, { onSyncBack }) : null;
  const gw = createUnifiedGateway({
    env,
    // An injected exec runs in place of the sandbox.
    exec: helper ? null : exec,
    ...(helper ? { createSandbox: helper.create } : {}),
    ...(door ? { sessionDoor: door.sessionDoor } : {}),
  });
  if (door) await gw.door.listen();
  await new Promise((r) => gw.httpServer.listen(0, "127.0.0.1", r));
  const port = gw.httpServer.address().port;
  const post = async (body, headers = {}) => {
    const res = await fetch(`http://127.0.0.1:${port}/v1/messages`, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify({ model: "m", max_tokens: 16, ...body }),
    });
    await res.text();
    return res.status;
  };
  const rows = (event) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const out = db.prepare("SELECT data FROM events WHERE event = ? ORDER BY id").all(event).map((r) => JSON.parse(r.data));
    db.close();
    return out;
  };
  const lease = (id) => gw.sink.leases().get(id) ?? null;
  const childrenOf = (id) => {
    const db = new Database(env.AUDIT_DB, { readonly: true });
    const out = db.prepare("SELECT lease_id FROM leases WHERE parent_lease_id = ?").all(id).map((r) => r.lease_id);
    db.close();
    return out;
  };
  let closed = null;
  const shut = () =>
    (closed ??= (async () => {
      await new Promise((r) => gw.httpServer.close(r));
      await gw.close();
    })());
  try {
    await fn({ gw, env, port, post, rows, lease, childrenOf, dir, shut });
  } finally {
    await shut();
    helper?.cleanup();
    await dc.close();
    up.server.close();
    await rm(dir, { recursive: true, force: true });
  }
}
