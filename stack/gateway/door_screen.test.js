// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What the developer sees on the harness's screen through the session door
// (P3-6): `session_door.mjs start --interactive --project` on a pty, against a
// door whose turn is held and then approved, while the agent edits a file the
// developer has changed too. The hold and the file kept are said on the
// screen, and the hold in the title while it waits. Played by
// scripts/terminal_drive.py; Linux with python3 only.

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { encodeFrame, FRAME } from "../isolation_sandbox/client/terminal.js";
import { createProjectDoor } from "./project_door.js";
import { createSessionDoor, sessionDoorFromEnv } from "./session_door.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SCRIPTS = join(HERE, "..", "scripts");
const ROOT = "L-root-1";
const SANDBOX = "sbx-screen";
const python = process.platform === "linux" ? spawnSync("python3", ["-c", "import pty"]).status === 0 : false;

const put = (root, rel, text) => {
  mkdirSync(join(root, rel, ".."), { recursive: true });
  writeFileSync(join(root, rel), text);
};

test("through the door, the turn's hold and a file kept yours are said on the harness's screen", { skip: !python && "needs Linux and python3" }, async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "door-screen-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const stateRoot = join(dir, "state");
  const checkout = join(dir, "checkout");
  const holdFile = join(dir, "held.json");
  mkdirSync(stateRoot);
  put(checkout, "src/main.c", "int main(){}\n");

  const identity = {
    session: "s-screen",
    user: null,
    uid: null,
    userSource: null,
    lineageBound: false,
    lineage: { lease_id: null, campaign_id: null },
    presentedLeaseId: null,
    bindKernelUser(who) {
      Object.assign(this, { user: who.user, uid: who.uid, userSource: "kernel" });
    },
  };
  // Claude Code's part: a prompt drawn once, and keys taken until the client leaves.
  const terminal = {
    open: () => ({
      ok: true,
      run: async (socket) => {
        socket.write(`${JSON.stringify({ status: "ok", body: { sandbox_id: SANDBOX, pid: 7 } })}\n`);
        socket.write(encodeFrame(FRAME.DATA, Buffer.from("harness> ready\r\n")));
        socket.on("data", () => {});
        socket.on("end", () => socket.end());
        await new Promise((resolve) => socket.on("close", resolve));
      },
    }),
  };
  const path = join(dir, "door.sock");
  const door = createSessionDoor({
    config: sessionDoorFromEnv({ GATEWAY_SESSION_DOOR: path }),
    identity,
    start: async () => {
      identity.lineageBound = true;
      identity.lineage = { lease_id: ROOT, campaign_id: ROOT };
      return { ok: true };
    },
    project: createProjectDoor({ stateRoot, identity, env: {} }),
    terminal,
    hold: () => {
      try {
        return JSON.parse(readFileSync(holdFile, "utf8"));
      } catch {
        return null;
      }
    },
    readPeer: () => ({ uid: 1001, gid: 1001, pid: 4242 }),
    lookupAccount: (uid) => (uid === 1001 ? { name: "alice", uid } : null),
    ownUid: 990,
    env: {},
  });
  await door.listen();
  t.after(() => door.close());

  const held = { turn: 3, envelope: "WriteCapable", category: "Remediation", approval_id: "ap-1", since: "2026-11-16T14:00:00Z" };
  const setHold = (h) => [process.execPath, "-e", `require("fs").writeFileSync(${JSON.stringify(holdFile)}, ${JSON.stringify(JSON.stringify(h))})`];
  // The developer changes src/main.c, and the agent's next turn changes it too.
  const seed = pathToFileURL(join(HERE, "tool_plane", "workspace_seed.js")).href;
  const bothEdit = [
    process.execPath,
    "--input-type=module",
    "-e",
    `import { cpSync, writeFileSync } from "node:fs";
     import { writeHead } from ${JSON.stringify(seed)};
     writeFileSync(${JSON.stringify(join(checkout, "src/main.c"))}, "int main(){return 2;}\\n");
     cpSync(${JSON.stringify(join(stateRoot, ROOT))}, ${JSON.stringify(join(stateRoot, "L-turn-1"))}, { recursive: true });
     writeFileSync(${JSON.stringify(join(stateRoot, "L-turn-1", "src/main.c"))}, "int main(){return 1;}\\n");
     writeHead(${JSON.stringify(stateRoot)}, ${JSON.stringify(ROOT)}, "L-turn-1");`,
  ];
  const steps = [
    { expect: "harness> ready", timeout: 30 },
    { expect: "\\[session-door\\] Ctrl-Space detaches; the harness goes on", timeout: 15 },
    { check: setHold({ ...held, state: "pending", waiting: 1 }), code: 0, timeout: 10 },
    { expect: "\\[session-door\\] turn 3 asks for WriteCapable \\(Remediation\\): held for approval", timeout: 15 },
    { check: bothEdit, code: 0, timeout: 10 },
    { expect: "\\[session-door\\] kept yours: src/main\\.c \\(changed_in_checkout\\)", timeout: 15 },
    { check: setHold({ ...held, state: "approved", decided_by: "bob", decided_at: "2026-11-16T14:01:00Z" }), code: 0, timeout: 10 },
    { expect: "\\[session-door\\] turn 3: WriteCapable \\(Remediation\\) approved by bob", timeout: 15 },
    { send: "\u0000" },
    { exit: 0, timeout: 20 },
  ];
  writeFileSync(join(dir, "steps.json"), JSON.stringify(steps));
  const log = join(dir, "screen.bin");
  const env = { ...process.env, XDG_STATE_HOME: join(dir, "xdg"), GAS_DETACH_KEY: "" };
  const drive = spawn(
    "python3",
    [join(SCRIPTS, "terminal_drive.py"), "--rows", "40", "--cols", "120", "--log", log, "--steps", join(dir, "steps.json"), "--",
      process.execPath, join(SCRIPTS, "session_door.mjs"), "start", "--interactive", "--project", checkout, "--door", path],
    { env, stdio: ["ignore", "pipe", "pipe"] },
  );
  let said = "";
  drive.stdout.on("data", (c) => (said += c));
  drive.stderr.on("data", (c) => (said += c));
  const code = await new Promise((resolve) => drive.on("close", resolve));
  assert.equal(code, 0, said);

  const screen = readFileSync(log).toString("latin1");
  const title = (text) => `\x1b]0;GAS: ${SANDBOX}: ${text} (Ctrl-Space detaches)\x07`;
  assert.ok(screen.includes(title("turn 3 held for approval of WriteCapable, 1 waiting")), "the title names the hold while it waits");
  const back = screen.lastIndexOf(`\x1b]0;GAS: ${SANDBOX} (Ctrl-Space detaches)\x07`);
  assert.ok(back > screen.indexOf(title("turn 3 held for approval of WriteCapable, 1 waiting")), "and goes back once it is approved");
  assert.equal(readFileSync(join(checkout, "src/main.c"), "utf8"), "int main(){return 2;}\n", "the developer's edit is kept");
});
