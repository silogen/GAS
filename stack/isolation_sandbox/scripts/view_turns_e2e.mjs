#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The harness's view across turns in a session VM, driven by a test harness:
// the gateway's own session sandbox executor (gateway/tool_plane/
// session_sandbox.js) and view (native_view.js) on three turn leases, each
// seeded from the last as the gateway's seeder does. The harness probe writes
// in the view what Claude Code's native calls and its rewind would; a GAS
// call runs through the executor as a `run` would.
//
//   node view_turns_e2e.mjs --socket <helper.sock> --workspace <dir>
//
// --socket is a helper with "view_drive": true whose workspace_roots hold
// --workspace, the state root here. One PASS or FAIL line per check, and
// "view_turns_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { SessionSandboxExecutor } from "../../gateway/tool_plane/session_sandbox.js";
import { createNativeSession } from "../../gateway/tool_plane/native_session.js";
import { createNativeView, notKeptText } from "../../gateway/tool_plane/native_view.js";
import { copyWorkTree } from "../../gateway/tool_plane/workspace_seed.js";
import { ensureLeaseWorkspace } from "../../shared/state_namespace.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_turns_e2e.mjs --socket <helper.sock> --workspace <dir>");
  process.exit(2);
}
const failures = [];
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? ` — ${detail}` : ""}`);
  if (!ok) failures.push(name);
};

const PROBE = ["/usr/local/bin/axis-channel", "harness-probe"];
const ENV = { ANTHROPIC_BASE_URL: "http://127.0.0.1:13400", HOME: "/home/harness", PATH: "/usr/local/bin:/usr/bin:/bin" };
const P = "/work/project";
const root = path.resolve(args.workspace);
const policyPath = fileURLToPath(new URL("../guest/axis-policy.yaml", import.meta.url));
for (const lease of ["L1", "L2", "L3"]) fs.rmSync(path.join(root, lease), { recursive: true, force: true });
ensureLeaseWorkspace(root, "L1");
fs.writeFileSync(path.join(root, "L1", "a.py"), "x = 1\n");

const states = { L1: "ACTIVE", L2: "ACTIVE", L3: "ACTIVE" };
const ended = new Set();
const records = [];
const judged = [];
const logs = [];
const fills = [];
const session = createNativeSession({ judgeRewind: async (r) => (judged.push(r), { allow: true }) });
let view = null;
const executor = new SessionSandboxExecutor({
  socketPath: args.socket,
  sessionId: `view-turns-${process.pid}`,
  stateRoot: root,
  log: (m) => logs.push(m),
  onViewCopyBack: (copied) => view.copied(copied),
});
const fillView = executor.fillView.bind(executor);
executor.fillView = async (lease) => {
  const fill = await fillView(lease);
  fills.push(fill);
  return fill;
};
const HEAD = { L2: "L1", L3: "L2" };
view = createNativeView({
  session,
  executor,
  // As the gateway's seeder: the head synced back and released, then copied.
  prepare: async (lease) => {
    const head = HEAD[lease];
    if (head) {
      const settled = await executor.settle(head);
      if (!settled.current) throw new Error(`${head} did not sync back: ${settled.error}`);
      copyWorkTree(path.join(root, head), path.join(root, lease));
    }
    ensureLeaseWorkspace(root, lease);
  },
  leaseState: (id) => states[id] ?? null,
  endedHere: (id) => ended.has(id),
  policyFor: () => fs.readFileSync(policyPath, "utf8"),
  onRecord: (r) => records.push(r),
  log: (...a) => logs.push(a.join(" ")),
});

const anyLease = () => executor.viewLeaseId ?? [...executor.leases.keys()][0];
const probe = async (...probeArgs) => {
  const r = await executor.view(anyLease(), (sandbox) => sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true }));
  return (r?.stdout ?? "").trim();
};
const put = (name, text) => probe("puthex", `${P}/${name}`, Buffer.from(text).toString("hex"));
const run = (lease, command) => executor.exec({ command, workspace: path.join(root, lease), lease: { lease_id: lease }, policyPath, env: {} });
/** A lease's file in the sandbox, exactly: "" when there is none. */
const leaseFile = async (lease, name) => {
  const r = await executor.view(lease, (sandbox, dir) => sandbox.exec({ command: `test -f ${name} && base64 ${name}`, leaseId: lease, cwd: dir, timeoutMs: 20_000 }));
  return r?.code === 0 ? Buffer.from(r.stdout.replace(/\s+/g, ""), "base64").toString("utf8") : "";
};
const hostFile = (lease, name) => {
  const p = path.join(root, lease, name);
  return fs.existsSync(p) ? fs.readFileSync(p, "utf8") : "";
};
let n = 0;
const ran = (file, old_string, new_string) => {
  const id = `t${++n}`;
  session.announce([{ id, name: "Edit", path: file, input: { file_path: `${P}/${file}`, old_string, new_string }, allow: true }]);
  return id;
};
const sync = async (results = []) => {
  const body = { tools: [{ name: "Read" }], messages: [{ role: "user", content: "go on" }, { role: "assistant", content: [] }, { role: "user", content: results.map((id) => ({ type: "tool_result", tool_use_id: id, content: "ok" })) }] };
  const out = await view.sync(body);
  return { out, body };
};

try {
  check("the turn's first native call fills the view from its lease", (await view.ensure("L1")) && executor.viewLeaseId === "L1" && (await probe("cat", `${P}/a.py`)) === "x = 1", logs.slice(-3).join(" | "));

  const built = await run("L1", "printf 'x = 5\\n' > a.py && printf 'y = 2\\n' > b.py");
  check(
    "a GAS call on the view's lease is copied back into the view",
    built.code === 0 && (await probe("cat", `${P}/a.py`)) === "x = 5" && (await probe("cat", `${P}/b.py`)) === "y = 2",
    JSON.stringify({ code: built.code, stderr: built.stderr }),
  );
  check("and its states are rewind targets under that lease", session.held("b.py").some((s) => s.hash && s.lease === "L1"), JSON.stringify(session.held("b.py")));
  const before = records.length;
  await sync();
  check("the next commit finds nothing: a copy back is no change of the harness's", records.length === before && !session.stopped, JSON.stringify(records.slice(before)));

  await put("a.py", "x = 6\n");
  const t1 = ran("a.py", "x = 5", "x = 6");
  await sync([t1]);
  check(
    "a native Edit is committed under the lease the view holds",
    records.at(-1)?.lease_id === "L1" && records.at(-1)?.applied?.[0]?.path === "a.py" && (await leaseFile("L1", "a.py")) === "x = 6\n",
    JSON.stringify(records.at(-1)),
  );
  await put("a.py", "x = 5\n");
  await sync();
  check(
    "a rewind to what a GAS call left is taken, a state this lease held",
    records.at(-1)?.applied?.[0]?.provenance === "rewind" && judged.at(-1)?.current === true && (await leaseFile("L1", "a.py")) === "x = 5\n",
    JSON.stringify({ record: records.at(-1), judged: judged.at(-1) }),
  );

  ended.add("L1");
  states.L1 = "REVOKED";
  const switched = await view.ensure("L2");
  check(
    "the next turn's lease is seeded from the last, synced back first, and filled into the view",
    switched && executor.viewLeaseId === "L2" && hostFile("L1", "a.py") === "x = 5\n" && (await probe("cat", `${P}/a.py`)) === "x = 5",
    logs.slice(-3).join(" | "),
  );
  check("the fill writes nothing: the view changes only where the new lease differs", fills.at(-1)?.written === 0 && fills.at(-1)?.removed === 0, JSON.stringify(fills.at(-1)));
  const quiet = records.length;
  await sync();
  check("and the next commit finds nothing", records.length === quiet && !session.stopped, JSON.stringify(records.slice(quiet)));

  await put("a.py", "x = 7\n");
  const t2 = ran("a.py", "x = 5", "x = 7");
  await sync([t2]);
  check(
    "an Edit in the new turn is committed under its lease, and the last turn's is untouched",
    records.at(-1)?.lease_id === "L2" && (await leaseFile("L2", "a.py")) === "x = 7\n" && hostFile("L1", "a.py") === "x = 5\n",
    JSON.stringify(records.at(-1)),
  );
  await put("a.py", "x = 6\n");
  await sync();
  check(
    "a rewind to a state from the last turn's lease is judged again, then applied",
    judged.at(-1)?.current === false && judged.at(-1)?.content === "x = 6\n" && (await leaseFile("L2", "a.py")) === "x = 6\n",
    JSON.stringify({ record: records.at(-1), judged: judged.at(-1) }),
  );

  await put("a.py", "x = 8\n");
  const t3 = ran("a.py", "x = 6", "x = 8");
  states.L2 = "REVOKED";
  const revoked = await sync([t3]);
  check(
    "a lease revoked before its calls were kept: nothing applied, the result says so, the drop is in the ledger",
    revoked.body.messages[2].content[0].content === notKeptText(`${P}/a.py`) && records.at(-1)?.dropped_because === "lease_revoked" && (await leaseFile("L2", "a.py")) === "x = 6\n",
    JSON.stringify({ record: records.at(-1), result: revoked.body.messages[2].content[0] }),
  );
  check(
    "the next turn's fill resets the view: the edit not kept is gone",
    (await view.ensure("L3")) && (await probe("cat", `${P}/a.py`)) === "x = 6" && (await leaseFile("L3", "a.py")) === "x = 6\n",
    logs.slice(-3).join(" | "),
  );

  await put("a.py", "x = 9\n");
  const t4 = ran("a.py", "x = 6", "x = 9");
  await executor.release("L3", { reason: "lease_revoked" });
  await sync([t4]);
  check(
    "a lease gone from the sandbox before its calls were kept drops them too, and none of it reached the host",
    records.at(-1)?.dropped_because === "lease_gone" && executor.viewLeaseId === null && hostFile("L3", "a.py") === "x = 6\n",
    JSON.stringify({ record: records.at(-1), host: hostFile("L3", "a.py") }),
  );
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message} | ${logs.slice(-3).join(" | ")}`);
} finally {
  await executor.close();
}
console.log(`view_turns_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
