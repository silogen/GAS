#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The commit at a sync point in a session VM, driven by a test harness: the
// harness probe writes in the view what Claude Code's native calls would,
// the script names the calls the gateway's hold would have announced, and
// the gateway's own commit (gateway/tool_plane/native_commit.js) scans,
// reads, justifies and applies through the runner.
//
//   node view_commit_e2e.mjs --socket <helper.sock> --workspace <dir>
//
// --socket is a helper with "view_drive": true. One PASS or FAIL line per
// check, and "view_commit_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createSessionSandbox } from "../client/isolation_sandbox.js";
import { commitView } from "../../gateway/tool_plane/native_commit.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_commit_e2e.mjs --socket <helper.sock> --workspace <dir>");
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
// The guest policy, sent as the lease's: an apply always names one.
const POLICY = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "../guest/axis-policy.yaml"), "utf8");
const START = {
  "a.py": "x = 1\nx = 1\n",
  "b.py": "a = 1\nb = 1\n",
  "aaaa.txt": "aaaa\n",
  "quote.py": "say('hi')\n",
};

fs.rmSync(path.join(args.workspace, "L1"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L1"), { recursive: true });
for (const [name, text] of Object.entries(START)) fs.writeFileSync(path.join(args.workspace, "L1", name), text);

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-commit-${process.pid}`,
  lease: { lease_id: "view-commit", campaign_id: "view-commit", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const probe = async (...probeArgs) => {
  const r = await sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true });
  return (r.stdout ?? "").trim();
};
/** What Claude Code's native call would leave in the view. */
const put = (name, text) => probe("puthex", `${P}/${name}`, Buffer.from(text).toString("hex"));
/** The lease's file, exactly: "" when there is none. A tool's output is
 *  trimmed, and a line AXIS logs on is dropped, so the bytes come as base64
 *  lines that each end before AXIS's last line does. */
const lease = async (name) => {
  const r = await sandbox.exec({ command: `test -f ${name} && base64 ${name}`, leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
  return r.code === 0 ? Buffer.from(r.stdout.replace(/\s+/g, ""), "base64").toString("utf8") : "";
};
const edit = (id, file, old_string, new_string, extra = {}) => ({ id, tool: "Edit", path: file, input: { file_path: `${P}/${file}`, old_string, new_string, ...extra }, status: "done" });
const write = (id, file, content, status = "done") => ({ id, tool: "Write", path: file, input: { file_path: `${P}/${file}`, content }, status });
const commit = (calls) => commitView(sandbox, { lease: "L1", calls, policy: POLICY });
const reset = () => sandbox.viewFill({ lease: "L1" });

try {
  await sandbox.importPath("L1");
  await reset();

  await put("a.py", "x = 1\nx = 2\n");
  await put("new.py", "n = 1\n");
  await put("b.py", "a = 2\nb = 2\n");
  await put("aaaa.txt", "bb\n");
  await put("quote.py", "say(\u2018bye\u2019)\n");
  await probe("mkdir", `${P}/.claude`);
  await put(".claude/settings.local.json", "{}\n");
  const first = await commit([
    edit("t1", "a.py", "x = 1", "x = 2"),
    write("t2", "new.py", "n = 1\n"),
    edit("t3", "b.py", "a = 1", "a = 2"),
    edit("t4", "b.py", "b = 1", "b = 2"),
    edit("t5", "aaaa.txt", "aa", "b", { replace_all: true }),
    edit("t6", "quote.py", "say('hi')", "say('bye')"),
  ]);
  check(
    "a commit applies what the calls explain: an Edit at the second occurrence, a new file, two Edits to one file, replace_all over repeated text, the file's own quotes",
    first.decision.divergence.length === 0 && first.apply?.applied.join(",") === "a.py,aaaa.txt,b.py,new.py,quote.py",
    JSON.stringify(first.decision.divergence.length ? first.decision.divergence : first.apply),
  );
  check(
    "the lease holds them",
    (await lease("a.py")) === "x = 1\nx = 2\n" && (await lease("b.py")) === "a = 2\nb = 2\n" && (await lease("aaaa.txt")) === "bb\n" && (await lease("new.py")) === "n = 1\n" && (await lease("quote.py")) === "say(\u2018bye\u2019)\n",
    "",
  );
  check("the baseline is taken as the view's and never reaches the lease", first.apply?.baseline.join(",") === ".claude/settings.local.json" && (await lease(".claude/settings.local.json")) === "", "");
  const quiet = await commit([]);
  check("the next commit finds nothing to do", quiet.decision.divergence.length === 0 && quiet.scan.changes.length === 0, JSON.stringify(quiet.scan.changes));

  await put("a.py", "x = 9\nx = 2\n");
  await put("c.txt", "unannounced\n");
  const unannounced = await commit([edit("t7", "a.py", "x = 1", "x = 9")]);
  check(
    "a change no call announced is divergence, and then nothing is applied, the announced Edit included",
    unannounced.apply === null && unannounced.decision.divergence.some((d) => d.path === "c.txt") && (await lease("a.py")) === "x = 1\nx = 2\n",
    JSON.stringify(unannounced.decision.divergence),
  );
  await reset();

  await put("new.py", "not what was announced\n");
  const other = await commit([write("t8", "new.py", "n = 2\n")]);
  check("a Write announced with one content that wrote another is divergence", other.apply === null && other.decision.divergence[0]?.path === "new.py", JSON.stringify(other.decision));
  await reset();

  await probe("symlink", "/home/harness", `${P}/escape`);
  const linked = await commit([]);
  check("a link in the view is divergence", linked.apply === null && linked.decision.divergence[0]?.why.includes("symlink"), JSON.stringify(linked.decision));
  await reset();

  await put("b.py", "a = 3\nb = 2\n");
  const failedYetThere = await commit([{ ...edit("t9", "b.py", "a = 2", "a = 3"), status: "failed" }]);
  check("a call reported failed whose change is there is divergence", failedYetThere.apply === null, JSON.stringify(failedYetThere.decision));
  await reset();

  await sandbox.exec({ command: "printf 'x = 5\\nx = 2\\n' > a.py", leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
  await put("a.py", "x = 1\nx = 3\n");
  const conflicted = await commit([edit("t10", "a.py", "x = 2", "x = 3")]);
  check(
    "a lease file a call changed since the view's copy is a conflict, not divergence: not applied",
    conflicted.decision.divergence.length === 0 && conflicted.decision.conflicts[0]?.ids.join(",") === "t10" && conflicted.apply?.conflicts.length === 1 && (await lease("a.py")) === "x = 5\nx = 2\n",
    JSON.stringify(conflicted),
  );
  check("and the view's copy is reset to the lease's", (await probe("cat", `${P}/a.py`)) === "x = 5\nx = 2", "");
  const after = await commit([]);
  check("after which the next commit finds nothing", after.decision.divergence.length === 0 && after.scan.changes.length === 0, JSON.stringify(after.scan.changes));
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`view_commit_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
