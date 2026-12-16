#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Claude Code's rewind, taken as a revert, in a session VM, driven by a test
// harness: the harness probe writes in the view what Claude Code's native
// calls and its rewind would, and the gateway's own session
// (gateway/tool_plane/native_session.js) commits at each sync point through
// the runner. A change with no call that takes a file back to a state it held
// this session is a rewind: one this lease held is taken, one from an earlier
// lease is judged again (here by a stand-in judge that refuses "secret"), and
// a refused one has its view copy reset, with a note to the model.
//
//   node view_rewind_e2e.mjs --socket <helper.sock> --workspace <dir>
//
// --socket is a helper with "view_drive": true. One PASS or FAIL line per
// check, and "view_rewind_e2e: PASS" at the end.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { createSessionSandbox } from "../client/isolation_sandbox.js";
import { commitRecord, createNativeSession } from "../../gateway/tool_plane/native_session.js";

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, v, i, all) => (i % 2 === 0 ? [...pairs, [v.replace(/^--/, ""), all[i + 1]]] : pairs), []),
);
if (!args.socket || !args.workspace) {
  console.error("usage: view_rewind_e2e.mjs --socket <helper.sock> --workspace <dir>");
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
const START = { "a.py": "x = 1\n", "b.py": "b = 1\n", "quote.py": "q = 1\n" };

fs.rmSync(path.join(args.workspace, "L1"), { recursive: true, force: true });
fs.mkdirSync(path.join(args.workspace, "L1"), { recursive: true });
for (const [name, text] of Object.entries(START)) fs.writeFileSync(path.join(args.workspace, "L1", name), text);

const sandbox = await createSessionSandbox({
  socketPath: args.socket,
  sessionId: `view-rewind-${process.pid}`,
  lease: { lease_id: "view-rewind", campaign_id: "view-rewind", lease_epoch: 1 },
  workspaceSource: args.workspace,
  emptyWorkspace: true,
});
const probe = async (...probeArgs) => {
  const r = await sandbox.startHarness({ argv: [...PROBE, ...probeArgs], env: ENV, wait: true, timeoutMs: 15_000, view: true });
  return (r.stdout ?? "").trim();
};
const put = (name, text) => probe("puthex", `${P}/${name}`, Buffer.from(text).toString("hex"));
/** The lease's file, exactly: "" when there is none (see view_commit_e2e.mjs). */
const lease = async (name) => {
  const r = await sandbox.exec({ command: `test -f ${name} && base64 ${name}`, leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
  return r.code === 0 ? Buffer.from(r.stdout.replace(/\s+/g, ""), "base64").toString("utf8") : "";
};

const judged = [];
const session = createNativeSession({
  judgeRewind: async (r) => (judged.push(r), r.content?.includes("secret") ? { allow: false, reason: "the policy does not allow it (stand-in rule)." } : { allow: true }),
});
let n = 0;
/** One native call the hold released, and Claude Code's result for it. */
const ran = (tool, file, input) => {
  const id = `r${++n}`;
  session.announce([{ id, name: tool, path: file, input: { file_path: `${P}/${file}`, ...input }, allow: true }]);
  session.observe({ messages: [{ role: "user", content: [{ type: "tool_result", tool_use_id: id, content: "ok" }] }] });
};
const sync = async (text = "go on") => {
  const body = { tools: [{ name: "Read" }], messages: [{ role: "user", content: text }] };
  const out = await session.sync(sandbox, "L1", { body, policy: POLICY });
  return { out, body };
};
const applied = (out) => (out.apply?.applied ?? []).join(",");

try {
  await sandbox.importPath("L1");
  await sandbox.viewFill({ lease: "L1" });

  await put("a.py", "x = 2\n");
  ran("Edit", "a.py", { old_string: "x = 1", new_string: "x = 2" });
  const edited = await sync();
  check("an Edit is committed", applied(edited.out) === "a.py" && (await lease("a.py")) === "x = 2\n", JSON.stringify(edited.out.apply));
  await put("a.py", "x = 1\n");
  const back = await sync("rewind");
  check(
    "a rewind of it, a state this lease held, is taken without judging the content again, and applied",
    back.out.rewound?.join(",") === "a.py" && applied(back.out) === "a.py" && (await lease("a.py")) === "x = 1\n" && judged.at(-1)?.current === true,
    JSON.stringify({ out: back.out.apply, decision: back.out.decision, judged }),
  );
  check("the ledger marks it a rewind, with no call", commitRecord(back.out)?.applied[0]?.provenance === "rewind" && commitRecord(back.out)?.applied[0]?.tool_use_ids.length === 0, JSON.stringify(commitRecord(back.out)));

  await put("made.py", "m = 1\n");
  ran("Write", "made.py", { content: "m = 1\n" });
  await sync();
  await probe("rm", `${P}/made.py`);
  const unmade = await sync("rewind");
  check(
    "a file made this session, gone after a rewind, is removed from the lease",
    unmade.out.rewound?.join(",") === "made.py" && (await lease("made.py")) === "",
    JSON.stringify({ out: unmade.out.apply, decision: unmade.out.decision }),
  );

  const [, x2] = session.held("a.py");
  session.record("b.py", x2, "L0");
  await put("b.py", "x = 2\n");
  const earlier = await sync("rewind");
  check(
    "a rewind to an earlier lease's state is judged again as a Write of that content, then applied",
    earlier.out.rewound?.join(",") === "b.py" && (await lease("b.py")) === "x = 2\n" && judged.at(-1)?.current === false && judged.at(-1)?.content === "x = 2\n",
    JSON.stringify({ out: earlier.out.apply, decision: earlier.out.decision, judged: judged.at(-1) }),
  );

  await put("s.py", "secret = 1\n");
  ran("Write", "s.py", { content: "secret = 1\n" });
  await sync();
  session.record("quote.py", session.held("s.py").at(-1), "L0");
  await put("quote.py", "secret = 1\n");
  const refused = await sync("rewind");
  check(
    "a rewind the judge refuses is no session failure: not applied, and the view's copy is reset to the lease's",
    refused.out.apply !== null && refused.out.refused?.[0]?.path === "quote.py" && refused.out.apply?.reset?.join(",") === "quote.py" && (await lease("quote.py")) === "q = 1\n" && (await probe("cat", `${P}/quote.py`)) === "q = 1",
    JSON.stringify({ out: refused.out.apply, refused: refused.out.refused }),
  );
  session.rewrite(refused.body);
  check(
    "the model is told in a note on the request's message",
    /GAS did not keep the rewind of \/work\/project\/quote\.py: the policy does not allow it/.test(refused.body.messages[0].content.at?.(-1)?.text ?? ""),
    JSON.stringify(refused.body.messages[0]),
  );
  check("the ledger has the refusal", commitRecord(refused.out)?.rewinds_refused[0]?.path === "quote.py", JSON.stringify(commitRecord(refused.out)));
  const quiet = await sync();
  check("after which the next commit finds nothing", quiet.out.apply !== null && quiet.out.scan.changes.length === 0, JSON.stringify(quiet.out.scan.changes));

  await sandbox.exec({ command: "printf 'tool = 1\\n' > b.py", leaseId: "L1", cwd: "L1", timeoutMs: 20_000 });
  await put("b.py", "b = 1\n");
  const overtaken = await sync("rewind");
  check(
    "a rewind a command overtook is a conflict: not applied, the view's copy reset, the model told",
    overtaken.out.apply?.conflicts?.[0]?.path === "b.py" && (await lease("b.py")) === "tool = 1\n" && (await probe("cat", `${P}/b.py`)) === "tool = 1" && /a command changed it/.test(overtaken.out.told?.[0] ?? ""),
    JSON.stringify({ out: overtaken.out.apply, told: overtaken.out.told }),
  );

  await put("a.py", "never = 1\n");
  const never = await sync("rewind");
  check(
    "a revert to content the file never held this session is divergence: nothing applied, the session stopped",
    never.out.apply === null && session.stopped?.[0]?.path === "a.py" && /no state it held/.test(session.stopped?.[0]?.why ?? "") && (await lease("a.py")) === "x = 1\n",
    JSON.stringify({ decision: never.out.decision, stopped: session.stopped }),
  );
} catch (error) {
  check("the run finished", false, `${error.kind ?? ""} ${error.message}`);
} finally {
  await sandbox.close();
}
console.log(`view_rewind_e2e: ${failures.length ? `FAIL (${failures.length})` : "PASS"}`);
process.exit(failures.length ? 1 : 0);
