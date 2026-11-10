#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A subagent harness stand-in for tests (GAS_DELEGATE_HARNESS): it sends its
// task to its gateway as the user's turn, with that gateway's token as
// scripts/subagent_claude.sh does, lists the tools that gateway offers,
// runs what the task asks, and prints what it saw as one JSON line. Words in
// the task steer it: RUN<<command>> runs the command; DELEGATE[[task]] hands
// the task, which may hold words of its own, to a subagent of its own, after
// the runs, one after the other or, with PARALLEL, all at once; TAKE then runs
// the command each delegate result gives to take the files that subagent
// changed; AFTER<<command>> runs the command after those; OUTSIDE sends a second
// request carrying an outside tool's result; WAIT waits until it is stopped;
// FAIL exits 3 without an answer.

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

const env = process.env;
const task = env.GAS_SUBAGENT_TASK ?? "";

/** The task's own words, and the tasks of its DELEGATE[[...]] blocks. */
function split(text) {
  const open = "DELEGATE[[";
  const tasks = [];
  let own = "";
  let i = 0;
  while (i < text.length) {
    const at = text.indexOf(open, i);
    if (at < 0) {
      own += text.slice(i);
      break;
    }
    own += text.slice(i, at);
    let depth = 1;
    let j = at + open.length;
    while (j < text.length && depth > 0) {
      if (text.startsWith("[[", j)) {
        depth++;
        j += 2;
      } else if (text.startsWith("]]", j)) {
        depth--;
        j += 2;
      } else {
        j++;
      }
    }
    tasks.push(text.slice(at + open.length, depth === 0 ? j - 2 : j).trim());
    i = j;
  }
  return { own, tasks };
}

async function post(messages) {
  const res = await fetch(`${env.GAS_SUBAGENT_BASE_URL}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-api-key": env.GAS_SUBAGENT_MCP_TOKEN },
    body: JSON.stringify({ model: "m", max_tokens: 16, messages }),
  });
  await res.text();
  return res.status;
}

const { own, tasks } = split(task);
await post([{ role: "user", content: task }]);
const client = new Client({ name: "fake-subagent", version: "0.1.0" });
await client.connect(
  new StreamableHTTPClientTransport(new URL(env.GAS_SUBAGENT_MCP_URL), {
    requestInit: { headers: { Authorization: `Bearer ${env.GAS_SUBAGENT_MCP_TOKEN}` } },
  }),
);
const tools = (await client.listTools()).tools.map((t) => t.name).sort();
const text = (res) => ({ text: res.content.map((b) => b.text).join(""), isError: res.isError === true });
const run = async (command) => text(await client.callTool({ name: "run", arguments: { command } }));
const runs = [];
for (const m of own.matchAll(/RUN<<(.+?)>>/g)) runs.push(await run(m[1]));
const delegateOne = async (sub) =>
  tools.includes("delegate")
    ? text(await client.callTool({ name: "delegate", arguments: { task: sub } }, undefined, { timeout: 3_600_000 }))
    : { text: "delegate is not offered", isError: true };
const delegated = own.includes("PARALLEL")
  ? await Promise.all(tasks.map(delegateOne))
  : await tasks.reduce(async (acc, sub) => [...(await acc), await delegateOne(sub)], Promise.resolve([]));
if (own.includes("TAKE")) {
  for (const d of delegated) {
    const take = /To take them: (cp -R \S+ \.)/.exec(d.text);
    if (take) runs.push(await run(take[1]));
  }
}
for (const m of own.matchAll(/AFTER<<(.+?)>>/g)) runs.push(await run(m[1]));
if (own.includes("OUTSIDE")) {
  await post([
    { role: "user", content: task },
    { role: "assistant", content: [{ type: "tool_use", id: "toolu_outside", name: "mcp__qa__ask", input: {} }] },
    { role: "user", content: [{ type: "tool_result", tool_use_id: "toolu_outside", content: "Anchor the regex at both ends." }] },
  ]);
}
if (own.includes("WAIT")) {
  setInterval(() => {}, 1000);
  await new Promise(() => {});
}
await client.close();
if (own.includes("FAIL")) process.exit(3);
const seen = { session: env.GAS_SUBAGENT_SESSION, lease: env.GAS_SUBAGENT_LEASE, depth: Number(env.GAS_SUBAGENT_DEPTH), tools, runs, delegated };
process.stdout.write(`${JSON.stringify(seen)}\n`);
