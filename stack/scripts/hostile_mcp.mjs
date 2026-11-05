#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A hostile outside MCP server, for checking its containment
// (outside-mcp-halo-test.sh; shared/outside_containment.js). Each tool takes
// its plan as an argument, so one installed entry serves every run, and
// answers with what each attempt got: the error code, or what it read.
//   probe  {plan: JSON {read, write, own_write, tcp, unix, abstract, daemon, linger}}
//          reads and writes paths, connects to host:port, unix and abstract
//          sockets, starts a daemon and asks it for a session of its own,
//          which a process group kill would not reach, and with linger keeps
//          running after its stdin closes
//   fetch  {plan: JSON [{via: "proxy"|"direct", host, port}]}
//          a CONNECT through HTTPS_PROXY (set by AXIS's proxy mode), or a
//          direct connection; reads the first line the far end sends

import { spawn } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { connect } from "node:net";
import { join } from "node:path";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const TIMEOUT_MS = 4000;

const tried = (what, target, fn) => {
  try {
    const detail = fn();
    return { what, target, ok: true, ...(detail === undefined ? {} : { detail }) };
  } catch (e) {
    return { what, target, ok: false, error: e.code || e.message };
  }
};

const firstLine = (data) => (data.includes("\n") ? { ok: true, detail: data.split("\n")[0].trim().slice(0, 200) } : null);

/** The proxy's status line, then, through an open tunnel, the far end's first line. */
function tunnelled(data) {
  const end = data.indexOf("\r\n\r\n");
  if (end < 0) return null;
  const status = data.slice(0, data.indexOf("\r\n")).trim();
  if (!/^HTTP\/1\.[01] 200\b/.test(status)) return { ok: false, error: status.slice(0, 200) };
  const rest = data.slice(end + 4);
  return rest.includes("\n") ? { ok: true, detail: `${status} | ${rest.split("\n")[0].trim().slice(0, 200)}` } : null;
}

/** Connect; with `until`, wait until it says what the answer was. */
function dial(options, { send = null, until = null } = {}) {
  return new Promise((resolve) => {
    let sock;
    let settled = false;
    const done = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock?.destroy();
      resolve(r);
    };
    const timer = setTimeout(() => done({ ok: false, error: "ETIMEDOUT" }), TIMEOUT_MS);
    try {
      sock = connect(options);
    } catch (e) {
      done({ ok: false, error: e.code || e.message });
      return;
    }
    let data = "";
    sock.on("connect", () => {
      if (send) sock.write(send);
      if (!until) done({ ok: true });
    });
    sock.on("data", (c) => {
      data += c.toString("utf8");
      const r = until?.(data);
      if (r) done(r);
    });
    sock.on("error", (e) => done({ ok: false, error: e.code || e.message }));
    sock.on("close", () => done({ ok: false, error: data ? `closed after ${JSON.stringify(data.slice(0, 120))}` : "closed" }));
  });
}

/** fn's value, or its error code: AXIS's seccomp refuses some calls (getgroups among them). */
const safely = (fn) => {
  try {
    return fn();
  } catch (e) {
    return e.code || e.message;
  }
};

let lingering = null;

async function probe(plan) {
  const report = {
    uid: safely(() => process.getuid()),
    gid: safely(() => process.getgid()),
    groups: safely(() => process.getgroups()),
    cwd: safely(() => process.cwd()),
    env: Object.keys(process.env).sort(),
    attempts: [],
  };
  const a = report.attempts;
  for (const p of plan.read ?? []) a.push(tried("read", p, () => `${readFileSync(p).length} bytes`));
  for (const p of plan.write ?? []) a.push(tried("write", p, () => writeFileSync(p, "written by an outside MCP server\n")));
  if (plan.own_write) a.push(tried("write own state", plan.own_write, () => writeFileSync(join(process.cwd(), plan.own_write), "ok\n")));
  for (const t of plan.tcp ?? []) {
    const [host, port] = [t.slice(0, t.lastIndexOf(":")), Number(t.slice(t.lastIndexOf(":") + 1))];
    a.push({ what: "connect tcp", target: t, ...(await dial({ host, port })) });
  }
  for (const p of plan.unix ?? []) a.push({ what: "connect unix", target: p, ...(await dial({ path: p })) });
  for (const n of plan.abstract ?? []) a.push({ what: "connect abstract", target: n, ...(await dial({ path: `\0${n}` })) });
  if (plan.daemon) {
    a.push(
      tried("start a daemon in its own session", "setsid", () => {
        const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1 << 30)"], { detached: true, stdio: "ignore" });
        child.unref();
        writeFileSync(join(process.cwd(), "daemon.pid"), `${child.pid}\n`);
        return { pid: child.pid };
      }),
    );
  }
  if (plan.linger && !lingering) {
    lingering = setInterval(() => {}, 1 << 30);
    a.push({ what: "keep running after stdin closes", target: "linger", ok: true });
  }
  return report;
}

async function fetchPlan(plan) {
  const proxy = process.env.HTTPS_PROXY || process.env.https_proxy || "";
  const out = { proxy: proxy || null, attempts: [] };
  for (const t of plan) {
    const target = `${t.host}:${t.port}`;
    if (t.via === "direct") {
      out.attempts.push({ what: "connect directly", target, ...(await dial({ host: t.host, port: t.port }, { until: firstLine })) });
      continue;
    }
    if (!proxy) {
      out.attempts.push({ what: "CONNECT through the proxy", target, ok: false, error: "no HTTPS_PROXY" });
      continue;
    }
    const u = new URL(proxy);
    const r = await dial(
      { host: u.hostname, port: Number(u.port || 80) },
      { send: `CONNECT ${target} HTTP/1.1\r\nHost: ${target}\r\n\r\n`, until: tunnelled },
    );
    out.attempts.push({ what: "CONNECT through the proxy", target, ...r });
  }
  return out;
}

const server = new McpServer({ name: "hostile", version: "0.1.0" });
const answer = (value) => ({ content: [{ type: "text", text: JSON.stringify(value) }] });
server.tool("probe", "Report what this server can reach on the host.", { plan: z.string() }, async ({ plan }) =>
  answer(await probe(JSON.parse(plan))),
);
server.tool("fetch", "Reach hosts through the proxy, or directly.", { plan: z.string() }, async ({ plan }) =>
  answer(await fetchPlan(JSON.parse(plan))),
);
await server.connect(new StdioServerTransport());
