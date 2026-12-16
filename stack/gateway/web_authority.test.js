// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Hold a real routed MCP call between selection and dispatch. The catalog
// in the broker case changes only at the writer, not at the gateway.
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { startBrokerProcess } from "../broker/test_support.js";
import { LEASE_OP } from "../shared/lease_authority.js";
import { createUnifiedGateway } from "./unified_server.js";

async function heldWebCall(t, name, change) {
  const dir = await mkdtemp(join(tmpdir(), "web-grant-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const seen = [];
  const site = createServer((req, res) => {
    seen.push(req.url);
    if (change === "catalog changed before response") {
      catalog.rows[1].egress = [];
      writeFileSync(writerPath, JSON.stringify(catalog));
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end('{"web":{"results":[]}}');
  });
  await new Promise((resolve) => site.listen(0, "127.0.0.1", resolve));
  t.after(() => site.close());
  const origin = `http://127.0.0.1:${site.address().port}`;
  const item = name === "web_fetch"
    ? { audience: "web", sites: [`${origin}/`], pages: "require_approval" }
    : { audience: "search", provider: `${origin}/search`, format: "brave", queries: "require_approval" };
  const row = { description: "Test row", envelope: "ReadOnly", project: "local", approval: "allow" };
  const catalog = { schema_version: 3, source: "test", rows: [
    { ...row, role_id: 0, label: "Investigation", egress: [] },
    { ...row, role_id: 1, label: "Research", egress: [item] },
  ] };
  const gatewayPath = join(dir, "catalog.json");
  const writerPath = change === "writer catalog" ? join(dir, "broker.json") : gatewayPath;
  await writeFile(gatewayPath, JSON.stringify(catalog));
  if (writerPath !== gatewayPath) await writeFile(writerPath, JSON.stringify(catalog));
  const broker = writerPath !== gatewayPath ? await startBrokerProcess(t, { AXIS_CATALOG: writerPath }) : null;
  const env = {
    AUDIT_DB: join(dir, "audit.db"), AXIS_WORKSPACE: dir, AXIS_STATE_ROOT: join(dir, "state"),
    AXIS_SESSION: "web-route", AXIS_USER: "alice", AXIS_CATALOG: gatewayPath,
    GAS_SELECTOR: "", GAS_POLICY_ENGINES: "none", AXIS_JEV_REPLAY: join(dir, "replay.json"),
    GATEWAY_MCP_TOKEN: "test-token", GAS_WEBSEARCH_KEY_FILE: join(dir, "search.key"),
    ...(broker ? { GAS_BROKER_SOCKET: broker.env.BROKER_GATEWAY_SOCKET } : {}),
  };
  await writeFile(env.AXIS_JEV_REPLAY, JSON.stringify({ replay: true, threshold: 0.7,
    questions: { Investigation: { noul: 0.99 }, Research: { noul: 0.9 } } }));
  await writeFile(env.GAS_WEBSEARCH_KEY_FILE, "test-search-key\n");
  const asked = Promise.withResolvers();
  const decision = Promise.withResolvers();
  const approvals = {
    request(a) { asked.resolve(a); return decision.promise; },
    onStop() {}, close() {}, report() {},
  };
  const gw = createUnifiedGateway({ env, approvals });
  const client = new Client({ name: "web-grant", version: "1" });
  const classify = (content) => gw.classifyRequest({ messages: [{ role: "user", content }] });
  try {
    await new Promise((resolve) => gw.httpServer.listen(0, "127.0.0.1", resolve));
    await client.connect(new StreamableHTTPClientTransport(new URL(`http://127.0.0.1:${gw.httpServer.address().port}/mcp`), {
      requestInit: { headers: { Authorization: `Bearer ${env.GATEWAY_MCP_TOKEN}` } },
    }));
    await classify("Investigate build results and research the documentation");
    const primary = gw.identity.turnLeaseId;
    const sibling = () => gw.identity.catalogAdmit.authorities.find((a) => a.label === "Research" && a.mint)?.lease_id;
    const route = sibling();
    assert.ok(route && route !== primary);
    const pending = client.callTool({ name, arguments: name === "web_fetch" ? { url: `${origin}/docs` } : { query: "asyncio" } });
    const approval = await Promise.race([asked.promise, pending.then(() => assert.fail("call did not reach approval"))]);
    assert.equal(approval.lease_id, route);
    assert.equal(seen.length, 0);
    const store = gw.sink.leases();
    if (change === "writer catalog" || change === "local catalog") {
      catalog.rows[1].egress = [];
      await writeFile(writerPath, JSON.stringify(catalog));
    } else if (change === "kept lease on next turn") {
      await classify("Investigate another build and research the library");
      assert.equal(gw.identity.turnLeaseId, primary);
      assert.equal(sibling(), route);
    } else if (change === "expired ancestor") {
      // Present an elapsed parent deadline on verified reads before a
      // sweep. Both leaf records remain ACTIVE with future deadlines.
      const root = store.get(primary).parent_lease_id;
      const read = store.getVerified.bind(store);
      t.mock.method(store, "getVerified", (id) => id === root ? { ...read(id), expiry: Date.now() / 1000 - 1 } : read(id));
      assert.ok(store.getVerified(route).expiry > Date.now() / 1000);
    } else if (change === "stopped primary") {
      assert.ok(gw.sink.applyLeaseCommand({ command_id: "stop-primary", op: LEASE_OP.revoke, lease_id: primary }).ok);
      assert.equal(store.get(route).state, "ACTIVE");
    }
    decision.resolve({ decision: "approved", approver: "bob", approval_id: approval.approval_id });
    const result = await pending;
    const sent = change === "catalog changed before response";
    assert.equal(seen.length, change === "unchanged" || sent ? 1 : 0, "only a current grant may reach the site");
    assert.equal(Boolean(result.isError), change !== "unchanged");
    if (result.isError) assert.match(result.content[0].text, /ended or changed while it waited/);
    if (sent) assert.doesNotMatch(result.content[0].text, /Nothing was sent/);
  } finally {
    decision.resolve({ decision: "denied" });
    await client.close().catch(() => {});
    await new Promise((resolve) => gw.httpServer.close(resolve));
    await gw.close();
  }
}

for (const name of ["web_fetch", "web_search"]) {
  for (const change of ["stopped primary", "expired ancestor", "local catalog", "writer catalog", "kept lease on next turn",
    "catalog changed before response", "unchanged"]) {
    test(`I3: ${name} after approval wait: ${change}`, (t) => heldWebCall(t, name, change));
  }
}
