// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The OTLP copy of the ledger: each traced row a span in OpenTelemetry's
// GenAI shape, sent as protobuf to a trace receiver, after a watermark.

import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { execFile, spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { SqliteSink } from "./sqlite_sink.js";
import { encodeExportTraceRequest, SPAN_KIND, STATUS_CODE } from "./otlp_proto.js";
import { answerOf, decisionSpansOfRow, groupByResource, spanOfRow, turnRootOfRow } from "./otlp_spans.js";
import { otlpWatermarkPath, shipOtlp } from "./otlp_shipper.js";
import { messageText, splunkAoLive, traceUuid } from "./splunk_ao_live.js";

const SHIP = join(fileURLToPath(new URL(".", import.meta.url)), "..", "splunk", "ship_otlp.mjs");

// A protobuf reader written from the wire format, not from the encoder.
function fields(buf) {
  const out = [];
  let i = 0;
  const varint = () => {
    let v = 0n;
    for (let s = 0n; ; s += 7n) {
      const b = buf[i++];
      v |= BigInt(b & 0x7f) << s;
      if (b < 0x80) return v;
    }
  };
  while (i < buf.length) {
    const t = Number(varint());
    const [field, wire] = [t >> 3, t & 7];
    if (wire === 0) out.push([field, varint()]);
    else if (wire === 1) out.push([field, buf.subarray(i, (i += 8))]);
    else if (wire === 2) {
      const n = Number(varint());
      out.push([field, buf.subarray(i, (i += n))]);
    } else throw new Error(`wire type ${wire}`);
  }
  return out;
}
const all = (buf, f) => fields(buf).filter(([n]) => n === f).map(([, v]) => v);
const one = (buf, f) => all(buf, f)[0];
const text = (b) => (b ? Buffer.from(b).toString("utf8") : undefined);
function value(b) {
  const [[f, v]] = fields(b);
  if (f === 1) return text(v);
  if (f === 2) return v === 1n;
  if (f === 3) return Number(BigInt.asIntN(64, v));
  if (f === 4) return Buffer.from(v).readDoubleLE();
  if (f === 5) return all(v, 1).map(value);
  throw new Error(`AnyValue field ${f}`);
}
const attrs = (buf, f) => Object.fromEntries(all(buf, f).map((kv) => [text(one(kv, 1)), value(one(kv, 2))]));
function decode(body) {
  return all(body, 1).map((rs) => ({
    resource: attrs(one(rs, 1), 1),
    scopes: all(rs, 2).map((ss) => ({
      scope: text(one(one(ss, 1), 1)),
      spans: all(ss, 2).map((s) => ({
        traceId: Buffer.from(one(s, 1)).toString("hex"),
        spanId: Buffer.from(one(s, 2)).toString("hex"),
        parentSpanId: one(s, 4) ? Buffer.from(one(s, 4)).toString("hex") : null,
        name: text(one(s, 5)),
        kind: Number(one(s, 6)),
        start: Buffer.from(one(s, 7)).readBigUInt64LE(),
        end: Buffer.from(one(s, 8)).readBigUInt64LE(),
        attributes: attrs(s, 9),
        links: all(s, 13).map((l) => ({
          traceId: Buffer.from(one(l, 1)).toString("hex"), spanId: Buffer.from(one(l, 2)).toString("hex"), attributes: attrs(l, 4),
        })),
        status: one(s, 15) ? { message: text(one(one(s, 15), 2)), code: Number(one(one(s, 15), 3)) } : null,
      })),
    })),
  }));
}
const spansIn = (body) => decode(body).flatMap((rs) => rs.scopes.flatMap((s) => s.spans.map((span) => ({ ...span, resource: rs.resource }))));

const S = "sess-1";
const T = "4bf92f3577b34da6a3ce929d0e0e4736";
const ST = "0af7651916cd43dd8448eb211c80319c";
const ROOT = "00f067aa0ba902b7";
const identity = { session: S, user: "dev", device_id: "halo" };
const resource = { "service.name": "lemonade-proxy", "service.namespace": "amd" };
let n = 0;
const eid = () => `00000000-0000-0000-0000-${String((n += 1)).padStart(12, "0")}`;

const TURN = () => [
  { event: "axis.session_start", time: 1000, identity, trace_id: ST, span_id: "a1a1a1a1a1a1a1a1", parent_span_id: null, lease_id: "W" },
  { event: "llm.turn_classified", time: 1001, identity, trace_id: T, span_id: "9999999999999999", parent_span_id: ROOT, turn: 0, envelope: "ExecuteLocal" },
  { event: "llm.request", time: 1002, identity, resource, trace_id: T, span_id: "b1b1b1b1b1b1b1b1", parent_span_id: ROOT, lease_id: "L1",
    attributes: { "gen_ai.operation.name": "chat", "gen_ai.provider.name": "lemonade", "gen_ai.request.model": "Qwen3",
      "gen_ai.usage.input_tokens": 41, "gen_ai.response.finish_reasons": ["tool_use"], "gen_ai.usage.output_tokens": null },
    request: { seq: 0, model: "Qwen3", messages: 2, prompt_chars: 148 }, decision: "allow",
    result: { status: 200, duration_ms: 900, completion_chars: 63, tool_use_ids: ["toolu_01"] } },
  { event: "axis.toolcall", time: 1006.5, identity, trace_id: T, span_id: "c1c1c1c1c1c1c1c1", parent_span_id: "b1b1b1b1b1b1b1b1", lease_id: "L1",
    attributes: { "tool.name": "run" }, command: { seq: 0, argv_redacted: ["bash", "-c", "make test"] }, decision: "allow", outcome: "ok",
    harness: { tool_use_id: "toolu_01" }, result: { exit: 0, duration_ms: 4100 } },
  { event: "llm.ingress", time: 1006.7, identity, trace_id: T, span_id: "d1d1d1d1d1d1d1d1", parent_span_id: "c1c1c1c1c1c1c1c1",
    ingress: { tool_use_id: "toolu_01", digest: "sha256:9e1f", chars: 812 } },
  { event: "llm.request", time: 1009, identity, trace_id: T, span_id: "e1e1e1e1e1e1e1e1", parent_span_id: ROOT,
    links: [{ trace_id: T, span_id: "d1d1d1d1d1d1d1d1", attributes: { "gas.link.type": "fed_by", "gas.tool_use_id": "toolu_01" } }],
    attributes: { "gen_ai.provider.name": "lemonade" }, request: { seq: 1, model: "Qwen3", messages: 3 }, decision: "allow", result: { status: 200, duration_ms: 700 } },
  { event: "axis.toolcall", time: 1009.5, identity, trace_id: T, span_id: "f2f2f2f2f2f2f2f2", parent_span_id: ROOT, lease_id: "L1",
    command: { seq: 1, argv_redacted: ["bash", "-c", "rm -rf /"] }, decision: "block", outcome: "not_run", block_reason: "lease_revoked", result: {} },
  { event: "axis.authority.changed", time: 1010, lease_id: "L1", reason: "row_narrowed", revoked: true },
  { event: "axis.session_end", time: 1011, identity, trace_id: ST, span_id: "a2a2a2a2a2a2a2a2", parent_span_id: null,
    links: [{ trace_id: ST, span_id: "a1a1a1a1a1a1a1a1", attributes: { "gas.link.type": "ends" } }] },
].map((e) => ({ event_id: eid(), ...e }));

function commit(dbPath, events) {
  const sink = new SqliteSink({ dbPath });
  for (const e of events) sink.emit(e);
  sink.close();
}

async function receiver() {
  const got = [];
  let answer = () => [200, "{}"];
  const server = createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      got.push({ url: req.url, headers: req.headers, body: Buffer.concat(chunks) });
      const [status, body, headers = {}] = answer(got.length);
      res.writeHead(status, { "content-type": "application/json", ...headers }).end(body);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    url: `http://127.0.0.1:${server.address().port}/otel/v1/traces`,
    got,
    answer: (fn) => (answer = fn),
    spans: () => got.filter((r) => r.headers["content-type"] === "application/x-protobuf").flatMap((r) => spansIn(r.body)),
    close: () => new Promise((resolve) => server.close(resolve)),
  };
}

async function fixture() {
  const dir = await mkdtemp(join(tmpdir(), "otlp-shipper-"));
  const rx = await receiver();
  return {
    dir, rx, dbPath: join(dir, "audit.db"),
    otlp: { url: rx.url, headers: { "splunk-ao-api-key": "k", project: "gas", logstream: "desk" } },
    cleanup: async () => {
      await rx.close();
      await rm(dir, { recursive: true, force: true });
    },
  };
}

test("the encoding: ids as bytes, times in nanoseconds, every attribute type, links and status read back with a reader of the wire format", () => {
  const body = encodeExportTraceRequest([{
    resource: { attributes: { "service.name": "gas", "splunk_ao.session.id": S } },
    scope: { name: "gas.ledger", version: "1" },
    spans: [{
      traceId: T, spanId: "b1b1b1b1b1b1b1b1", parentSpanId: ROOT, name: "chat Qwen3", kind: SPAN_KIND.CLIENT,
      startNs: 1_782_887_300_421_000_000n, endNs: 1_782_887_301_321_000_000n,
      attributes: { s: "x", i: 41, neg: -3, d: 0.5, b: true, a: ["end_turn", 2], o: { k: 1 }, gone: null },
      links: [{ traceId: T, spanId: "d1d1d1d1d1d1d1d1", attributes: { "gas.link.type": "fed_by" } }],
      status: { code: STATUS_CODE.ERROR, message: "lease_revoked" },
    }],
  }]);
  const [rs] = decode(body);
  assert.deepEqual(rs.resource, { "service.name": "gas", "splunk_ao.session.id": S });
  assert.equal(rs.scopes[0].scope, "gas.ledger");
  const [s] = rs.scopes[0].spans;
  assert.deepEqual([s.traceId, s.spanId, s.parentSpanId, s.name, s.kind], [T, "b1b1b1b1b1b1b1b1", ROOT, "chat Qwen3", 3]);
  assert.deepEqual([s.start, s.end], [1_782_887_300_421_000_000n, 1_782_887_301_321_000_000n]);
  assert.deepEqual(s.attributes, { s: "x", i: 41, neg: -3, d: 0.5, b: true, a: ["end_turn", 2], o: '{"k":1}' }, "a null attribute is left out");
  assert.deepEqual(s.links, [{ traceId: T, spanId: "d1d1d1d1d1d1d1d1", attributes: { "gas.link.type": "fed_by" } }]);
  assert.deepEqual(s.status, { message: "lease_revoked", code: 2 });
});

test("rows as GenAI spans: the turn's root as invoke_agent, a model call as chat, a tool call as execute_tool, refusals as errors; every span of a turn under its root, the ledger's parent a link; no text, and untraced rows are no span", () => {
  const rows = TURN().map((data, i) => ({ id: i + 1, data }));
  const turnRoot = (t) => (t === T ? ROOT : null);
  const toolName = (id) => (id === "toolu_01" ? "run" : null);
  const by = Object.fromEntries(rows.map((r) => [r.id, spanOfRow(r, { turnRoot, toolName })]));

  const turnOpener = (t) => (t === T ? rows[1] : null);
  const closesTurn = (t, id) => t === T && id === 6;
  const root = turnRootOfRow(rows[5], { turnOpener, closesTurn }).span;
  assert.deepEqual([root.traceId, root.spanId, root.parentSpanId, root.name], [T, ROOT, null, "invoke_agent"],
    "the root every row of the turn names, which no row holds");
  assert.deepEqual([root.startNs, root.endNs], [1_001_000_000_000n, 1_009_000_000_000n], "from the turn's start to the answer that closed it");
  assert.equal(root.attributes["gen_ai.operation.name"], "invoke_agent");
  assert.equal(root.attributes["gas.turn.envelope"], "ExecuteLocal");
  assert.deepEqual([root.attributes["gas.ledger.row"], root.attributes["gas.turn.closed_by_row"]], [2, 6]);
  assert.deepEqual(rows.filter((r) => r.id !== 6).map((r) => turnRootOfRow(r, { turnOpener, closesTurn })).filter(Boolean), [],
    "only the row that closes the turn sends its root");
  assert.equal(turnRootOfRow(rows[2], { turnOpener, closesTurn: () => true }), null, "a model call that asked for a tool does not close it");
  const failed = { id: 6, data: { ...rows[5].data, result: { status: 502 } } };
  assert.equal(turnRootOfRow(failed, { turnOpener, closesTurn: () => true }), null, "nor one that failed upstream, which may be retried");
  const refusedCall = { id: 6, data: { ...rows[5].data, decision: "refused", request: { ...rows[5].data.request, refusal: { reason: "prompt_blocked" } }, result: { status: 403 } } };
  const blocked = turnRootOfRow(refusedCall, { turnOpener, closesTurn: () => true }).span;
  assert.deepEqual([JSON.parse(blocked.attributes["gen_ai.output.messages"])[0].content, blocked.status, blocked.attributes["error.type"]],
    ["[refused by GAS: prompt_blocked]", { code: STATUS_CODE.ERROR, message: "prompt_blocked" }, "prompt_blocked"],
    "a model call GAS refused closes the turn at once, as an error naming why");
  const modelRefusal = { id: 6, data: { ...rows[5].data, result: { status: 200, stop_reason: "refusal", tool_use_ids: [] }, content: { output: { text: "I'll", chars: 4 } } } };
  assert.equal(turnRootOfRow(modelRefusal, { turnOpener, closesTurn: () => true }), null,
    "nor one the model refused, which the harness tries again");
  const refusedChat = spanOfRow(modelRefusal, { turnRoot, toolName }).span;
  assert.deepEqual([JSON.parse(refusedChat.attributes["gen_ai.output.messages"])[0].content, refusedChat.attributes["error.type"]],
    ["[refused by the model: its provider's safety classifier stopped the answer]\nI'll", "model_refusal"],
    "its span says the model refused, not GAS, and is an error");
  const forced = spanOfRow({ id: 7, data: { ...rows[2].data, attributes: { ...rows[2].data.attributes,
    "gen_ai.request.model": "claude-opus-5-5", "gen_ai.response.model": "claude-sonnet-5-5" }, request: { ...rows[2].data.request, model: "claude-sonnet-5-5" } } },
  { turnRoot, toolName }).span;
  assert.deepEqual([forced.name, forced.attributes["gen_ai.request.model"], forced.attributes["gas.harness.requested_model"], forced.attributes["gas.model.replaced"]],
    ["chat claude-sonnet-5-5", "claude-sonnet-5-5", "claude-opus-5-5", true],
    "the model the gateway asked the provider for, and the one the harness asked the gateway for");
  assert.equal(by[3].span.attributes["gas.model.replaced"], false);
  const endAfterRefusal = turnRootOfRow({ id: 20, data: { ...rows[5].data, event: "axis.turn_end", turn_end: { turn: 0 } } },
    { turnOpener, closesTurn: () => true, turnAnswer: () => answerOf({ ...modelRefusal.data, content: { output: null } }) }).span;
  assert.equal(JSON.parse(endAfterRefusal.attributes["gen_ai.output.messages"])[0].content,
    "[refused by the model: its provider's safety classifier stopped the answer]", "a turn the model only refused ends saying so");
  assert.equal(turnRootOfRow(rows[5], { turnOpener: () => null, closesTurn }), null, "a turn with no llm.turn_classified has no root");
  assert.deepEqual([by[2].span.name, by[2].span.spanId, by[2].span.parentSpanId, by[2].genai], ["llm.turn_classified", "9999999999999999", ROOT, false],
    "the classification itself is a workflow span under the root");

  const chat = by[3];
  assert.deepEqual([chat.span.name, chat.span.kind, chat.span.parentSpanId], ["chat Qwen3", SPAN_KIND.CLIENT, ROOT]);
  assert.deepEqual([chat.span.startNs, chat.span.endNs], [1_001_100_000_000n, 1_002_000_000_000n], "it started duration_ms before it was written");
  assert.equal(chat.span.attributes["gen_ai.usage.input_tokens"], 41);
  assert.deepEqual(chat.span.attributes["gen_ai.response.finish_reasons"], ["tool_use"]);
  assert.equal(chat.span.attributes["gen_ai.input.messages"], '[{"role":"user","content":"[withheld by GAS: 2 messages, 148 chars]"}]');
  assert.deepEqual(JSON.parse(chat.span.attributes["gen_ai.output.messages"]), [{
    role: "assistant", content: "[withheld by GAS: 63 chars]",
    tool_calls: [{ id: "toolu_01", type: "function", function: { name: "run", arguments: "[withheld by GAS: the arguments]" } }],
  }], "the calls it asked for, by id and tool, without their arguments");
  assert.equal(by[6].span.attributes["gen_ai.output.messages"], '[{"role":"assistant","content":"[withheld by GAS: ? chars]"}]',
    "a model call that asked for no tool names none");
  assert.deepEqual(chat.resource, { ...resource, "splunk_ao.session.id": S });
  assert.equal(chat.span.status, null);
  assert.deepEqual(chat.span.links, [], "already under the root: nothing to keep");

  const call = by[4].span;
  assert.deepEqual([call.name, call.parentSpanId], ["execute_tool run", ROOT], "beside the request that asked for it, as a model call has no children");
  assert.deepEqual(call.links, [{ traceId: T, spanId: "b1b1b1b1b1b1b1b1", attributes: { "gas.link.type": "caused_by" } }],
    "the request that asked for it, the call's parent in the ledger, as a link");
  assert.deepEqual([by[5].span.parentSpanId, by[5].span.links[0]?.spanId], [ROOT, "c1c1c1c1c1c1c1c1"], "a result: under the root, linked to its call");
  const unknownRoot = spanOfRow(rows[3]).span;
  assert.deepEqual([unknownRoot.parentSpanId, unknownRoot.links], ["b1b1b1b1b1b1b1b1", []], "with no turn root known, the parent as written");
  assert.match(spanOfRow(rows[2]).span.attributes["gen_ai.output.messages"], /"name":"unknown"/, "a call whose tool is not known yet");
  assert.equal(call.attributes["gen_ai.tool.call.id"], "toolu_01");
  assert.equal(call.attributes["gen_ai.tool.call.arguments"], '{"argv":["bash","-c","make test"]}');
  assert.equal(call.attributes["gen_ai.tool.call.result"], '{"withheld_by":"GAS","outcome":"ok","exit":0}');
  assert.equal(call.startNs, 1_002_400_000_000n);

  assert.deepEqual(by[6].span.links, [{ traceId: T, spanId: "d1d1d1d1d1d1d1d1", attributes: { "gas.link.type": "fed_by", "gas.tool_use_id": "toolu_01" } }]);
  const refused = by[7].span;
  assert.deepEqual(refused.status, { code: STATUS_CODE.ERROR, message: "lease_revoked" });
  assert.equal(refused.attributes["error.type"], "lease_revoked");
  const revoke = by[8];
  assert.equal(revoke.genai, true, "an authority row is a control span, sent by default");
  assert.deepEqual([revoke.span.name, revoke.span.parentSpanId, revoke.span.attributes["gas.span.type"]], ["policy axis.authority.changed", null, "control"]);
  assert.match(revoke.span.traceId, /^[0-9a-f]{32}$/, "the broker's row names only a lease: its lease's trace");
  assert.deepEqual(spanOfRow(rows[7]).span.traceId, revoke.span.traceId, "the same row, the same ids");
  assert.deepEqual([revoke.span.attributes["gas.policy.reason"], revoke.span.attributes["gas.policy.lease_id"]], ["row_narrowed", "L1"]);
  assert.deepEqual(revoke.span.events.map((e) => [e.name, e.attributes["gas.policy.reason"], e.timeNs]), [["gas.policy", "row_narrowed", 1_010_000_000_000n]]);
  assert.equal(spanOfRow({ id: 9, data: { event: "axis.authority.changed", time: 1, reason: "x" } }), null, "with no lease, work, session or event_id, no span");
  const brokerRow = (event, lease, prev) => spanOfRow({ id: 10, data: { event, time: 1, lease_id: lease, campaign_id: "W1", identity: { session: "S1" }, prev_hash: prev } });
  const redeemed = brokerRow("axis.receipt.redeemed", "L2", "a".repeat(64));
  const ticket = brokerRow("axis.ticket.checked", "W1", "b".repeat(64));
  assert.equal(redeemed?.span.name, "policy axis.receipt.redeemed", "a broker row has no event_id: its prev_hash names it");
  assert.equal(redeemed.span.traceId, ticket.span.traceId, "a tool call's lease and the work's lease: one trace, the work's");
  assert.notEqual(redeemed.span.spanId, ticket.span.spanId);
  assert.equal(brokerRow("axis.receipt.redeemed", "L2", "a".repeat(64)).span.spanId, redeemed.span.spanId, "the same row, the same span");
  const upstream = (decision, result, request = {}) =>
    spanOfRow({ id: 99, data: { ...rows[2].data, decision, result, request: { ...rows[2].data.request, ...request } } }).span;
  assert.deepEqual(
    [upstream("unknown", { status: 502 }).attributes["error.type"], upstream("unknown", { status: 502 }).status],
    ["502", { code: STATUS_CODE.ERROR, message: "HTTP 502" }],
    "an upstream failure names its status, not the gateway's word for it",
  );
  assert.equal(upstream("refused", { status: 403 }, { refusal: { reason: "ungoverned_tool" } }).attributes["error.type"], "ungoverned_tool");
  assert.equal(upstream("allow", { status: 200 }).status, null);
  assert.equal(by[5].span.name, "llm.ingress");
  assert.equal(by[5].span.attributes["gas.layer"], "work");
  assert.deepEqual([by[5].span.attributes["gen_ai.input.messages"], by[5].span.attributes["gen_ai.output.messages"]],
    ['[{"role":"user","content":"[GAS ledger row: llm.ingress]"}]', '[{"role":"assistant","content":"[the row as written is in gas.data]"}]'],
    "any other row is a workflow span, with the input and output one must have");
  assert.deepEqual([3, 4, 5, 6, 7].map((i) => by[i].genai), [true, true, false, true, true], "model call and tool spans are genai");
  assert.equal(by[1].genai, false, "a session's start is not");
  assert.deepEqual(JSON.parse(by[5].span.attributes["gas.data"]), rows[4].data, "the row as written");
  assert.equal(groupByResource(rows.map((r) => by[r.id]).filter(Boolean)).length, 3,
    "one resource per service and session, and one for the broker's row, which names neither");
});

test("with GAS_LEDGER_CONTENT's `content` on the row, the spans carry the text: a model call's input and answer, the turn's prompt and answer, a tool's output", () => {
  const rows = TURN().map((data, i) => ({ id: i + 1, data }));
  rows[1].data.content = { prompt: { text: "run the tests", chars: 13 } };
  rows[2].data.content = { input: { text: "run the tests", chars: 13 }, output: { text: "I'll run make test.", chars: 19 } };
  rows[3].data.content = { stdout: { text: "ok 12 tests\n", chars: 12 }, stderr: { text: "warn", chars: 6000, truncated: true } };
  const answer = { text: "All 12 tests pass.", chars: 18 };
  rows[5].data.content = { output: answer };
  const ctx = { turnRoot: () => ROOT, turnOpener: () => rows[1], closesTurn: (t, id) => id === 6 };
  const root = turnRootOfRow(rows[5], ctx).span.attributes;
  assert.equal(root["gen_ai.input.messages"], '[{"role":"user","content":"run the tests"}]');
  assert.equal(root["gen_ai.output.messages"], '[{"role":"assistant","content":"All 12 tests pass."}]', "the answer of the call that closed the turn");
  const end = { id: 20, data: { event: "axis.turn_end", time: 1012, identity, trace_id: T, span_id: "f1f1f1f1f1f1f1f1", parent_span_id: ROOT } };
  const byEnd = turnRootOfRow(end, { ...ctx, closesTurn: (t, id) => id === 20, turnAnswer: (t) => (t === T ? answer : null) }).span;
  assert.deepEqual([JSON.parse(byEnd.attributes["gen_ai.output.messages"])[0].content, byEnd.endNs], ["All 12 tests pass.", 1_012_000_000_000n],
    "a turn no answer closed is closed by its end, with the last answer it had");
  const chat = spanOfRow(rows[2], ctx).span.attributes;
  assert.equal(chat["gen_ai.input.messages"], '[{"role":"user","content":"run the tests"}]');
  assert.equal(JSON.parse(chat["gen_ai.output.messages"])[0].content, "I'll run make test.");
  assert.equal(spanOfRow(rows[3], ctx).span.attributes["gen_ai.tool.call.result"],
    "ok 12 tests\n\n[stderr]\nwarn\n[cut by GAS at 4 of 6000 chars]\n[exit 0]");
  assert.match(spanOfRow(rows[5], ctx).span.attributes["gen_ai.input.messages"], /withheld by GAS/, "a row without content says what was withheld");
});

test("a control span whose row names no decision gets one, and a line saying what happened as its output", () => {
  const spanOf = (data) => spanOfRow({ id: 1, data: { time: 1, campaign_id: "W1", prev_hash: "c".repeat(64), ...data } }).span;
  const out = (data) => {
    const s = spanOf(data);
    return [s.attributes["gas.policy.decision"], JSON.parse(s.attributes["gen_ai.output.messages"])[0].content];
  };
  assert.deepEqual(out({ event: "axis.receipt.redeemed", command_id: "cmd-1", lease_id: "L2", lease_epoch: 3, policy_digest: `sha256:${"ab".repeat(32)}` }),
    ["redeemed", "run receipt cmd-1 redeemed on lease L2 (epoch 3), policy abababababab"]);
  assert.deepEqual(out({ event: "axis.ticket.checked", kind: "run", purpose: "toolcall", command_id: "cmd-1", ok: false, reason: "expired" }),
    ["refused", "run toolcall ticket refused (expired) for cmd-1"]);
  assert.deepEqual(out({ event: "axis.terminal.detach", lease_id: "L1", reason: "harness_ended", bytes_in: 10, bytes_out: 20 }),
    ["detached", "terminal detached (harness_ended): 10 bytes in, 20 out"]);
  assert.deepEqual(out({ event: "axis.catalog.admit", jev_source: "llm", authorities: [{ label: "Development", action: "allow", lease_id: "L3" }, { label: "Testing", action: "allow" }], held: [{}] }),
    ["admitted", "catalog admitted 2 roles (Development allow, Testing allow), 1 minted, 1 held for approval; selector llm"]);
  assert.deepEqual(out({ event: "axis.lineage.authority_mismatch", claimed_role_id: "dev", reason: "role_not_admitted" }),
    ["not_honoured", "authority claim dev not honoured (role_not_admitted); ran as the turn's lease"]);
  assert.deepEqual(out({ event: "axis.lineage.authority_mismatch", reason: "omitted" }),
    ["not_honoured", "the call named no authority; ran as the turn's lease"]);
  assert.deepEqual(out({ event: "axis.catalog.admit", jev_source: "llm", authorities: [{ label: "Investigation", action: "skip" }], held: [{ label: "Remediation", envelope: "WriteCapable" }] }),
    ["admitted", "catalog admitted 1 role (Investigation skip), 0 minted, 1 held for approval (Remediation WriteCapable); selector llm"]);
  assert.deepEqual(out({ event: "axis.approval.pending", approval: { approval_id: "0123456789abcdef", kind: "lease", label: "Remediation", envelope: "WriteCapable" } }),
    ["pending", "lease Remediation WriteCapable held for an approver (approval 0123456789ab)"]);
  assert.deepEqual(out({ event: "axis.approval.decided", approval: { approval_id: "0123456789abcdef", kind: "lease", outcome: "denied", approver: "bob", latency_ms: 42_000 } }),
    ["denied", "lease 0123456789ab denied by bob after 42s"]);
  const waited = spanOf({ event: "axis.approval.decided", time: 100, approval: { approval_id: "0123456789abcdef", kind: "command", outcome: "approved", approver: "bob", latency_ms: 42_000 } });
  assert.deepEqual([waited.name, waited.startNs, waited.endNs, waited.attributes["gas.approval.wait_ns"], waited.attributes["gas.approval.id"]],
    ["approval wait command", 58_000_000_000n, 100_000_000_000n, 42e9, "0123456789abcdef"], "a decided approval lasts as long as the approver took");
  assert.equal(spanOf({ event: "axis.approval.decided", approval: { approval_id: "0123456789abcdef", outcome: "expired" } }).name, "policy axis.approval.decided",
    "with no latency, it is the moment of the decision");
  assert.equal(spanOf({ event: "axis.approval.decided", time: 100, approval: { latency_ms: 5000 } }).name, "approval wait turn", "a held turn's has no kind");
  assert.deepEqual(out({ event: "axis.turn_end", turn_end: { turn: 0, reason: "next_turn", revoked: ["L1", "L2"] } }),
    ["ended", "turn 0 ended (next_turn): 2 leases revoked"]);
  const detach = spanOf({ event: "axis.terminal.detach", lease_id: "L1", reason: "harness_ended" });
  assert.equal(detach.events[0].attributes["gas.policy.summary"], detach.attributes["gas.policy.summary"], "the span event carries it too");
  assert.equal(detach.attributes["gas.policy.reason"], "harness_ended", "the row's own reason is kept");
  assert.deepEqual(out({ event: "axis.authority.changed", lease_id: "L1", reason: "row_narrowed" }), [null, "row_narrowed"],
    "a kind with no summary keeps its decision and reason");
});

test("a tool call says who decided it and under which policy: GAS, the lease and catalog row, each engine, AXIS; the turn's root, what DefenseClaw said of the prompt", () => {
  const T = "a".repeat(32);
  const base = { time: 1, identity: { session: "s" }, trace_id: T, span_id: "c1c1c1c1c1c1c1c1", parent_span_id: "b1b1b1b1b1b1b1b1" };
  const engines = [
    { name: "defenseclaw", version: "1.0.12", verdict: "admit", severity: "NONE", rule_ids: [], reachable: true, policy_digest: "sha256:dc", evaluation_id: "ev-1" },
    { name: "amd-rules", version: "amd-deskside-default@1", verdict: "admit", severity: "NONE", rule_ids: [], reachable: true },
  ];
  const ran = spanOfRow({ id: 5489, data: {
    ...base, event: "axis.toolcall", decision: "allow", outcome: "ok", envelope: "ReadOnly", route: { by: "turn" },
    policy_digest: `sha256:${"e22d2c0278ce".padEnd(64, "0")}`, axis_enforced: true, sandbox: { backend: "firecracker" },
    command: { argv_redacted: ["ls"] }, result: { exit: 0 },
    admission: { decision: "admit", reason: "all engines admit", policy_digest: "sha256:adm", engine: { name: "composite", verdict: "admit", engines } },
  } }).span;
  const line = "GAS admitted it (all engines admit) under ReadOnly, the turn's lease; DefenseClaw 1.0.12 admitted; " +
    "AMD rules amd-deskside-default@1 admitted; AXIS enforced policy e22d2c0278ce in firecracker";
  assert.equal(ran.attributes["gas.decision.summary"], line);
  assert.deepEqual(ran.events.map((v) => [v.name, v.attributes["gas.decision.summary"]]), [["gas.decision", line]], "the span event carries it too");
  assert.deepEqual(
    ["gas.admission.decision", "gas.lease.envelope", "gas.authority.route", "gas.authority.label", "defenseclaw.verdict", "defenseclaw.version",
      "defenseclaw.policy_digest", "defenseclaw.evaluation_id", "amd_rules.verdict", "gas.axis.enforced", "gas.sandbox.backend"].map((k) => ran.attributes[k]),
    ["admit", "ReadOnly", "turn", null, "admit", "1.0.12", "sha256:dc", "ev-1", "admit", true, "firecracker"]);

  const blocked = spanOfRow({ id: 2, data: {
    ...base, event: "axis.toolcall", decision: "block", outcome: "not_run", block_reason: "engine_refused", envelope: "WriteCapable",
    policy_digest: `sha256:${"d92afeae3ac9".padEnd(64, "0")}`, axis_enforced: false,
    admission: { decision: "refuse", reason: "defenseclaw: block", authority: { label: "Remediation", row: 3 },
      engine: { name: "composite", verdict: "refuse", engines: [{ ...engines[0], verdict: "refuse", severity: "HIGH", rule_ids: ["SEC-001"] },
        { name: "amd-rules", reachable: false, reason: "timeout" }] } },
  } }).span;
  assert.equal(blocked.attributes["gas.decision.summary"],
    "GAS blocked it (engine_refused) under WriteCapable, catalog row Remediation (version 3); DefenseClaw 1.0.12 refused, severity HIGH, rules SEC-001; " +
    "AMD rules gave no verdict (timeout); not run, so AXIS policy d92afeae3ac9 was not reached");
  assert.deepEqual([blocked.attributes["gas.authority.label"], blocked.attributes["defenseclaw.rule_ids"], blocked.attributes["amd_rules.reachable"]],
    ["Remediation", ["SEC-001"], false]);
  assert.deepEqual(spanOfRow({ id: 3, data: { ...base, event: "axis.toolcall", decision: "allow" } }).span.events, [],
    "a row with no admission has no decision");
  const degraded = spanOfRow({ id: 4, data: {
    ...base, event: "axis.toolcall", decision: "allow", outcome: "ok", envelope: "ExecuteLocal", route: { by: "turn" },
    policy_digest: `sha256:${"d92afeae3ac9".padEnd(64, "0")}`, axis_enforced: false, axis_degraded: ["landlock_path_skipped"],
    sandbox: { backend: "firecracker" }, admission: { decision: "admit" },
  } }).span;
  assert.equal(degraded.attributes["gas.decision.summary"],
    "GAS admitted it under ExecuteLocal, the turn's lease; AXIS did not enforce policy d92afeae3ac9 in firecracker (degraded: landlock_path_skipped)");
  assert.deepEqual(degraded.attributes["gas.axis.degraded"], ["landlock_path_skipped"]);
  const axisSaid = (over) => {
    const span = spanOfRow({ id: 6, data: { ...base, event: "axis.toolcall", decision: "allow", outcome: "ok", envelope: "ExecuteLocal",
      policy_digest: `sha256:${"d92afeae3ac9".padEnd(64, "0")}`, admission: { decision: "admit" }, ...over } }).span;
    return [span.attributes["gas.axis.decision"], span.attributes["gas.decision.summary"].split("; ").at(-1)];
  };
  assert.deepEqual(axisSaid({}), ["unknown", "AXIS enforcement unknown for policy d92afeae3ac9"],
    "a run GAS cannot tell AXIS enforced does not read as enforced");
  assert.deepEqual(axisSaid({ axis_enforced: true, axis_degraded: ["seccomp_off"] }), ["degraded", "AXIS did not enforce policy d92afeae3ac9 (degraded: seccomp_off)"],
    "nor a degraded one");
  assert.deepEqual(axisSaid({ axis_enforced: false }), ["not_enforced", "AXIS did not enforce policy d92afeae3ac9"]);
  assert.deepEqual(axisSaid({ axis_enforced: true }), ["enforced", "AXIS enforced policy d92afeae3ac9"]);

  const opener = (consult) => ({ id: 1, data: { event: "llm.turn_classified", time: 1, trace_id: T, span_id: "9999999999999999",
    parent_span_id: "d".repeat(16), turn: 0, envelope: "ReadOnly", source: "llm", ...(consult === undefined ? {} : { consult }) } });
  const rootOf = (consult) => turnRootOfRow({ id: 9, data: { ...base, event: "axis.turn_end", time: 2, turn_end: { turn: 0 } } },
    { turnOpener: () => opener(consult), closesTurn: () => true }).span.attributes;
  const checked = rootOf({ producer: "defenseclaw", class: "HIGH", verdict: "admit", reachable: true, severity: "HIGH", rule_ids: ["PII-EMAIL"], policy_digest: "sha256:p" });
  assert.deepEqual(["defenseclaw.prompt.checked", "defenseclaw.prompt.class", "defenseclaw.prompt.severity", "defenseclaw.prompt.rule_ids",
    "defenseclaw.prompt.policy_digest", "gas.turn.selector"].map((k) => checked[k]), [true, "HIGH", "HIGH", ["PII-EMAIL"], "sha256:p", "llm"]);
  assert.deepEqual([rootOf(null)["defenseclaw.prompt.checked"], rootOf(null)["defenseclaw.prompt.verdict"]], [false, undefined],
    "with DEFENSECLAW_CONSULT off the prompt is marked not checked");
});

test("each policy check is a control span: admission where the call would be, its engines and then execute_tool, the run, under it; DefenseClaw on the prompt under the turn", () => {
  const T = "a".repeat(32);
  const CALL = "c1c1c1c1c1c1c1c1";
  const TURN = "d".repeat(16);
  const base = { time: 100, identity: { session: "s" }, trace_id: T, span_id: CALL, parent_span_id: TURN };
  const dc = { name: "defenseclaw", version: "1.0.12", verdict: "admit", severity: "NONE", rule_ids: [], reachable: true, policy_digest: "sha256:dc", evaluation_id: "ev-1", latency_ms: 25 };
  const amd = { name: "amd-rules", version: "amd-deskside-default@1", verdict: "admit", severity: "NONE", rule_ids: [], reachable: true, latency_ms: 5 };
  const call = (over, engine) => ({ id: 7, data: {
    ...base, event: "axis.toolcall", decision: "allow", outcome: "ok", envelope: "ReadOnly", route: { by: "turn" },
    policy_digest: `sha256:${"e22d2c0278ce".padEnd(64, "0")}`, axis_enforced: true, sandbox: { backend: "firecracker" },
    command: { argv_redacted: ["ls"] }, result: { exit: 0, duration_ms: 200 },
    admission: { decision: "admit", reason: "all engines admit", engine: { name: "defenseclaw+amd-rules", verdict: "admit", latency_ms: 30, evaluation_id: "ev-1", engines: [dc, amd], ...engine } },
    ...over,
  } });
  const ns = (s) => BigInt(Math.round(s * 1e6)) * 1000n;
  const view = (c) => ({ name: c.span.name, parent: c.span.parentSpanId, start: c.span.startNs, end: c.span.endNs });

  const admitted = decisionSpansOfRow(call());
  const tool = spanOfRow(call()).span;
  const [admission, dcSpan, amdSpan] = admitted;
  assert.deepEqual(admitted.map(view), [
    { name: "apply_guardrail gas tool_call", parent: TURN, start: ns(99.77), end: ns(99.8) },
    { name: "apply_guardrail defenseclaw tool_call", parent: admission.span.spanId, start: ns(99.77), end: ns(99.795) },
    { name: "apply_guardrail amd-rules tool_call", parent: admission.span.spanId, start: ns(99.77), end: ns(99.775) },
  ], "admission takes the call's place under the turn; the engines run side by side from its start");
  assert.deepEqual(view({ span: tool }), { name: "execute_tool run", parent: admission.span.spanId, start: ns(99.8), end: ns(100) },
    "the call runs once admitted, so execute_tool is under admission, from where it ends: the run, with no span of its own");
  assert.deepEqual([tool.attributes["gas.run.duration_ns"], tool.attributes["gas.admission.duration_ns"]], [200e6, 30e6],
    "both lengths are attributes, in nanoseconds as Splunk reads them");
  assert.deepEqual(["gas.axis.decision", "gas.axis.policy_digest", "gas.sandbox.backend", "gas.run.exit", "gas.run.outcome"].map((k) => tool.attributes[k]),
    ["enforced", `sha256:${"e22d2c0278ce".padEnd(64, "0")}`, "firecracker", 0, "ok"], "what AXIS did in the run is on execute_tool");
  assert.ok(!admitted.some((c) => c.span.name === "sandbox run"));
  assert.ok(admitted.every((c) => c.genai && c.span.attributes["gas.span.type"] === "control" && c.span.traceId === T && c.span.status === null
    && c.span.attributes["gas.ledger.row"] === 7 && c.span.attributes["gen_ai.conversation.id"] === "s"));
  assert.deepEqual(admission.span.attributes["gas.policy.decided_by"], ["defenseclaw", "amd-rules"]);
  assert.deepEqual(["gen_ai.operation.name", "gen_ai.guardian.name", "gen_ai.guardian.version", "gen_ai.security.target.type", "gen_ai.security.decision.type",
    "gen_ai.security.decision.reason", "gen_ai.security.policy.id"].map((k) => dcSpan.span.attributes[k]),
  ["control", "defenseclaw", "1.0.12", "tool_call", "allow", null, "sha256:dc"], "the GenAI draft's apply_guardrail attributes, on a Splunk control span");
  assert.deepEqual(["galileo.span.kind", "agent_control.control_name", "agent_control.check_stage", "agent_control.applies_to", "agent_control.action", "agent_control.matched"]
    .map((k) => dcSpan.span.attributes[k]), ["control", "defenseclaw", "pre", "tool_call", "observe", false], "an engine's check is a leaf, so a Splunk control span");
  assert.deepEqual([admission.span.attributes["gen_ai.operation.name"], admission.span.attributes["galileo.span.kind"]], ["apply_guardrail", undefined],
    "admission has its engines under it, so it is not one");
  assert.deepEqual(admitted.map((c) => JSON.parse(c.span.attributes["gen_ai.input.messages"])[0].content), ["ls", "ls", "ls"],
    "each check's input is the command it judged");
  assert.deepEqual(admitted.map((c) => c.span.attributes["gas.policy.checked"]), ["ls", "ls", "ls"],
    "and so is gas.policy.checked, which Splunk shows for a control span, whose input it does not");
  assert.deepEqual(["gas.policy.engine", "gas.policy.stage", "gas.policy.decision", "gas.policy.version", "gas.policy.evaluation_id", "gas.policy.latency_ns", "gas.timing"]
    .map((k) => dcSpan.span.attributes[k]), ["defenseclaw", "command", "admit", "1.0.12", "ev-1", 25e6, "reconstructed"]);
  assert.equal(amdSpan.span.attributes["gas.policy.summary"], "AMD rules amd-deskside-default@1 admitted");
  assert.deepEqual(decisionSpansOfRow(call()).map((c) => c.span.spanId), admitted.map((c) => c.span.spanId), "a resent row makes the same spans");
  assert.equal(new Set([...admitted.map((c) => c.span.spanId), tool.spanId]).size, 4);

  const refusedRow = call({ decision: "block", outcome: "not_run", block_reason: "engine_refused", result: undefined,
    admission: { decision: "refuse", reason: "defenseclaw: block", engine: { name: "defenseclaw+amd-rules", verdict: "refuse", latency_ms: 40, engines: [
      { ...dc, verdict: "refuse", severity: "CRITICAL", rule_ids: ["PATH-SSH-KEY"], latency_ms: 38 },
      { ...amd, verdict: "refuse", severity: "HIGH", rule_ids: ["AMD-CRED-PATH"], latency_ms: 2 }] } } });
  const refused = decisionSpansOfRow(refusedRow);
  assert.deepEqual(refused.map(view).map((v) => [v.name, v.start, v.end]), [
    ["apply_guardrail gas tool_call", ns(99.96), ns(100)], ["apply_guardrail defenseclaw tool_call", ns(99.96), ns(99.998)], ["apply_guardrail amd-rules tool_call", ns(99.96), ns(99.962)],
  ], "nothing ran, so admission ends at the row");
  assert.deepEqual(refused.map((c) => [c.span.attributes["gas.policy.decision"], c.span.status]), [["refuse", null], ["refuse", null], ["refuse", null]],
    "a refusal is a decision, not an error");
  assert.equal(refused[1].span.attributes["gas.policy.summary"], "DefenseClaw 1.0.12 refused, severity CRITICAL, rules PATH-SSH-KEY");
  assert.deepEqual(refused.map((c) => c.span.attributes["gen_ai.security.decision.type"]), ["deny", "deny", "deny"]);
  assert.equal(refused[0].span.attributes["gen_ai.security.decision.reason"], "defenseclaw: block: PATH-SSH-KEY, AMD-CRED-PATH",
    "GAS's reason names the rules that matched");
  assert.deepEqual(refused.slice(1).map((c) => [c.span.attributes["agent_control.action"], c.span.attributes["agent_control.matched"]]), [["deny", true], ["deny", true]]);
  const blocked = spanOfRow(refusedRow).span;
  assert.deepEqual([blocked.parentSpanId, blocked.startNs, blocked.endNs], [refused[0].span.spanId, ns(100), ns(100)],
    "a blocked call is still under its admission, with no length, as it did not run");
  assert.equal(blocked.status.code, STATUS_CODE.ERROR, "the blocked call is still an error");
  assert.equal(blocked.attributes["gas.axis.decision"], undefined, "and says nothing of a run");

  const down = decisionSpansOfRow(call({}, { engines: [dc, { name: "amd-rules", reachable: false, reason: "timeout", latency_ms: 30 }] }));
  assert.deepEqual([down[2].span.status.code, down[2].span.attributes["error.type"], down[1].span.status],
    [STATUS_CODE.ERROR, "engine_unreachable", null], "only an engine that gave no verdict is an error");
  assert.equal(down[2].span.attributes["agent_control.error_message"], "timeout");
  assert.deepEqual(down[0].span.attributes["gas.policy.decided_by"], ["defenseclaw"]);

  const unavailable = (row, why) => {
    const spans = decisionSpansOfRow(row);
    assert.ok(spans.every((c) => c.span.startNs === ns(99.8) && c.span.endNs === ns(99.8)
      && c.span.attributes["gas.timing"] === "unavailable" && c.span.attributes["gas.timing.why"] === why), `${why}: no length made up`);
    assert.equal(spanOfRow(row).span.startNs, ns(99.8), `${why}: execute_tool is the run alone`);
    return spans;
  };
  const held = unavailable(call({}, { approval: { approval_id: "ap-1", approver: "approver1" } }), "approved_after_hold");
  assert.deepEqual([held[0].span.attributes["gas.policy.approval_id"], held[0].span.attributes["gas.policy.approver"]], ["ap-1", "approver1"]);
  const hold = decisionSpansOfRow(call({ decision: "block", outcome: "not_run", result: undefined, admission: { decision: "require_approval", reason: "held",
    engine: { name: "amd-rules", verdict: "require_approval", latency_ms: 1 } } }));
  assert.deepEqual(["gas.policy.decision", "gen_ai.security.decision.type"].map((k) => hold[0].span.attributes[k]), ["require_approval", "deny"],
    "a hold is deny in the GenAI draft, which has no hold");
  const slow = unavailable(call({}, { engines: [{ ...dc, latency_ms: 50 }, amd] }), "engine_slower_than_admission");
  assert.equal(slow[1].span.attributes["gas.policy.latency_ns"], 50e6, "the measured latency is kept");
  unavailable(call({}, { latency_ms: undefined }), "no_admission_latency");
  assert.deepEqual(decisionSpansOfRow(call({ admission: { decision: "admit" } })), [], "no engine, no policy spans");
  assert.deepEqual(decisionSpansOfRow(call({ admission: undefined })), []);
  const single = decisionSpansOfRow(call({}, { name: "amd-rules", engines: undefined }));
  assert.deepEqual(single.map(view).map((v) => [v.name, v.parent]), [["apply_guardrail gas tool_call", TURN], ["apply_guardrail amd-rules tool_call", single[0].span.spanId]],
    "one engine is still a check under admission, as execute_tool is under admission too");
  assert.deepEqual([single[0].span.attributes["galileo.span.kind"], single[1].span.attributes["galileo.span.kind"]], [undefined, "control"],
    "so the engine is the Splunk control span, admission is not");
  assert.equal(spanOfRow(call({ admission: { decision: "admit" } })).span.parentSpanId, TURN, "a call with no checks stays under the turn");

  const classified = (consult, classify_ms = 120) => ({ id: 1, data: { event: "llm.turn_classified", time: 10, trace_id: T, span_id: "9".repeat(16),
    parent_span_id: TURN, identity: { session: "s" }, turn: 0, envelope: "ReadOnly", consult, classify_ms } });
  const ask = { producer: "defenseclaw", class: "clean", verdict: "admit", reachable: true, severity: "NONE", rule_ids: [], latency_ms: 80, policy_digest: "sha256:p" };
  const [prompt] = decisionSpansOfRow(classified(ask));
  assert.deepEqual(view(prompt), { name: "apply_guardrail defenseclaw llm_input", parent: TURN, start: ns(9.88), end: ns(9.96) },
    "the check starts with the classification and lasts its own latency, under the turn");
  assert.deepEqual(["gas.policy.engine", "gas.policy.stage", "gas.policy.class", "gas.timing"].map((k) => prompt.span.attributes[k]),
    ["defenseclaw", "prompt", "clean", "reconstructed"]);
  assert.deepEqual(["agent_control.applies_to", "agent_control.action"].map((k) => prompt.span.attributes[k]), ["trace_call", "observe"]);
  assert.match(prompt.span.attributes["gas.policy.checked"], /withheld by GAS: the prompt of turn 0/,
    "its input is the prompt, withheld when the ledger has no text");
  const [bad] = decisionSpansOfRow(classified({ ...ask, class: "CRITICAL", verdict: "refuse", severity: "CRITICAL", rule_ids: ["JB-1"] }));
  assert.deepEqual([bad.span.attributes["gas.policy.decision"], bad.span.status], ["refuse", null]);
  assert.deepEqual(decisionSpansOfRow(classified(null)), [], "no check, no span");
  const [late] = decisionSpansOfRow(classified(ask, 40));
  assert.deepEqual([late.span.startNs, late.span.endNs, late.span.attributes["gas.timing"]], [ns(10), ns(10), "unavailable"]);
});

test("a span's events are encoded as OTLP Span.events: time, name and attributes", () => {
  const body = encodeExportTraceRequest([{
    resource: { attributes: {} }, scope: { name: "gas.ledger", version: "1" },
    spans: [{ traceId: T, spanId: ROOT, name: "policy axis.taint", kind: SPAN_KIND.INTERNAL, startNs: 5n, endNs: 5n,
      attributes: {}, events: [{ timeNs: 5n, name: "gas.policy", attributes: { "gas.policy.decision": "taint" } }] }],
  }]);
  const span = one(one(one(body, 1), 2), 2);
  const ev = one(span, 11);
  assert.deepEqual([Buffer.from(one(ev, 1)).readBigUInt64LE(), text(one(ev, 2)), attrs(ev, 3)], [5n, "gas.policy", { "gas.policy.decision": "taint" }]);
});

test("every traced row reaches the receiver as protobuf with the key, project and agent stream; no span is under a model call; a re-run sends only new rows", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  try {
    const events = TURN();
    commit(dbPath, events);
    assert.deepEqual(await shipOtlp({ dbPath, otlp, pageSize: 4, spans: "all" }), { spans: 10, untraced: 0, rejected: 0, watermark: 9, error: null });
    assert.equal(rx.got.length, 3);
    for (const r of rx.got) {
      assert.equal(r.url, "/otel/v1/traces");
      assert.equal(r.headers["content-type"], "application/x-protobuf");
      assert.deepEqual([r.headers["splunk-ao-api-key"], r.headers.project, r.headers.logstream], ["k", "gas", "desk"]);
    }
    const spans = rx.spans();
    assert.deepEqual(spans.map((s) => s.attributes["gas.ledger.row"]).sort((a, b) => a - b), [1, 2, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert.deepEqual(spans.map((s) => s.name).sort(), [
      "axis.session_end", "axis.session_start", "chat Qwen3", "chat Qwen3", "execute_tool run", "execute_tool run", "invoke_agent", "llm.ingress",
      "llm.turn_classified", "policy axis.authority.changed",
    ]);
    const root = spans.filter((s) => s.name === "invoke_agent");
    assert.equal(root.length, 1, "sent once");
    assert.deepEqual([root[0].end, root[0].attributes["gas.turn.closed_by_row"]], [1_009_000_000_000n, 6],
      "with the page of the answer that closed it, though its llm.turn_classified was in an earlier page");
    assert.deepEqual([...new Set(spans.filter((s) => s.traceId === T && s.spanId !== ROOT).map((s) => s.parentSpanId))], [ROOT],
      "every span of the turn is under its root, though the ledger has the call under its request");
    const chats = new Set(spans.filter((s) => s.name.startsWith("chat")).map((s) => s.spanId));
    assert.ok(!spans.some((s) => chats.has(s.parentSpanId)), "no span is under a model call");
    const call = spans.find((s) => s.attributes["gen_ai.tool.call.id"] === "toolu_01");
    assert.deepEqual(call.links, [{ traceId: T, spanId: "b1b1b1b1b1b1b1b1", attributes: { "gas.link.type": "caused_by" } }]);
    const asked = spans.find((s) => s.spanId === "b1b1b1b1b1b1b1b1");
    assert.equal(JSON.parse(asked.attributes["gen_ai.output.messages"])[0].tool_calls[0].function.name, "run",
      "the tool named from the ledger's call row");
    assert.equal(await readFile(otlpWatermarkPath(dbPath), "utf8"), `9 ${events[8].event_id} all/all\n`, "the layers and the span set it was sent with");

    assert.deepEqual(await shipOtlp({ dbPath, otlp, spans: "all" }), { spans: 0, untraced: 0, rejected: 0, watermark: 9, error: null });
    assert.equal(rx.got.length, 3);
  } finally {
    await cleanup();
  }
});

test("while the receiver fails, nothing is marked sent: 5xx is retried, 401 is final; spans it rejects are counted, not resent", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const spans = "all";
  try {
    commit(dbPath, TURN().slice(0, 3));
    rx.answer((i) => (i === 1 ? [503, "busy"] : [200, "{}"]));
    assert.deepEqual(await shipOtlp({ dbPath, otlp, spans, retryBaseMs: 1 }), { spans: 3, untraced: 0, rejected: 0, watermark: 3, error: null });
    assert.equal(rx.got.length, 2, "the 503 was retried");

    commit(dbPath, TURN().slice(3, 5));
    rx.answer(() => [401, '{"detail":"API Key is missing"}']);
    const refused = await shipOtlp({ dbPath, otlp, spans, retryBaseMs: 1 });
    assert.deepEqual([refused.spans, refused.watermark], [0, 3]);
    assert.match(refused.error, /401: \{"detail":"API Key is missing"\}/);
    assert.equal(rx.got.length, 3, "a 401 is not retried");

    rx.answer(() => [200, '{"partialSuccess":{"rejectedSpans":"1","errorMessage":"Group 0: Run not found"}}']);
    const partial = await shipOtlp({ dbPath, otlp, spans, retryBaseMs: 1 });
    assert.deepEqual([partial.spans, partial.rejected, partial.watermark], [2, 1, 5]);
    assert.match(partial.error, /1 span\(s\) rejected: Group 0: Run not found/);
    assert.deepEqual(await shipOtlp({ dbPath, otlp, spans }), { spans: 0, untraced: 0, rejected: 0, watermark: 5, error: null });
  } finally {
    await cleanup();
  }
});

// ExportTraceServiceResponse { partial_success = 1 { rejected_spans = 1; error_message = 2 } },
// written byte by byte from the wire format.
function binaryPartialSuccess(rejected, message) {
  const msg = Buffer.from(message, "utf8");
  const inner = Buffer.concat([Buffer.from([0x08, rejected]), Buffer.from([0x12, msg.length]), msg]);
  return Buffer.concat([Buffer.from([0x0a, inner.length]), inner]);
}
const PROTOBUF = { "content-type": "application/x-protobuf" };

test("a binary answer's partial_success is read: rejected spans are counted and reported, not resent; an empty one rejects none", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const spans = "all";
  try {
    commit(dbPath, TURN().slice(0, 3));
    rx.answer(() => [200, binaryPartialSuccess(1, "span 2: name too long"), PROTOBUF]);
    const partial = await shipOtlp({ dbPath, otlp, spans, retryBaseMs: 1 });
    assert.deepEqual([partial.spans, partial.rejected, partial.watermark], [3, 1, 3]);
    assert.match(partial.error, /1 span\(s\) rejected: span 2: name too long/);
    assert.equal(rx.got.length, 1, "a partial success is not retried");

    commit(dbPath, TURN().slice(3, 5));
    rx.answer(() => [200, Buffer.alloc(0), PROTOBUF]);
    assert.deepEqual(await shipOtlp({ dbPath, otlp, spans }), { spans: 2, untraced: 0, rejected: 0, watermark: 5, error: null });
  } finally {
    await cleanup();
  }
});

test("a 2xx answer that is not an OTLP response leaves the page unshipped, as which spans were taken is not known", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  try {
    commit(dbPath, TURN().slice(0, 3));
    rx.answer(() => [200, Buffer.from([0x0a, 0x40, 0x01]), PROTOBUF]);
    const r = await shipOtlp({ dbPath, otlp, spans: "all", retryBaseMs: 1 });
    assert.deepEqual([r.spans, r.watermark], [0, 0]);
    assert.match(r.error, /200, but its answer is not an OTLP response/);
    rx.answer(() => [200, "<html>ok</html>", { "content-type": "text/html" }]);
    assert.match((await shipOtlp({ dbPath, otlp, spans: "all", retryBaseMs: 1 })).error, /not an OTLP response/);
  } finally {
    await cleanup();
  }
});

test("a redirect is not followed: nothing reaches where it points, the key with it, and the page stays unshipped", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const elsewhere = await receiver();
  try {
    commit(dbPath, TURN().slice(0, 3));
    for (const status of [301, 307, 308]) {
      rx.answer(() => [status, "", { location: elsewhere.url }]);
      const r = await shipOtlp({ dbPath, otlp, spans: "all", retryBaseMs: 1 });
      assert.deepEqual([r.spans, r.watermark], [0, 0], `${status}`);
      assert.match(r.error, new RegExp(`redirected \\(${status} to ${elsewhere.url.replace(/[.]/g, "\\.")}\\)`));
    }
    assert.equal(elsewhere.got.length, 0, "the redirect's target got no request, and no key");
    assert.equal(rx.got.length, 3, "a redirect is not retried");
  } finally {
    await elsewhere.close();
    await cleanup();
  }
});

test("a ledger replaced under the watermark is refused; the work layer alone leaves authority rows out, and a run with other layers is refused", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  try {
    const events = TURN();
    events.splice(7, 0, { event_id: eid(), event: "axis.turn_end", time: 1009.8, identity, trace_id: T, span_id: "f1f1f1f1f1f1f1f1", parent_span_id: ROOT });
    commit(dbPath, events);
    const work = new Set(["work"]);
    assert.deepEqual(await shipOtlp({ dbPath, otlp, layers: work, spans: "all" }), { spans: 9, untraced: 0, withheld: 2, rejected: 0, watermark: 10, error: null });
    assert.ok(!rx.spans().some((s) => s.name === "axis.turn_end"));
    await assert.rejects(shipOtlp({ dbPath, otlp, spans: "all" }), /shipped with layers\/spans work\/all, not all\/all/);

    for (const f of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) await rm(f, { force: true });
    commit(dbPath, TURN());
    await assert.rejects(shipOtlp({ dbPath, otlp, layers: work, spans: "all" }), /not the ledger that was shipped/);
  } finally {
    await cleanup();
  }
});

test("by default only Splunk's span types (agent, model call, tool call) and control spans are sent and the rest counted; `all` adds the others as workflow spans; a run with the other set is refused", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const other = await fixture();
  try {
    commit(dbPath, TURN());
    assert.deepEqual(await shipOtlp({ dbPath, otlp }), { spans: 6, untraced: 0, others: 4, rejected: 0, watermark: 9, error: null });
    const genai = rx.spans();
    assert.deepEqual(genai.map((s) => s.name).sort(),
      ["chat Qwen3", "chat Qwen3", "execute_tool run", "execute_tool run", "invoke_agent", "policy axis.authority.changed"]);
    assert.deepEqual([...new Set(genai.filter((s) => s.attributes["gas.span.type"] !== "control").map((s) => s.attributes["gen_ai.operation.name"]))].sort(),
      ["chat", "execute_tool", "invoke_agent"]);
    assert.match(await readFile(otlpWatermarkPath(dbPath), "utf8"), / all\/genai\n$/);
    await assert.rejects(shipOtlp({ dbPath, otlp, spans: "all" }), /shipped with layers\/spans all\/genai, not all\/all/);
    await assert.rejects(shipOtlp({ dbPath, otlp, spans: "everything" }), /unknown span set everything \(genai or all\)/);

    commit(other.dbPath, TURN());
    assert.deepEqual(await shipOtlp({ dbPath: other.dbPath, otlp: other.otlp, spans: "all" }), { spans: 10, untraced: 0, rejected: 0, watermark: 9, error: null });
    for (const s of other.rx.spans()) {
      const needs = s.attributes["gen_ai.operation.name"] === "execute_tool"
        ? ["gen_ai.tool.name", "gen_ai.tool.call.arguments", "gen_ai.tool.call.result"]
        : ["gen_ai.input.messages", "gen_ai.output.messages"];
      assert.ok(needs.every((k) => typeof s.attributes[k] === "string" && s.attributes[k]), `${s.name} has ${needs.join(", ")}`);
    }
  } finally {
    await cleanup();
    await other.cleanup();
  }
});

test("a tool or policy row written outside its turn goes under the turn it happened in (an approval under the turn it names); housekeeping rows go with `all` only", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const T2 = "5".repeat(32);
  const ROOT2 = "6".repeat(16);
  const rows = [...TURN(), ...[
    { event: "llm.turn_classified", time: 1012, identity, trace_id: T2, span_id: "7".repeat(16), parent_span_id: ROOT2, turn: 1, envelope: "ReadOnly" },
    { event: "axis.catalog.admit", time: 1012.1, identity, campaign_id: "W", authorities: [], held: [] },
    { event: "axis.fetch", time: 1012.5, identity, trace_id: ST, span_id: "8".repeat(16), parent_span_id: null,
      fetch: { tool_use_id: "toolu_09", url: "https://example.com" }, decision: "refuse" },
    { event: "axis.approval.decided", time: 1013, campaign_id: "W", approval: { approval_id: "0123456789abcdef", session: S, turn: 0, outcome: "expired" } },
    { event: "axis.lineage.authority_mismatch", time: 1013.5, identity, campaign_id: "W", reason: "omitted" },
    { event: "axis.policy_probe.admitted", time: 1014, campaign_id: "P", leases: [] },
    { event: "axis.receipt.redeemed", time: 1014.1, campaign_id: "P", command_id: "probe-1", lease_id: "P1" },
    { event: "axis.terminal.attach", time: 1014.2, identity, campaign_id: "W", uid: 1000 },
  ].map((e) => ({ event_id: eid(), ...e }))];
  try {
    commit(dbPath, rows);
    const { others } = await shipOtlp({ dbPath, otlp });
    const spans = rx.spans();
    const of = (event) => spans.find((s) => JSON.parse(s.attributes["gas.data"] ?? "{}").event === event);
    const where = (s) => [s?.traceId, s?.parentSpanId];
    assert.deepEqual(where(of("axis.catalog.admit")), [T2, ROOT2], "the catalog admit under the turn current at it");
    assert.deepEqual(where(of("axis.fetch")), [T2, ROOT2], "a fetch written on the session's trace, under its turn");
    assert.equal(of("axis.fetch").attributes["gas.trace.written"], ST, "where it was written is kept");
    assert.deepEqual(where(of("axis.approval.decided")), [T, ROOT], "an approval under the turn it names, though decided in a later one");
    assert.equal(of("axis.approval.decided").attributes["gas.trace.written"] ?? null, null);
    for (const e of ["axis.lineage.authority_mismatch", "axis.policy_probe.admitted", "axis.receipt.redeemed", "axis.terminal.attach"]) {
      assert.equal(of(e), undefined, `${e} is housekeeping`);
    }
    assert.equal(others, 5 + 4, "and counted with the others: the turns' workflow rows and the four");
  } finally {
    await cleanup();
  }
});

test("a turn nothing closed ends where the session's next turn begins, or where the session ends; a closer after that does not end it again", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const [A, B, C] = ["1", "2", "3"].map((d) => d.repeat(32));
  const [RA, RB, RC] = ["4", "5", "6"].map((d) => d.repeat(16));
  const turn = (trace, root, n, time) => ({ event: "llm.turn_classified", time, identity, trace_id: trace, span_id: `${7 + n}`.repeat(16), parent_span_id: root, turn: n, envelope: "ReadOnly" });
  const chat = (trace, root, time, stop, s) => ({ event: "llm.request", time, identity, trace_id: trace, span_id: s, parent_span_id: root,
    request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, stop_reason: stop, tool_use_ids: [] } });
  const rows = [
    turn(A, RA, 0, 100), chat(A, RA, 101, "refusal", "b".repeat(16)),
    turn(B, RB, 1, 102), { event: "axis.turn_end", time: 102.5, identity, trace_id: A, span_id: "c".repeat(16), parent_span_id: RA, turn_end: { turn: 0, reason: "next_turn" } },
    chat(B, RB, 103, "end_turn", "d".repeat(16)),
    turn(C, RC, 2, 104), chat(C, RC, 105, "refusal", "e".repeat(16)),
    { event: "llm.session_end", time: 106, identity, trace_id: ST, span_id: "f".repeat(16), parent_span_id: null },
  ].map((e) => ({ event_id: eid(), ...e }));
  try {
    commit(dbPath, rows);
    await shipOtlp({ dbPath, otlp });
    const roots = rx.spans().filter((s) => s.name === "invoke_agent").map((s) => [s.traceId, s.spanId, Number(s.end / 1_000_000n) / 1000]);
    assert.deepEqual(roots.sort(), [[A, RA, 102], [B, RB, 103], [C, RC, 106]].sort(),
      "the refused turn ends as the resent one begins, once; the last ends with the session");
  } finally {
    await cleanup();
  }
});

test("the turn's root names its agent, the harness of its session; a subagent's turns are in the delegating turn's trace, under the delegate call that started it", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const SUB = "sess-sub";
  const subIdentity = { ...identity, session: SUB };
  const [P, Q] = ["1", "2"].map((d) => d.repeat(32));
  const [RP, RQ] = ["3", "4"].map((d) => d.repeat(16));
  const DELEGATE = "5".repeat(16);
  const harness = { client: "claude-code", client_version: "2.1.121", release: { status: "pinned", harness: "claude-code", version: "2.1.121" } };
  const chat = (who, trace, root, time, s, asked = []) => ({ event: "llm.request", time, identity: who, trace_id: trace, span_id: s, parent_span_id: root, harness,
    attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, tool_use_ids: asked } });
  const rows = [
    { event: "axis.session_start", time: 99, identity, trace_id: ST, span_id: "f".repeat(16), parent_span_id: null },
    { event: "llm.turn_classified", time: 100, identity, trace_id: P, span_id: "a".repeat(16), parent_span_id: RP, turn: 0, envelope: "ExecuteLocal" },
    chat(identity, P, RP, 101, "b".repeat(16), ["toolu_d1"]),
    { event: "axis.subagent.start", time: 102, identity, trace_id: ST, span_id: DELEGATE, parent_span_id: null, lease_id: "L1",
      links: [{ trace_id: P, span_id: "b".repeat(16), attributes: { "gas.link.type": "asked_by" } }],
      subagent: { session: SUB, lease_id: "L2", parent_lease_id: "L1", tool_use_id: "toolu_d1", depth: 1, root_session: S } },
    { event: "axis.session_start", time: 102.1, identity: subIdentity, trace_id: "6".repeat(32), span_id: "7".repeat(16), parent_span_id: null,
      links: [{ trace_id: ST, span_id: DELEGATE, attributes: { "gas.link.type": "delegated_by" } }] },
    { event: "llm.turn_classified", time: 102.2, identity: subIdentity, trace_id: Q, span_id: "8".repeat(16), parent_span_id: RQ, turn: 0, envelope: "ExecuteLocal" },
    chat(subIdentity, Q, RQ, 102.5, "9".repeat(16), ["toolu_s1"]),
    { event: "axis.toolcall", time: 103, identity: subIdentity, trace_id: Q, span_id: "c".repeat(16), parent_span_id: "9".repeat(16), lease_id: "L2",
      attributes: { "tool.name": "run" }, command: { seq: 0, argv_redacted: ["pytest"] }, decision: "allow", outcome: "ok",
      harness: { tool_use_id: "toolu_s1" }, result: { exit: 0, duration_ms: 200 } },
    chat(subIdentity, Q, RQ, 104, "d".repeat(16)),
    { event: "axis.subagent.end", time: 104.5, identity, trace_id: ST, span_id: "1".repeat(16), parent_span_id: null, lease_id: "L1",
      subagent: { session: SUB, lease_id: "L2", tool_use_id: "toolu_d1", outcome: "answered" } },
    chat(identity, P, RP, 105, "e".repeat(16)),
  ].map((e) => ({ event_id: eid(), ...e }));
  try {
    commit(dbPath, rows);
    await shipOtlp({ dbPath, otlp, spans: "all" });
    const spans = rx.spans();
    const roots = spans.filter((s) => s.attributes["gen_ai.operation.name"] === "invoke_agent");
    const [parent, sub] = [RP, RQ].map((id) => roots.find((s) => s.spanId === id));
    assert.deepEqual([parent.name, parent.attributes["gen_ai.agent.name"], parent.attributes["gen_ai.agent.id"], parent.attributes["gen_ai.agent.version"]],
      ["invoke_agent claude-code", "claude-code", S, "2.1.121"], "named for the harness its model calls came from");
    assert.deepEqual([parent.traceId, parent.parentSpanId], [P, null]);
    assert.deepEqual([sub.name, sub.attributes["gen_ai.agent.name"], sub.attributes["gen_ai.agent.id"], sub.attributes["gas.session"]],
      ["invoke_agent claude-code subagent", "claude-code subagent", SUB, SUB]);
    assert.deepEqual([sub.traceId, sub.parentSpanId], [P, DELEGATE], "the subagent's turn under the delegate call, in the delegating turn's trace");
    assert.deepEqual([sub.attributes["gas.trace.written"], sub.attributes["gas.agent.parent_session"], sub.attributes["gas.agent.depth"]], [Q, S, 1]);
    const delegate = spans.find((s) => s.spanId === DELEGATE);
    assert.deepEqual([delegate.name, delegate.traceId, delegate.parentSpanId], ["execute_tool delegate", P, RP]);
    assert.equal(delegate.attributes["gen_ai.agent.name"], "claude-code", "the delegate call is the parent's");

    const subs = spans.filter((s) => s.attributes["gas.session"] === SUB);
    assert.ok(subs.length >= 5, subs.map((s) => s.name).join(", "));
    assert.deepEqual([...new Set(subs.map((s) => s.traceId))], [P], "every span of the subagent is in the one trace");
    assert.deepEqual([...new Set(subs.map((s) => s.attributes["gen_ai.conversation.id"]))], [S], "in the delegating session's conversation");
    assert.deepEqual([...new Set(subs.map((s) => s.resource["splunk_ao.session.id"]))], [S]);
    assert.deepEqual(spans.filter((s) => s.traceId === P && s.parentSpanId === null).map((s) => s.spanId), [RP], "the trace has one span with no parent");
    const start = subs.find((s) => s.name === "axis.session_start");
    assert.equal(start.parentSpanId, DELEGATE, "its session's own rows under the call too");
    assert.deepEqual(start.links.map((l) => [l.traceId, l.spanId]), [[P, DELEGATE]]);
    const ran = subs.find((s) => s.name === "execute_tool run");
    assert.deepEqual([ran.parentSpanId, ran.attributes["gen_ai.agent.name"], ran.links.map((l) => l.traceId)], [RQ, "claude-code subagent", [P]],
      "a subagent's call under its own turn, its caused_by link moved with it");
    const chats = new Set(spans.filter((s) => s.name.startsWith("chat")).map((s) => s.spanId));
    assert.ok(!spans.some((s) => chats.has(s.parentSpanId)), "no span is under a model call");
    assert.equal(spans.find((s) => s.name === "axis.session_start" && s.attributes["gas.session"] === SUB).attributes["gen_ai.agent.name"], undefined,
      "a workflow span gets no agent name, which would make it an agent");
  } finally {
    await cleanup();
  }
});

test("spans start in the order things happened: the turn from its classification, the prompt's check, then the model call; a delegate call lasts until its subagent ends", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const P = "1".repeat(32);
  const RP = "3".repeat(16);
  const DELEGATE = "5".repeat(16);
  const ns = (s) => BigInt(Math.round(s * 1e6)) * 1000n;
  const consult = { producer: "defenseclaw", version: "1.0.12", class: "benign", verdict: "allow", severity: "NONE", rule_ids: [], latency_ms: 30 };
  const rows = [
    { event: "axis.session_start", time: 99, identity, trace_id: ST, span_id: "f".repeat(16), parent_span_id: null },
    { event: "llm.turn_classified", time: 100, identity, trace_id: P, span_id: "a".repeat(16), parent_span_id: RP, turn: 0, envelope: "ExecuteLocal",
      classify_ms: 40, consult },
    { event: "llm.request", time: 102, identity, trace_id: P, span_id: "b".repeat(16), parent_span_id: RP, attributes: { "gen_ai.provider.name": "anthropic" },
      request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, duration_ms: 2050, tool_use_ids: ["toolu_d1"] } },
    { event: "axis.subagent.start", time: 102.5, identity, trace_id: ST, span_id: DELEGATE, parent_span_id: null, lease_id: "L1",
      links: [{ trace_id: P, span_id: "b".repeat(16), attributes: { "gas.link.type": "asked_by" } }],
      subagent: { session: "sess-sub", tool_use_id: "toolu_d1", depth: 1, root_session: S } },
    { event: "axis.subagent.end", time: 108, identity, trace_id: ST, span_id: "6".repeat(16), parent_span_id: null,
      subagent: { session: "sess-sub", tool_use_id: "toolu_d1", outcome: "answered", duration_ms: 5500 } },
    { event: "llm.request", time: 109, identity, trace_id: P, span_id: "c".repeat(16), parent_span_id: RP, attributes: { "gen_ai.provider.name": "anthropic" },
      request: { seq: 1, model: "m" }, decision: "allow", result: { status: 200, duration_ms: 900 } },
  ].map((e) => ({ event_id: eid(), ...e }));
  try {
    commit(dbPath, rows);
    await shipOtlp({ dbPath, otlp });
    const spans = rx.spans().filter((s) => s.traceId === P);
    const at = (pred) => spans.find(pred);
    const root = at((s) => s.spanId === RP);
    const check = at((s) => s.name === "apply_guardrail defenseclaw llm_input");
    const [first, second] = ["b", "c"].map((d) => at((s) => s.spanId === d.repeat(16)));
    const delegate = at((s) => s.spanId === DELEGATE);
    assert.equal(root.start, ns(99.96), "the turn starts where its classification, and the prompt's check, began");
    assert.deepEqual([check.parentSpanId, check.start, check.end], [RP, ns(99.96), ns(99.99)]);
    assert.deepEqual([first.start, first.end], [ns(100), ns(102)], "the first model call went upstream once the turn was classified");
    assert.deepEqual([second.start, second.end], [ns(108.1), ns(109)], "a later call keeps its own length");
    assert.deepEqual([delegate.parentSpanId, delegate.start, delegate.end], [RP, ns(102.5), ns(108)], "the delegate call lasts until its subagent ends");
    const byId = new Map(spans.map((s) => [s.spanId, s]));
    for (const s of spans.filter((x) => byId.has(x.parentSpanId))) {
      assert.ok(s.start >= byId.get(s.parentSpanId).start, `${s.name} starts inside ${byId.get(s.parentSpanId).name}`);
    }
  } finally {
    await cleanup();
  }
});

test("a delegate call is sent once it has ended, with its length, as rows land one by one; a model call of the delegating session meanwhile does not end it, and with no end row its turn's end does", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const SUB = "sess-sub";
  const subIdentity = { ...identity, session: SUB };
  const [P, Q] = ["1", "2"].map((d) => d.repeat(32));
  const [RP, RQ] = ["3", "4"].map((d) => d.repeat(16));
  const [D1, D2] = ["5", "6"].map((d) => d.repeat(16));
  const ns = (s) => BigInt(Math.round(s * 1e6)) * 1000n;
  const chat = (who, trace, root, time, s, asked = []) => ({ event: "llm.request", time, identity: who, trace_id: trace, span_id: s, parent_span_id: root,
    attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, tool_use_ids: asked } });
  const start = (time, span, sub, call) => ({ event: "axis.subagent.start", time, identity, trace_id: ST, span_id: span, parent_span_id: null, lease_id: "L1",
    subagent: { session: sub, tool_use_id: call, depth: 1, root_session: S } });
  const rows = [
    { event: "axis.session_start", time: 99, identity, trace_id: ST, span_id: "f".repeat(16), parent_span_id: null },
    { event: "llm.turn_classified", time: 100, identity, trace_id: P, span_id: "a".repeat(16), parent_span_id: RP, turn: 0, envelope: "ExecuteLocal" },
    chat(identity, P, RP, 101, "b".repeat(16), ["toolu_d1"]),
    start(102, D1, SUB, "toolu_d1"),
    { event: "llm.turn_classified", time: 102.2, identity: subIdentity, trace_id: Q, span_id: "8".repeat(16), parent_span_id: RQ, turn: 0, envelope: "ExecuteLocal" },
    chat(subIdentity, Q, RQ, 103, "9".repeat(16)),
    chat(identity, P, RP, 103.5, "c".repeat(16), ["toolu_side"]),
    { event: "axis.subagent.end", time: 106, identity, trace_id: ST, span_id: "7".repeat(16), parent_span_id: null, lease_id: "L1",
      subagent: { session: SUB, tool_use_id: "toolu_d1", outcome: "answered" } },
    chat(identity, P, RP, 107, "d".repeat(16), ["toolu_d2"]),
    start(108, D2, "sess-lost", "toolu_d2"),
    { event: "axis.turn_end", time: 112, identity, trace_id: P, span_id: "e".repeat(16), parent_span_id: RP, turn_end: { turn: 0, reason: "next_turn" } },
  ].map((e) => ({ event_id: eid(), ...e }));
  try {
    commit(dbPath, rows.slice(0, 7));
    await shipOtlp({ dbPath, otlp, pageSize: 1 });
    const early = rx.spans();
    assert.ok(!early.some((s) => s.spanId === D1), "not sent while its subagent runs, nor ended by the delegating harness's other model call");
    assert.ok(early.some((s) => s.spanId === RQ && s.parentSpanId === D1), "the subagent's spans go out under it before it does");

    commit(dbPath, rows.slice(7));
    await shipOtlp({ dbPath, otlp, pageSize: 1 });
    const sent = (id) => rx.spans().filter((s) => s.spanId === id);
    assert.equal(sent(D1).length, 1, "sent once");
    assert.deepEqual([sent(D1)[0].traceId, sent(D1)[0].parentSpanId, sent(D1)[0].start, sent(D1)[0].end], [P, RP, ns(102), ns(106)],
      "with its subagent's end");
    assert.equal(sent(D2).length, 1);
    assert.deepEqual([sent(D2)[0].start, sent(D2)[0].end], [ns(108), ns(112)], "a subagent that wrote no end: its call ends with the turn");
  } finally {
    await cleanup();
  }
});

test("a session that makes no model call through GAS, as an MCP host, is named for the harness its rows name; once a model call names it, for that", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const host = { ...identity, session: "mcp-host" };
  const run = (time, span) => ({ event: "axis.toolcall", time, identity: host, trace_id: "7".repeat(32), span_id: span, parent_span_id: null,
    campaign_id: "C1", lease_id: "L9", attributes: { "tool.name": "run" }, command: { seq: 0, argv_redacted: ["ls"] }, decision: "allow", outcome: "ok",
    harness: { client: "cursor", client_version: "3.1", tool_use_id: `toolu_${span}` }, result: { exit: 0, duration_ms: 10 } });
  const rows = [
    run(100, "a".repeat(16)), run(101, "b".repeat(16)),
    { event: "llm.request", time: 102, identity: host, trace_id: "8".repeat(32), span_id: "c".repeat(16), parent_span_id: null, campaign_id: "C1",
      harness: { client: "cursor", release: { status: "pinned", harness: "claude-code", version: "2.1.121" } },
      attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, tool_use_ids: [] } },
    run(103, "d".repeat(16)),
  ].map((e) => ({ event_id: eid(), ...e }));
  try {
    commit(dbPath, rows.slice(0, 2));
    await shipOtlp({ dbPath, otlp, pageSize: 1 });
    commit(dbPath, rows.slice(2));
    await shipOtlp({ dbPath, otlp, pageSize: 1 });
    const named = (span) => rx.spans().find((s) => s.spanId === span).attributes;
    assert.deepEqual(["a", "b"].map((d) => [named(d.repeat(16))["gen_ai.agent.name"], named(d.repeat(16))["gen_ai.agent.id"]]),
      [["cursor", "mcp-host"], ["cursor", "mcp-host"]]);
    assert.equal(named("d".repeat(16))["gen_ai.agent.name"], "claude-code", "a model call's pinned harness names it from then on");
  } finally {
    await cleanup();
  }
});

test("live: a turn opens at the row its agent is named by, before the page's spans, with its prompt and no answer; it closes with its answer; a subagent's turn neither opens nor closes the trace; a delegate call is sent once its subagent ends", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const SUB = "sess-sub";
  const subIdentity = { ...identity, session: SUB };
  const [P, Q, P2] = ["1", "2", "6"].map((d) => d.repeat(32));
  const [RP, RQ, RP2] = ["3", "4", "7"].map((d) => d.repeat(16));
  const DELEGATE = "5".repeat(16);
  const harness = { client: "claude-code", release: { status: "pinned", harness: "claude-code", version: "2.1.121" } };
  const chat = (who, trace, root, time, s, asked = []) => ({ event: "llm.request", time, identity: who, trace_id: trace, span_id: s, parent_span_id: root, harness,
    attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, tool_use_ids: asked } });
  const rows = [
    { event: "axis.session_start", time: 99, identity, trace_id: ST, span_id: "f".repeat(16), parent_span_id: null },
    { event: "llm.turn_classified", time: 100, identity, trace_id: P, span_id: "a".repeat(16), parent_span_id: RP, turn: 0, envelope: "ExecuteLocal" },
    chat(identity, P, RP, 101, "b".repeat(16), ["toolu_d1"]),
    { event: "axis.subagent.start", time: 102, identity, trace_id: ST, span_id: DELEGATE, parent_span_id: null, lease_id: "L1",
      links: [{ trace_id: P, span_id: "b".repeat(16), attributes: { "gas.link.type": "asked_by" } }],
      subagent: { session: SUB, tool_use_id: "toolu_d1", depth: 1, root_session: S } },
    { event: "llm.turn_classified", time: 102.2, identity: subIdentity, trace_id: Q, span_id: "8".repeat(16), parent_span_id: RQ, turn: 0, envelope: "ExecuteLocal" },
    chat(subIdentity, Q, RQ, 104, "d".repeat(16)),
    { event: "axis.subagent.end", time: 104.5, identity, trace_id: ST, span_id: "9".repeat(16), parent_span_id: null,
      subagent: { session: SUB, tool_use_id: "toolu_d1", outcome: "answered" } },
    chat(identity, P, RP, 105, "e".repeat(16)),
    { event: "llm.turn_classified", time: 106, identity, trace_id: P2, span_id: "c".repeat(16), parent_span_id: RP2, turn: 1, envelope: "ReadOnly" },
    chat(identity, P2, RP2, 107, "0123456789abcdef"),
  ].map((e) => ({ event_id: eid(), ...e }));
  const log = [];
  const live = {
    open: async (span, conversation) => { log.push(["open", span.traceId, span.spanId, conversation, span]); return "opened"; },
    close: async (span, { closeTrace }) => { log.push(["close", span.traceId, span.spanId, closeTrace, span]); return "closed"; },
  };
  const fetchImpl = async (url, init) => {
    log.push(["otlp", spansIn(Buffer.from(init.body)).map((s) => s.spanId)]);
    return fetch(url, init);
  };
  try {
    commit(dbPath, rows);
    const r = await shipOtlp({ dbPath, otlp, live, fetchImpl, pageSize: 1 });
    assert.equal(r.error, null);
    assert.deepEqual([r.opened, r.closed], [2, 3]);
    const opens = log.filter(([k]) => k === "open");
    assert.deepEqual(opens.map(([, t, s, c]) => [t, s, c]), [[P, RP, S], [P2, RP2, S]], "the top turns open; the subagent's does not");
    const firstOpen = log.findIndex(([k]) => k === "open");
    assert.deepEqual(log[firstOpen + 1], ["otlp", [RP, "b".repeat(16)]],
      "the session's first turn opens at the model call that names it, before that page's spans, its root in them");
    const second = log.findIndex(([k, t]) => k === "open" && t === P2);
    assert.deepEqual(log[second + 1], ["otlp", [RP2]], "a later turn opens at its classification, its agent named by then");
    for (const [, , , , span] of opens) {
      assert.equal(span.name, "invoke_agent claude-code", "opened with its agent's name");
      assert.equal(span.parentSpanId, null);
      assert.ok(span.attributes["gen_ai.input.messages"]);
      assert.equal(span.attributes["gen_ai.output.messages"], undefined, "no answer yet: the receiver keeps the first it gets");
    }
    const sent = rx.spans();
    const early = sent.find((s) => s.spanId === RQ && s.attributes["gen_ai.output.messages"] === undefined);
    assert.ok(early, "the subagent's turn is sent as it opens too");
    assert.deepEqual([early.traceId, early.parentSpanId, early.name], [P, DELEGATE, "invoke_agent claude-code subagent"]);

    const closes = log.filter(([k]) => k === "close");
    assert.deepEqual(closes.map(([, t, s, top]) => [t, s, top]), [[P, RQ, false], [P, RP, true], [P2, RP2, true]],
      "a subagent's turn gives its root its answer and leaves the trace open; a top turn closes it");
    for (const [, , , , span] of closes) assert.ok(span.attributes["gen_ai.output.messages"], "closed with its answer");
    const closeP = log.findIndex(([k, , s]) => k === "close" && s === RP);
    assert.ok(log[closeP + 1][0] === "otlp" && log[closeP + 1][1].includes(RP),
      "closed before the page that resends its root: the resend can complete the trace, and a complete trace takes no answer");

    const delegates = sent.filter((s) => s.spanId === DELEGATE);
    assert.equal(delegates.length, 1, "the delegate call is sent once its subagent ends");
    assert.equal(delegates[0].end, BigInt(104.5e9), "lasting until then");
  } finally {
    await cleanup();
  }
});

test("live: a turn that closes in the page it opens in goes as without live; one that cannot be opened is reported and sent when it ends", async () => {
  const { rx, dbPath, otlp, cleanup } = await fixture();
  const harness = { client: "claude-code", release: { harness: "claude-code" } };
  const rows = [
    { event: "llm.turn_classified", time: 100, identity, trace_id: T, span_id: "a".repeat(16), parent_span_id: ROOT, turn: 0 },
    { event: "llm.request", time: 101, identity, trace_id: T, span_id: "b".repeat(16), parent_span_id: ROOT, harness,
      attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, tool_use_ids: ["toolu_1"] } },
    { event: "llm.request", time: 103, identity, trace_id: T, span_id: "c".repeat(16), parent_span_id: ROOT, harness,
      attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 1, model: "m" }, decision: "allow", result: { status: 200 } },
  ].map((e) => ({ event_id: eid(), ...e }));
  const calls = [];
  try {
    commit(dbPath, rows);
    const whole = await shipOtlp({ dbPath, otlp, statePath: `${dbPath}.whole`, live: {
      open: async () => calls.push("open"), close: async () => (calls.push("close"), "not open") } });
    assert.deepEqual([whole.error, whole.opened, whole.closed, calls], [null, 0, 0, []], "neither opened nor closed");
    const roots = rx.spans().filter((s) => s.spanId === ROOT);
    assert.equal(roots.length, 1);
    assert.ok(roots[0].attributes["gen_ai.output.messages"]);

    const before = rx.spans().length;
    const said = [];
    const failed = await shipOtlp({ dbPath, otlp, statePath: `${dbPath}.failed`, pageSize: 1, onLiveError: (m) => said.push(m), live: {
      open: async () => { throw new Error("Agent Observability API unreachable: down"); }, close: async () => "not open" } });
    assert.deepEqual([failed.error, failed.watermark, failed.opened], [null, 3, 0], "the pages go on");
    assert.deepEqual([said.length, /not shown live.*unreachable: down/.test(said[0])], [1, true]);
    const late = rx.spans().slice(before).filter((x) => x.spanId === ROOT);
    assert.equal(late.length, 1, "its root is sent once, at its end");
    assert.ok(late[0].attributes["gen_ai.output.messages"]);
  } finally {
    await cleanup();
  }
});

// Agent Observability as its docs and the Halo runs show it: a trace that comes
// over OTLP is complete; a span keeps the first output and status it gets, a
// resent one changes its times; a root sent again with its answer completes an
// open trace; a complete trace takes no update.
function fakeAo({ refuse = () => null, ingest = true } = {}) {
  const traces = new Map();
  const calls = [];
  const waits = [];
  const uuid = (t) => traceUuid(t);
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  const otlp = (body) => {
    for (const s of decode(Buffer.from(body)).flatMap((g) => g.scopes.flatMap((x) => x.spans))) {
      const id = uuid(s.traceId);
      if (!traces.has(id)) traces.set(id, { is_complete: true, output: null, spans: new Map() });
      const t = traces.get(id);
      const output = messageText(s.attributes["gen_ai.output.messages"] ?? "");
      const known = t.spans.get(s.spanId);
      if (!known) t.spans.set(s.spanId, { output, error: s.attributes["error.type"] ? 500 : null });
      if (!s.parentSpanId && output !== null) {
        t.is_complete = true;
        t.output ??= output;
      }
    }
  };
  const fetchImpl = async (url, init) => {
    const { pathname: path, searchParams } = new URL(url);
    if (path.endsWith("/otel")) {
      if (ingest) otlp(init.body);
      return json(200, {});
    }
    const body = init.body ? JSON.parse(init.body) : null;
    calls.push([init.method, path, body, searchParams.get("starting_token")]);
    const no = refuse(init.method, path, body);
    if (no) return json(no, { detail: "refused" });
    if (path === "/v2/projects/paginated") return json(200, { projects: [{ id: "p", name: "e2e" }] });
    if (path === "/v2/projects/p/log_streams/search") return json(200, { log_streams: [{ id: "s", name: "desk" }] });
    const [, kind, id] = path.match(/^\/v2\/projects\/p\/(traces|spans)(?:\/(.+))?$/) ?? [];
    if (init.method === "POST") {
      const t = body.traces[0];
      if (traces.has(t.id)) return json(422, { detail: "exists", standard_error: { error_code: 2003 } });
      traces.set(t.id, { is_complete: false, output: null, spans: new Map() });
      return json(200, {});
    }
    if (init.method === "GET") {
      const t = traces.get(id);
      return t ? json(200, { is_complete: t.is_complete, spans: [...t.spans.keys()].map((k) => ({ id: k, external_id: k })) }) : json(404, { detail: "Trace not found" });
    }
    const t = kind === "traces" ? traces.get(id) : [...traces.values()].find((x) => x.spans.has(id));
    if (t.is_complete) return json(422, { detail: "marked as complete" });
    if (kind === "traces") Object.assign(t, { output: body.output, is_complete: body.is_complete === true, error: body.status_code ?? null });
    else Object.assign(t.spans.get(id), { output: body.output, error: body.status_code ?? null });
    return json(200, {});
  };
  const live = splunkAoLive({ consoleUrl: "https://ao.example", apiKey: "k", project: "e2e", stream: "desk", fetchImpl, sleepImpl: async (ms) => void waits.push(ms) });
  return { fetchImpl, live, calls, waits, trace: (t) => traces.get(uuid(t)), span: (t, s) => traces.get(uuid(t))?.spans.get(s) };
}

const HARNESS = { client: "claude-code", release: { status: "pinned", harness: "claude-code", version: "2.1.121" } };
const ofSession = (session) => ({ ...identity, session });
const hex = (c, n) => String(c).repeat(n);
const classified = (session, trace, root, time, turn = 0) => ({ event: "llm.turn_classified", time, identity: ofSession(session), trace_id: trace, span_id: hex("a", 16), parent_span_id: root, turn, envelope: "ReadOnly" });
// The call that names a session's agent, before the turns under test.
const EARLIER = hex(9, 32);
let calls16 = 0;
const modelCall = (session, trace, root, time, { asked = [], says = null, ...over } = {}) => ({
  event: "llm.request", time, identity: ofSession(session), trace_id: trace, span_id: (++calls16).toString(16).padStart(16, "9"), parent_span_id: root, harness: HARNESS,
  attributes: { "gen_ai.provider.name": "anthropic" }, request: { seq: 0, model: "m" }, decision: "allow", result: { status: 200, tool_use_ids: asked },
  ...(says ? { content: { output: { text: says } } } : {}), ...over });
const delegated = (session, sub, time, span) => ({ event: "axis.subagent.start", time, identity: ofSession(session), trace_id: ST, span_id: span, parent_span_id: null,
  subagent: { session: sub, depth: 1, root_session: session } });
const returned = (session, sub, time) => ({ event: "axis.subagent.end", time, identity: ofSession(session), trace_id: ST, span_id: hex("f", 16), parent_span_id: null,
  subagent: { session: sub, outcome: "answered" } });
const numbered = (rows) => rows.map((e) => ({ event_id: eid(), ...e }));

async function shipLive(rows, { pages = [1], ...ao } = {}) {
  const { dbPath, cleanup } = await fixture();
  try {
    commit(dbPath, numbered(rows));
    const out = [];
    for (const pageSize of pages) {
      const fake = fakeAo(ao);
      const said = [];
      const r = await shipOtlp({ dbPath, statePath: `${dbPath}.${pageSize}`, otlp: { url: "https://ao.example/otel", headers: {} }, spans: "genai",
        fetchImpl: fake.fetchImpl, live: fake.live, pageSize, onLiveError: (m) => said.push(m) });
      out.push({ ...fake, r, said, pageSize });
    }
    return out;
  } finally {
    await cleanup();
  }
}

test("live: a turn the API refuses is reported and sent when it ends, and later sessions are still sent and shown live", async () => {
  const [A, B] = [hex(1, 32), hex(2, 32)];
  const rows = [
    modelCall("s-a", EARLIER, hex(5, 16), 99, { asked: ["x"] }), classified("s-a", A, hex(3, 16), 100), modelCall("s-a", A, hex(3, 16), 101, { asked: ["x"] }), modelCall("s-a", A, hex(3, 16), 102, { says: "one" }),
    modelCall("s-b", EARLIER, hex(5, 16), 109, { asked: ["x"] }), classified("s-b", B, hex(4, 16), 110), modelCall("s-b", B, hex(4, 16), 111, { asked: ["x"] }), modelCall("s-b", B, hex(4, 16), 112, { says: "two" }),
  ];
  const refuse = (method, path, body) => (method === "POST" && path.endsWith("/traces") && body.traces[0].external_id === A ? 422 : null);
  const [{ r, said, trace, span }] = await shipLive(rows, { refuse });
  assert.deepEqual([r.error, r.watermark, r.opened, r.closed], [null, rows.length, 1, 1]);
  assert.deepEqual([said.length, said[0].includes(A)], [1, true]);
  assert.deepEqual([span(A, hex(3, 16)).output, trace(A).output], ["one", "one"]);
  assert.deepEqual([span(B, hex(4, 16)).output, trace(B).output], ["two", "two"]);
});

test("live: a turn the session's next turn or end closes keeps its answer, wherever the pages fall, with no wait for a span not sent", async () => {
  const [A, B] = [hex(1, 32), hex(2, 32)];
  const refusal = { result: { status: 200, stop_reason: "refusal", tool_use_ids: [] }, content: { output: { text: "I can't" } } };
  const rows = [
    modelCall("s-a", EARLIER, hex(5, 16), 99, { asked: ["x"] }),
    classified("s-a", A, hex(3, 16), 100), modelCall("s-a", A, hex(3, 16), 101, refusal),
    classified("s-a", B, hex(4, 16), 102, 1), modelCall("s-a", B, hex(4, 16), 103, refusal),
    { event: "llm.session_end", time: 104, identity: ofSession("s-a") },
  ];
  const off = await shipLive(rows, { pages: [200] });
  const want = off[0].span(A, hex(3, 16)).output;
  for (const { pageSize, r, said, waits, trace, span } of await shipLive(rows, { pages: [1, 2, 3, 4, 200] })) {
    const at = `pages of ${pageSize}`;
    assert.deepEqual([r.error, said, waits], [null, [], []], at);
    for (const [t, root] of [[A, hex(3, 16)], [B, hex(4, 16)]]) {
      assert.equal(span(t, root).output, want, at);
      assert.deepEqual([trace(t).is_complete, trace(t).output], [true, want], at);
    }
  }
});

test("live: a parent that answers while its subagents run keeps its trace open until they are done, and each keeps its answer", async () => {
  const [P, Q, N] = [hex(1, 32), hex(2, 32), hex(6, 32)];
  const [RP, RQ, RN] = [hex(3, 16), hex(4, 16), hex(7, 16)];
  const rows = [
    modelCall("s-p", EARLIER, hex(5, 16), 99, { asked: ["x"] }),
    classified("s-p", P, RP, 100), modelCall("s-p", P, RP, 101, { asked: ["d"] }),
    delegated("s-p", "s-q", 102, hex("c", 16)), classified("s-q", Q, RQ, 103),
    modelCall("s-p", P, RP, 104, { says: "started it" }),
    delegated("s-q", "s-n", 105, hex("b", 16)), classified("s-n", N, RN, 106), modelCall("s-n", N, RN, 107, { says: "nested" }), returned("s-q", "s-n", 108),
    modelCall("s-q", Q, RQ, 109, { says: "found it" }), returned("s-p", "s-q", 110),
  ];
  for (const { pageSize, r, said, waits, trace, span, calls } of await shipLive(rows, { pages: [1, 2, 3, 5, 200] })) {
    const at = `pages of ${pageSize}`;
    assert.deepEqual([r.error, said, waits], [null, [], []], at);
    assert.deepEqual([RP, RQ, RN].map((s) => span(P, s)?.output), ["started it", "found it", "nested"], at);
    assert.deepEqual([trace(P).is_complete, trace(P).output], [true, "started it"], at);
    if (pageSize === 1) {
      const patched = calls.filter(([m]) => m === "PATCH").map(([, path]) => path.split("/").slice(-2, -1)[0]);
      assert.deepEqual(patched, ["spans", "spans", "spans", "spans", "traces"], "the parent's span at its answer, the subagents', then the parent's again and its trace");
    }
  }
});

test("live: a subagent that never ends leaves its parent's trace open only until the session ends", async () => {
  const [P, Q] = [hex(1, 32), hex(2, 32)];
  const rows = [
    modelCall("s-p", EARLIER, hex(5, 16), 99, { asked: ["x"] }), classified("s-p", P, hex(3, 16), 100), modelCall("s-p", P, hex(3, 16), 101, { asked: ["d"] }),
    delegated("s-p", "s-q", 102, hex("c", 16)), classified("s-q", Q, hex(4, 16), 103), modelCall("s-p", P, hex(3, 16), 104, { says: "started it" }),
  ];
  const [open] = await shipLive(rows);
  assert.deepEqual([open.trace(P).is_complete, open.span(P, hex(3, 16)).output], [false, "started it"], "its own answer does not wait");
  const [over] = await shipLive([...rows, { event: "axis.session_end", time: 105, identity: ofSession("s-p") }]);
  assert.deepEqual([over.trace(P).is_complete, over.trace(P).output, over.said], [true, "started it", []]);
});

test("live: subagents that start and finish within a page of an open turn are not waited for", async () => {
  const P = hex(1, 32);
  const RP = hex(3, 16);
  const sub = (n) => [delegated("s-p", `s-${n}`, 100 + n, hex(n, 16)), classified(`s-${n}`, hex(n, 32), `${n}0`.repeat(8), 100 + n), modelCall(`s-${n}`, hex(n, 32), `${n}0`.repeat(8), 100 + n, { says: `sub ${n}` }), returned("s-p", `s-${n}`, 100 + n)];
  const rows = [
    modelCall("s-p", EARLIER, hex(5, 16), 99, { asked: ["x"] }), classified("s-p", P, RP, 100), modelCall("s-p", P, RP, 100.5, { asked: ["d"] }), modelCall("s-p", P, RP, 100.6, { asked: ["d"] }),
    ...sub(6), ...sub(7).slice(0, 4), modelCall("s-p", P, RP, 109, { says: "all done" }),
  ];
  const [{ r, waits, said, trace, span }] = await shipLive(rows, { pages: [4] });
  assert.deepEqual([r.error, waits, said], [null, [], []]);
  assert.deepEqual([span(P, "60".repeat(8)).output, span(P, "70".repeat(8)).output, trace(P).output], ["sub 6", "sub 7", "all done"]);
});

test("live: a turn GAS refused ends as an error with its reason, as without live", async () => {
  const P = hex(1, 32);
  const rows = [
    modelCall("s-p", EARLIER, hex(5, 16), 99, { asked: ["x"] }), classified("s-p", P, hex(3, 16), 100),
    modelCall("s-p", P, hex(3, 16), 101, { decision: "deny", request: { seq: 0, model: "m", refusal: { reason: "prompt_injection" } }, result: {} }),
  ];
  const [live, whole] = await shipLive(rows, { pages: [1, 200] });
  assert.equal(live.r.closed, 1);
  for (const { span } of [live, whole]) assert.deepEqual(span(P, hex(3, 16)), { output: "[refused by GAS: prompt_injection]", error: 500 });
  assert.equal(live.trace(P).error, 500);
});

test("live: a shipper started again mid-turn closes the turn it opened before", async () => {
  const { dbPath, cleanup } = await fixture();
  const P = hex(1, 32);
  const fake = fakeAo();
  const ship = () => shipOtlp({ dbPath, otlp: { url: "https://ao.example/otel", headers: {} }, fetchImpl: fake.fetchImpl, pageSize: 1, live: { ...fake.live } });
  try {
    commit(dbPath, numbered([modelCall("s-p", EARLIER, hex(5, 16), 99, { asked: ["x"] }), classified("s-p", P, hex(3, 16), 100), modelCall("s-p", P, hex(3, 16), 101, { asked: ["x"] })]));
    assert.equal((await ship()).opened, 1);
    assert.deepEqual([fake.trace(P).is_complete, fake.span(P, hex(3, 16)).output], [false, null]);
    commit(dbPath, numbered([modelCall("s-p", P, hex(3, 16), 102, { says: "done" })]));
    assert.equal((await ship()).closed, 1);
    assert.deepEqual([fake.trace(P).is_complete, fake.span(P, hex(3, 16)).output], [true, "done"]);
  } finally {
    await cleanup();
  }
});

test("ship_otlp.mjs exits 0 when caught up, 1 while rows wait, 2 on a setting it cannot use; the key is read from a file", async () => {
  const { dir, rx, dbPath, cleanup } = await fixture();
  const keyFile = join(dir, "ao.key");
  const run = (extra = {}) =>
    new Promise((resolve) => {
      const env = {
        PATH: process.env.PATH, AUDIT_DB: dbPath, SPLUNK_AO_OTLP_URL: rx.url, SPLUNK_AO_API_KEY_FILE: keyFile,
        SPLUNK_AO_PROJECT: "gas", SPLUNK_AO_AGENT_STREAM: "desk", ...extra,
      };
      execFile(process.execPath, [SHIP], { env, encoding: "utf8" }, (error, _stdout, stderr) => resolve({ status: error ? error.code : 0, stderr }));
    });
  try {
    commit(dbPath, TURN().slice(0, 3));
    await writeFile(keyFile, "secret-key\n", { mode: 0o600 });
    assert.equal((await run({ SPLUNK_AO_API_KEY_FILE: "" })).status, 2);
    assert.equal((await run({ SPLUNK_AO_OTLP_URL: "", SPLUNK_AO_CONSOLE_URL: "", SPLUNK_AO_REALM: "" })).status, 2);
    assert.match((await run({ SPLUNK_AO_AGENT_STREAM: "" })).stderr, /SPLUNK_AO_AGENT_STREAM is not set/);
    assert.match((await run({ SPLUNK_AO_LAYERS: "work,audit" })).stderr, /SPLUNK_AO_LAYERS: unknown layer audit/);
    const badSet = await run({ SPLUNK_AO_SPANS: "everything" });
    assert.deepEqual([badSet.status, /SPLUNK_AO_SPANS: unknown span set everything/.test(badSet.stderr)], [2, true]);
    assert.equal((await run({ AUDIT_DB: join(dir, "missing.db") })).status, 2);
    for (const extra of [{ SPLUNK_AO_LIVE_TURNS: "yes" }, { SPLUNK_AO_LIVE_TURNS: "1" }, { SPLUNK_AO_LIVE_TURNS: "1", SPLUNK_AO_VIA_COLLECTOR: "1" }]) {
      const bad = await run(extra);
      assert.deepEqual([bad.status, /SPLUNK_AO_LIVE_TURNS/.test(bad.stderr)], [2, true], JSON.stringify(extra));
    }
    assert.equal(rx.got.length, 0);

    rx.answer(() => [403, "{}"]);
    assert.equal((await run()).status, 1);
    rx.answer(() => [200, "{}"]);
    const ok = await run();
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stderr, /sent 1 span\(s\) .*2 other span\(s\) left out \(SPLUNK_AO_SPANS=all sends them\)/,
      "the session's start and the turn's classification are not spans Splunk documents");
    assert.equal(rx.got.at(-1).headers["splunk-ao-api-key"], "secret-key");
    assert.match((await run()).stderr, /sent 0 span\(s\)/);
  } finally {
    await cleanup();
  }
});

test("through a collector on this host, ship_otlp.mjs needs no key, project or agent stream and sends none; a collector off this host is refused", async () => {
  const { rx, dbPath, cleanup } = await fixture();
  const run = (extra = {}) =>
    new Promise((resolve) => {
      const env = { PATH: process.env.PATH, AUDIT_DB: dbPath, SPLUNK_AO_OTLP_URL: rx.url, SPLUNK_AO_VIA_COLLECTOR: "1", SPLUNK_AO_SPANS: "all", ...extra };
      execFile(process.execPath, [SHIP], { env, encoding: "utf8" }, (error, _stdout, stderr) => resolve({ status: error ? error.code : 0, stderr }));
    });
  try {
    commit(dbPath, TURN().slice(0, 3));
    for (const url of [rx.url.replace("127.0.0.1", "203.0.113.7"), "not a url"]) {
      const off = await run({ SPLUNK_AO_OTLP_URL: url });
      assert.deepEqual([off.status, /SPLUNK_AO_VIA_COLLECTOR=1 needs SPLUNK_AO_OTLP_URL on this host/.test(off.stderr)], [2, true], url);
    }
    const realm = await run({ SPLUNK_AO_OTLP_URL: "", SPLUNK_AO_REALM: "us1" });
    assert.equal(realm.status, 2, "a realm is Splunk's, not a collector on this host");
    assert.equal(rx.got.length, 0);

    const ok = await run();
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stderr, /sent 3 span\(s\)/);
    const { headers } = rx.got.at(-1);
    assert.deepEqual([headers["splunk-ao-api-key"], headers["x-sf-token"], headers.project, headers.logstream, headers.agentstream], [undefined, undefined, undefined, undefined, undefined],
      "the collector adds them");
  } finally {
    await cleanup();
  }
});

test("ship_otlp.mjs --follow sends each commit as it lands, with no timer, and SIGTERM stops it with 0", async () => {
  const { rx, dbPath, cleanup } = await fixture();
  const env = { PATH: process.env.PATH, AUDIT_DB: dbPath, SPLUNK_AO_OTLP_URL: rx.url, SPLUNK_AO_VIA_COLLECTOR: "1", SPLUNK_AO_SPANS: "all" };
  const rows = TURN();
  commit(dbPath, rows.slice(0, 3));
  const child = spawn(process.execPath, [SHIP, "--follow"], { env, stdio: ["ignore", "ignore", "pipe"] });
  let stderr = "";
  child.stderr.on("data", (c) => (stderr += c));
  const exited = new Promise((resolve) => child.on("exit", (code, signal) => resolve({ code, signal })));
  const until = async (n, ms) => {
    const end = Date.now() + ms;
    while (rx.spans().length < n && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
    return rx.spans().length;
  };
  try {
    assert.equal(await until(3, 5000), 3, `what was there at the start: ${stderr}`);
    const t0 = Date.now();
    commit(dbPath, rows.slice(3, 6));
    assert.equal(await until(7, 2000), 7, `a later commit, with the answer and so the turn's root: ${stderr}`);
    assert.ok(Date.now() - t0 < 1500, `within a second or so, not a timer's interval (${Date.now() - t0} ms)`);
    assert.equal(rx.spans().filter((s) => s.name === "invoke_agent").length, 1);
    commit(dbPath, rows.slice(6));
    assert.equal(await until(10, 2000), 10, `and the next: ${stderr}`);
    assert.match(stderr, /following .*audit\.db/);
    child.kill("SIGTERM");
    assert.deepEqual(await exited, { code: 0, signal: null }, stderr);
    assert.match(stderr, /stopped/);
  } finally {
    child.kill("SIGKILL");
    await cleanup();
  }
});
