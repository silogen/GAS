// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// OTLP's ExportTraceServiceRequest in protobuf's binary encoding, written by
// hand so the stack needs no OpenTelemetry or protobuf package. Only what
// otlp_spans.js produces is encoded: resources, scopes, spans with their
// attributes, events, links and status; and of the receiver's answer, only its
// partial_success is read. Field numbers are those of
// opentelemetry/proto/{collector/trace,trace,resource,common}/v1.
//
// A span here is { traceId, spanId, parentSpanId, name, kind, startNs, endNs,
// attributes, events, links, status }: ids in hex, times as BigInt nanoseconds,
// attributes as a plain object (null values are left out, objects go as JSON
// text), events as { timeNs, name, attributes }, links as { traceId, spanId,
// attributes }, status as { code, message }.

export const SPAN_KIND = Object.freeze({ INTERNAL: 1, SERVER: 2, CLIENT: 3, PRODUCER: 4, CONSUMER: 5 });
export const STATUS_CODE = Object.freeze({ UNSET: 0, OK: 1, ERROR: 2 });

const VARINT = 0;
const FIXED64 = 1;
const LEN = 2;

function varint(value) {
  let v = BigInt.asUintN(64, BigInt(value));
  const out = [];
  while (v > 0x7fn) {
    out.push(Number(v & 0x7fn) | 0x80);
    v >>= 7n;
  }
  out.push(Number(v));
  return Buffer.from(out);
}

const tag = (field, wire) => varint((field << 3) | wire);
const len = (field, bytes) => Buffer.concat([tag(field, LEN), varint(bytes.length), bytes]);
const str = (field, s) => len(field, Buffer.from(String(s), "utf8"));
const hex = (field, h) => len(field, Buffer.from(h, "hex"));

function fixed64(field, n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt.asUintN(64, n));
  return Buffer.concat([tag(field, FIXED64), b]);
}

function anyValue(v) {
  if (typeof v === "string") return str(1, v);
  if (typeof v === "boolean") return Buffer.concat([tag(2, VARINT), varint(v ? 1 : 0)]);
  if (typeof v === "bigint" || (typeof v === "number" && Number.isSafeInteger(v))) return Buffer.concat([tag(3, VARINT), varint(v)]);
  if (typeof v === "number") {
    const b = Buffer.alloc(8);
    b.writeDoubleLE(v);
    return Buffer.concat([tag(4, FIXED64), b]);
  }
  if (Array.isArray(v)) return len(5, Buffer.concat(v.filter((x) => x != null).map((x) => len(1, anyValue(x)))));
  return str(1, JSON.stringify(v));
}

function keyValues(field, attributes = {}) {
  const out = [];
  for (const [key, value] of Object.entries(attributes)) {
    if (value == null || (typeof value === "number" && !Number.isFinite(value))) continue;
    out.push(len(field, Buffer.concat([str(1, key), len(2, anyValue(value))])));
  }
  return out;
}

function link(l) {
  return Buffer.concat([hex(1, l.traceId), hex(2, l.spanId), ...keyValues(4, l.attributes)]);
}

function event(e) {
  return Buffer.concat([fixed64(1, e.timeNs), str(2, e.name), ...keyValues(3, e.attributes)]);
}

function span(s) {
  const parts = [hex(1, s.traceId), hex(2, s.spanId)];
  if (s.parentSpanId) parts.push(hex(4, s.parentSpanId));
  parts.push(str(5, s.name), tag(6, VARINT), varint(s.kind ?? SPAN_KIND.INTERNAL));
  parts.push(fixed64(7, s.startNs), fixed64(8, s.endNs));
  parts.push(...keyValues(9, s.attributes));
  for (const e of s.events ?? []) parts.push(len(11, event(e)));
  for (const l of s.links ?? []) parts.push(len(13, link(l)));
  if (s.status?.code) {
    const status = [];
    if (s.status.message) status.push(str(2, s.status.message));
    status.push(tag(3, VARINT), varint(s.status.code));
    parts.push(len(15, Buffer.concat(status)));
  }
  return Buffer.concat(parts);
}

function readVarint(buf, at) {
  let v = 0n;
  for (let shift = 0n; shift < 70n; shift += 7n) {
    if (at >= buf.length) throw new Error("truncated varint");
    const b = buf[at++];
    v |= BigInt(b & 0x7f) << shift;
    if (b < 0x80) return [v, at];
  }
  throw new Error("varint longer than 10 bytes");
}

// The fields of one message, unknown ones included, as [field, wire, value].
function readFields(buf) {
  const out = [];
  let at = 0;
  while (at < buf.length) {
    let t;
    [t, at] = readVarint(buf, at);
    const field = Number(t >> 3n);
    const wire = Number(t & 7n);
    if (wire === VARINT) {
      let v;
      [v, at] = readVarint(buf, at);
      out.push([field, wire, v]);
    } else if (wire === FIXED64 || wire === 5) {
      const n = wire === FIXED64 ? 8 : 4;
      if (at + n > buf.length) throw new Error("truncated fixed field");
      out.push([field, wire, buf.subarray(at, (at += n))]);
    } else if (wire === LEN) {
      let n;
      [n, at] = readVarint(buf, at);
      if (at + Number(n) > buf.length) throw new Error("truncated field");
      out.push([field, wire, buf.subarray(at, (at += Number(n)))]);
    } else {
      throw new Error(`wire type ${wire}`);
    }
  }
  return out;
}

/** ExportTraceServiceResponse in the binary encoding: its partial_success
 *  ({ rejectedSpans, errorMessage }), or null when the receiver sent none.
 *  Throws on bytes that are not a protobuf message. */
export function decodeExportTraceResponse(bytes) {
  let partial = null;
  for (const [field, wire, value] of readFields(Buffer.from(bytes))) {
    if (field !== 1 || wire !== LEN) continue;
    partial ??= { rejectedSpans: 0, errorMessage: "" };
    for (const [f, w, v] of readFields(value)) {
      if (f === 1 && w === VARINT) partial.rejectedSpans = Number(BigInt.asIntN(64, v));
      if (f === 2 && w === LEN) partial.errorMessage = v.toString("utf8");
    }
  }
  return partial;
}

/** The binary body of POST /v1/traces for
 *  [{ resource: { attributes }, scope: { name, version }, spans: [...] }]. */
export function encodeExportTraceRequest(resourceSpans) {
  return Buffer.concat(resourceSpans.map((rs) => {
    const scope = Buffer.concat([str(1, rs.scope.name), ...(rs.scope.version ? [str(2, rs.scope.version)] : [])]);
    const scopeSpans = Buffer.concat([len(1, scope), ...rs.spans.map((s) => len(2, span(s)))]);
    const resource = Buffer.concat(keyValues(1, rs.resource?.attributes));
    return len(1, Buffer.concat([len(1, resource), len(2, scopeSpans)]));
  }));
}
