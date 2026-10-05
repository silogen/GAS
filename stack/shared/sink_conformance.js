// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The conformance suite for the sink interface (sink_contract.js).
//
// One definition, run against every implementation. This is the artefact that
// makes the interface mean something: it asserts the behaviours the two planes
// actually depend on, rather than the method names they call.
//
// Usage, from a test file:
//
//   describeSinkContract("SqliteSink", async (dir) => ({
//     sink: new SqliteSink({ dbPath: join(dir, "audit.db") }),
//     readBack: () => [...],
//     breakIt: () => {...},
//   }));
//
// The factory returns the sink plus two implementation-specific hooks, because
// "the event was recorded" and "make the next write fail" cannot be expressed
// transport-independently. Everything else is shared. A factory that starts
// something outside the temp dir (a fake HTTP endpoint) may also return
// `cleanup`, which runs after each test.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { validateEvent } from "./sink_contract.js";

/** A representative, valid audit event — the tool plane's shape. */
export function sampleEvent(overrides = {}) {
  return {
    event: "axis.toolcall",
    time: 1_700_000_000.5,
    event_id: "11111111-2222-3333-4444-555555555555",
    schema_version: "1.2",
    ingest_source: "axis-mcp",
    trace_id: "0123456789abcdef0123456789abcdef",
    span_id: "0123456789abcdef",
    parent_span_id: null,
    resource: {
      "service.name": "axis-mcp-connector",
      "service.namespace": "client-deskside",
      "service.instance.id": "test-device",
      "telemetry.sdk.name": "axis-telemetry",
      "telemetry.sdk.language": "nodejs",
    },
    identity: {
      session: "cc-test",
      user: "amd",
      user_source: "env",
      tenant: "client-deskside",
      device_id: "test-device",
    },
    ...overrides,
  };
}

/**
 * @param {string} name  implementation name, used in test titles
 * @param {(dir: string) => Promise<{
 *   sink: object,
 *   readBack: () => Promise<object[]>|object[],
 *   breakIt: () => Promise<void>|void,
 *   cleanup?: () => Promise<void>|void,
 * }>} factory
 * @param {{ ownedFields?: string[] }} [options]  fields the sink adds to what
 *   it records (the ledger's prev_hash); left out when comparing
 */
export function describeSinkContract(name, factory, { ownedFields = [] } = {}) {
  const withoutOwned = (event) => {
    const copy = { ...event };
    for (const f of ownedFields) delete copy[f];
    return copy;
  };
  const withSink = async (fn) => {
    const dir = await mkdtemp(join(tmpdir(), "sink-conformance-"));
    let ctx;
    try {
      ctx = await factory(dir);
      await fn(ctx, dir);
    } finally {
      await ctx?.cleanup?.();
      await rm(dir, { recursive: true, force: true });
    }
  };

  test(`${name}: a fresh sink on a writable target is healthy`, async () => {
    await withSink(async ({ sink }) => {
      assert.equal(sink.ok(), true);
      const h = sink.health();
      assert.equal(h.ok, true);
      assert.equal(h.dropped, 0);
      assert.equal(h.lastError, null);
      assert.equal(typeof h.target, "string", "health().target names the destination");
      await sink.close();
    });
  });

  test(`${name}: an emitted event is recorded and reads back intact`, async () => {
    await withSink(async ({ sink, readBack }) => {
      const e = sampleEvent();
      const given = structuredClone(e);
      assert.equal(sink.emit(e), e, "emit returns the event it was given");
      await sink.flush();
      const rows = await readBack();
      assert.equal(rows.length, 1);
      assert.deepEqual(withoutOwned(rows[0]), given, "the record is the event, not a lossy summary");
      for (const f of ownedFields) assert.ok(f in rows[0], `the sink records the ${f} it owns`);
      await sink.close();
    });
  });

  test(`${name}: recorded events satisfy the envelope contract`, async () => {
    await withSink(async ({ sink, readBack }) => {
      sink.emit(sampleEvent());
      await sink.flush();
      for (const row of await readBack()) {
        assert.deepEqual(validateEvent(row), []);
      }
      await sink.close();
    });
  });

  test(`${name}: every event is recorded, in order`, async () => {
    await withSink(async ({ sink, readBack }) => {
      for (let i = 0; i < 5; i++) sink.emit(sampleEvent({ time: 1_700_000_000 + i }));
      await sink.flush();
      const rows = await readBack();
      assert.equal(rows.length, 5);
      assert.deepEqual(
        rows.map((r) => r.time),
        [0, 1, 2, 3, 4].map((i) => 1_700_000_000 + i),
      );
      await sink.close();
    });
  });

  test(`${name}: a failed write turns ok() false and stays false`, async () => {
    // The behaviour the planes depend on: a hole in the audit trail is permanent,
    // so a later success must not report a complete record.
    //
    // flush() comes before each assertion because a batching sink only learns
    // that a write failed when it tries to send it. For a synchronous sink
    // flush() resolves immediately, so this costs the other sinks nothing.
    await withSink(async ({ sink, breakIt }) => {
      assert.equal(sink.ok(), true);
      await breakIt();
      sink.emit(sampleEvent());
      await sink.flush();
      assert.equal(sink.ok(), false, "a dropped event must turn ok() false");
      const h = sink.health();
      assert.ok(h.dropped >= 1, "the drop is counted");
      assert.ok(h.lastError, "the reason is reported");
      // Sticky: even if writes start working again, the record has a gap.
      sink.emit(sampleEvent());
      await sink.flush();
      assert.equal(sink.ok(), false, "ok() must not recover");
      await sink.close();
    });
  });

  test(`${name}: emit never throws, whatever it is handed`, async () => {
    // emit() is on a live request path in both planes. An audit problem must not
    // become a request failure, so nothing here may propagate.
    await withSink(async ({ sink }) => {
      const circular = sampleEvent();
      circular.self = circular;
      const cases = [circular, sampleEvent({ time: undefined }), {}, { event: "x" }];
      for (const c of cases) {
        assert.doesNotThrow(() => sink.emit(c));
      }
      // An unserialisable event is a dropped event, not a crash.
      assert.equal(sink.ok(), false);
      await sink.close();
    });
  });

  test(`${name}: flush() resolves and never rejects`, async () => {
    await withSink(async ({ sink }) => {
      sink.emit(sampleEvent());
      await assert.doesNotReject(() => sink.flush());
      await sink.close();
    });
  });

  test(`${name}: close() is idempotent and flushes`, async () => {
    await withSink(async ({ sink, readBack }) => {
      sink.emit(sampleEvent());
      await sink.close();
      await assert.doesNotReject(() => sink.close(), "close twice is safe");
      const rows = await readBack();
      assert.equal(rows.length, 1, "close() must not lose an accepted event");
    });
  });

  test(`${name}: close() stops accepting synchronously, even unawaited`, async () => {
    // close() is async, but callers are not obliged to await it — the shutdown
    // paths in both planes historically did not. If the sink only stopped
    // accepting after its first await, an event emitted in that window would be
    // silently accepted by a sink that is closing, and the caller would be told
    // the record is complete when it is not.
    await withSink(async ({ sink }) => {
      sink.emit(sampleEvent());
      const closing = sink.close();
      assert.doesNotThrow(() => sink.emit(sampleEvent()));
      assert.equal(sink.ok(), false, "an emit racing close() must be a drop, not a quiet success");
      await closing;
    });
  });

  test(`${name}: a clean close() leaves the record reported complete`, async () => {
    // ok() answers "is the record complete?", not "is the sink open?". A
    // caller checking health after shutdown must not be told a complete record
    // has a gap.
    await withSink(async ({ sink }) => {
      sink.emit(sampleEvent());
      await sink.close();
      assert.equal(sink.ok(), true);
      assert.equal(sink.health().dropped, 0);
    });
  });

  test(`${name}: emitting after close is a drop, not a throw`, async () => {
    await withSink(async ({ sink }) => {
      await sink.close();
      assert.doesNotThrow(() => sink.emit(sampleEvent()));
      assert.equal(sink.ok(), false);
    });
  });
}
