// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The sink interface: the conformance suite against every sink behind it, and
// the envelope validator, what every audit event must carry whichever plane
// wrote it and whichever store holds it.

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import Database from "better-sqlite3";

import { SqliteSink } from "../../../shared/sqlite_sink.js";
import { JsonlFallbackSink } from "../fallback_sink.js";
import { describeSinkContract, sampleEvent } from "../../../shared/sink_conformance.js";
import { validateEvent, assertValidEvent } from "../../../shared/sink_contract.js";

describeSinkContract(
  "SqliteSink",
  async (dir) => {
    const dbPath = join(dir, "audit.db");
    return {
      sink: new SqliteSink({ dbPath }),
      readBack: () => {
        const db = new Database(dbPath, { readonly: true });
        try {
          return db.prepare("SELECT data FROM events ORDER BY id").all().map((r) => JSON.parse(r.data));
        } finally {
          db.close();
        }
      },
      // Drop the table the prepared insert depends on: the next write fails at
      // runtime, after a successful open, which a bad path at startup never tests.
      breakIt: () => {
        const db = new Database(dbPath);
        db.exec("DROP TABLE events");
        db.close();
      },
    };
  },
  { ownedFields: ["prev_hash"] },
);

describeSinkContract("JsonlFallbackSink", async (dir) => {
  const filePath = join(dir, "audit.fallback.jsonl");
  return {
    sink: new JsonlFallbackSink({ filePath, log: () => {} }),
    readBack: () => {
      let text;
      try {
        text = readFileSync(filePath, "utf8");
      } catch {
        return [];
      }
      return text
        .split("\n")
        .filter((l) => l !== "")
        .map((l) => JSON.parse(l));
    },
    // A directory where the file was: appends then fail with EISDIR.
    breakIt: () => {
      rmSync(filePath, { force: true });
      mkdirSync(filePath);
    },
  };
});

test("validator accepts a well-formed event from either plane", () => {
  assert.deepEqual(validateEvent(sampleEvent()), []);
  assert.deepEqual(
    validateEvent(
      sampleEvent({
        event: "llm.request",
        ingest_source: "lemonade-proxy",
        resource: { ...sampleEvent().resource, "service.name": "lemonade-proxy" },
      }),
    ),
    [],
  );
});

test("validator requires the fields that make an event auditable", () => {
  const missing = (key) => {
    const e = sampleEvent();
    delete e[key];
    return validateEvent(e);
  };
  for (const k of ["event_id", "schema_version", "ingest_source", "resource", "trace_id"]) {
    assert.ok(
      missing(k).some((p) => p.includes(k)),
      `dropping ${k} should be reported`,
    );
  }
  assert.ok(validateEvent(sampleEvent({ event: "" })).some((p) => p.includes("event.event")));
  assert.ok(validateEvent(sampleEvent({ time: "soon" })).some((p) => p.includes("event.time")));
});

test("validator allows null trace fields but not a null producer", () => {
  // Session-scoped events legitimately have no per-turn trace.
  assert.deepEqual(
    validateEvent(sampleEvent({ trace_id: null, span_id: null, parent_span_id: null })),
    [],
  );
  assert.ok(validateEvent(sampleEvent({ ingest_source: null })).length > 0);
  assert.ok(validateEvent(sampleEvent({ event_id: "" })).length > 0);
});

test("validator accepts span links that name a span, and rejects any other links", () => {
  const link = { trace_id: "a".repeat(32), span_id: "b".repeat(16), attributes: { "gas.link.type": "fed_by" } };
  assert.deepEqual(validateEvent(sampleEvent({ links: [link] })), []);
  for (const links of [[], [{ ...link, span_id: "short" }], [{ ...link, attributes: {} }], "fed_by"]) {
    assert.ok(validateEvent(sampleEvent({ links })).some((p) => p.startsWith("links must be")), JSON.stringify(links));
  }
});

test("validator rejects an unknown producer", () => {
  assert.ok(
    validateEvent(sampleEvent({ ingest_source: "somewhere-else" })).some((p) =>
      p.includes("not a known producer"),
    ),
  );
});

test("validator requires identity.session, which is what correlates the planes", () => {
  const e = sampleEvent();
  e.identity = { ...e.identity, session: "" };
  assert.ok(validateEvent(e).some((p) => p.includes("identity.session")));
  const noId = sampleEvent();
  delete noId.identity;
  assert.ok(validateEvent(noId).some((p) => p.includes("identity block")));
});

test("validator reports a missing resource key by name", () => {
  const e = sampleEvent();
  delete e.resource["service.instance.id"];
  assert.ok(validateEvent(e).some((p) => p.includes("service.instance.id")));
});

test("validator rejects non-objects outright", () => {
  for (const v of [null, undefined, 42, "event", []]) {
    assert.ok(validateEvent(v).length > 0);
  }
});

test("assertValidEvent throws with every problem listed", () => {
  const e = sampleEvent();
  delete e.event_id;
  delete e.resource;
  assert.throws(
    () => assertValidEvent(e),
    (err) => {
      assert.match(err.message, /event_id/);
      assert.match(err.message, /resource/);
      return true;
    },
  );
  assert.equal(assertValidEvent(sampleEvent()).event, "axis.toolcall");
});
