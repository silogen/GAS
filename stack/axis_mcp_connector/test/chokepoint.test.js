// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  resolveChokepoint,
  productionAbortIfUnverified,
  parseChokepointArg,
  CHOKEPOINT,
} from "../src/chokepoint.js";

test("resolveChokepoint prefers ATTESTATION_CHOKEPOINT over GATING_ATTESTED", () => {
  assert.equal(
    resolveChokepoint({ ATTESTATION_CHOKEPOINT: "failed", GATING_ATTESTED: "1" }),
    CHOKEPOINT.failed,
  );
  assert.equal(resolveChokepoint({ GATING_ATTESTED: "1" }), CHOKEPOINT.verified);
  assert.equal(resolveChokepoint({ GATING_ATTESTED: "0" }), CHOKEPOINT.failed);
  assert.equal(resolveChokepoint({}), undefined);
});

test("productionAbortIfUnverified: missing is skipped, not a pass", () => {
  assert.deepEqual(productionAbortIfUnverified({}), {
    abort: true,
    chokepoint: CHOKEPOINT.skipped,
  });
  assert.deepEqual(productionAbortIfUnverified({ ATTESTATION_CHOKEPOINT: "failed" }), {
    abort: true,
    chokepoint: CHOKEPOINT.failed,
  });
  assert.deepEqual(
    productionAbortIfUnverified({ ATTESTATION_CHOKEPOINT: "verified" }),
    { abort: false, chokepoint: CHOKEPOINT.verified },
  );
});

test("parseChokepointArg maps true/false and the enum", () => {
  assert.equal(parseChokepointArg("true"), "verified");
  assert.equal(parseChokepointArg("false"), "failed");
  assert.equal(parseChokepointArg("skipped"), "skipped");
  assert.equal(parseChokepointArg("nope"), null);
});
