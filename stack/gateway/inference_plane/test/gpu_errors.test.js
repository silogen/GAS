// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseAerTotal, parseRasCount, readGpuErrorCounters } from "../gpu_errors.js";

const AER_COR = "RxErr 0\nBadTLP 2\nBadDLLP 1\nRollover 0\nTimeout 0\nNonFatalErr 0\nCorrIntErr 0\nHeaderOF 0\nTOTAL_ERR_COR 3\n";

test("parseRasCount reads ue / ce; junk is null", () => {
  assert.deepEqual(parseRasCount("ue: 2\nce: 7\n"), { ue: 2, ce: 7 });
  assert.deepEqual(parseRasCount("ce: 1\n"), { ue: 0, ce: 1 });
  assert.equal(parseRasCount("malformed"), null);
  assert.equal(parseRasCount(null), null);
});

test("parseAerTotal reads the TOTAL_ERR_* line", () => {
  assert.equal(parseAerTotal(AER_COR), 3);
  assert.equal(parseAerTotal("Undefined 0\nDLP 0\nTOTAL_ERR_FATAL 0\n"), 0);
  assert.equal(parseAerTotal("RxErr 0\n"), null);
  assert.equal(parseAerTotal(null), null);
});

test("sums RAS blocks and reads the three AER totals from the card's device dir", async () => {
  const dev = await mkdtemp(join(tmpdir(), "gpu-errors-"));
  try {
    await mkdir(join(dev, "ras"));
    await writeFile(join(dev, "ras", "umc_err_count"), "ue: 1\nce: 4\n");
    await writeFile(join(dev, "ras", "gfx_err_count"), "ue: 0\nce: 2\n");
    await writeFile(join(dev, "ras", "features"), "feature mask: 0x3\n");
    await writeFile(join(dev, "aer_dev_correctable"), AER_COR);
    await writeFile(join(dev, "aer_dev_nonfatal"), "Undefined 0\nTOTAL_ERR_NONFATAL 1\n");
    await writeFile(join(dev, "aer_dev_fatal"), "Undefined 0\nTOTAL_ERR_FATAL 0\n");
    assert.deepEqual(readGpuErrorCounters(dev), {
      gpu_ras_ue: 1,
      gpu_ras_ce: 6,
      gpu_aer_cor: 3,
      gpu_aer_nonfatal: 1,
      gpu_aer_fatal: 0,
    });
  } finally {
    await rm(dev, { recursive: true, force: true });
  }
});

test("a counter the node does not expose is null, not 0", async () => {
  const dev = await mkdtemp(join(tmpdir(), "gpu-errors-"));
  try {
    const c = readGpuErrorCounters(dev);
    for (const v of Object.values(c)) assert.equal(v, null);
    assert.deepEqual(Object.keys(readGpuErrorCounters(null)), Object.keys(c));
  } finally {
    await rm(dev, { recursive: true, force: true });
  }
});
