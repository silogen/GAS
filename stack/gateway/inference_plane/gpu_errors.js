// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Hardware error counters for the device sampler, from the GPU's sysfs
// device directory. No root. Every value is a running total since the
// driver loaded (RAS) or since boot (PCIe AER); a consumer takes the
// difference between rows. A counter this node does not expose is null.
//
//   ras/<block>_err_count   amdgpu RAS, "ue: N" / "ce: N" per IP block, summed.
//                           Present where RAS is enabled (most APUs: absent).
//   aer_dev_correctable     PCIe AER, TOTAL_ERR_COR
//   aer_dev_nonfatal        PCIe AER, TOTAL_ERR_NONFATAL
//   aer_dev_fatal           PCIe AER, TOTAL_ERR_FATAL

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

function readText(path) {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

function listDir(path) {
  try {
    return readdirSync(path);
  } catch {
    return null;
  }
}

/** `{ ue, ce }` from one `<block>_err_count` file; null when unparseable. */
export function parseRasCount(text) {
  const ue = text?.match(/^ue:\s*(\d+)/m);
  const ce = text?.match(/^ce:\s*(\d+)/m);
  if (!ue && !ce) return null;
  return { ue: ue ? Number(ue[1]) : 0, ce: ce ? Number(ce[1]) : 0 };
}

/** The `TOTAL_ERR_*` line of an `aer_dev_*` file; null when absent. */
export function parseAerTotal(text) {
  const m = text?.match(/^TOTAL_ERR_\w+\s+(\d+)/m);
  return m ? Number(m[1]) : null;
}

/**
 * Error counters for the GPU at `device` (the card's `device/` dir).
 * `read` / `list` are injectable for tests. Never throws.
 */
export function readGpuErrorCounters(device, { read = readText, list = listDir } = {}) {
  const none = {
    gpu_ras_ue: null,
    gpu_ras_ce: null,
    gpu_aer_cor: null,
    gpu_aer_nonfatal: null,
    gpu_aer_fatal: null,
  };
  if (!device) return none;
  const out = { ...none };
  const blocks = (list(join(device, "ras")) || []).filter((f) => f.endsWith("_err_count"));
  for (const f of blocks) {
    const c = parseRasCount(read(join(device, "ras", f)));
    if (!c) continue;
    out.gpu_ras_ue = (out.gpu_ras_ue ?? 0) + c.ue;
    out.gpu_ras_ce = (out.gpu_ras_ce ?? 0) + c.ce;
  }
  out.gpu_aer_cor = parseAerTotal(read(join(device, "aer_dev_correctable")));
  out.gpu_aer_nonfatal = parseAerTotal(read(join(device, "aer_dev_nonfatal")));
  out.gpu_aer_fatal = parseAerTotal(read(join(device, "aer_dev_fatal")));
  return out;
}
