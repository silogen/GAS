// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Whether this host has the GPU a capability grants. AXIS loads an envelope
// policy best effort: it skips a path that is not there, so a row granting a
// missing GPU would start and only its calls would fail, with no reason. The
// device node's number says which driver holds it, whatever the node is named.

import { accessSync, constants, readlinkSync, statSync } from "node:fs";
import { basename, join } from "node:path";

const DRIVER = "amdgpu";

// Linux's split of a device number (gnu_dev_major, gnu_dev_minor).
const major = (rdev) => Math.floor(rdev / 256) & 0xfff;
const minor = (rdev) => (rdev & 0xff) | (Math.floor(rdev / 4096) & 0xfff00);

function driverOf(rdev, sysDev) {
  try {
    return basename(readlinkSync(join(sysDev, `${major(rdev)}:${minor(rdev)}`, "device", "driver")));
  } catch {
    return null;
  }
}

/**
 * Why calls could not use the GPU through `devices` (a capability's), or null:
 * a node that is missing or no device, a /dev/dri node amdgpu does not drive,
 * or one this user cannot open. `stat`, `access` and `sysDev` are for tests.
 */
export function gpuDeviceProblem(devices, { stat = statSync, access = accessSync, sysDev = "/sys/dev/char" } = {}) {
  for (const path of devices) {
    let node;
    try {
      node = stat(path);
    } catch (e) {
      return e.code === "ENOENT" ? `${path} is not there: this host has no such GPU, or the ${DRIVER} driver did not load` : `${path}: ${e.message}`;
    }
    if (!node.isCharacterDevice()) return `${path} is not a device`;
    if (path.startsWith("/dev/dri/")) {
      const driver = driverOf(node.rdev, sysDev);
      if (driver !== DRIVER) return `${path} is ${driver ? `driven by ${driver}` : "held by no driver GAS can name"}, not ${DRIVER}`;
    }
    try {
      access(path, constants.R_OK | constants.W_OK);
    } catch {
      return `this user cannot open ${path} read-write: add it to the render group and log in again`;
    }
  }
  return null;
}
