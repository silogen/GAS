// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { gpuUse, rocminfoCommand, rocminfoResult } from "../scripts/gpu_probe.mjs";
import { RENAMED_SETTINGS, removedSettingKeys } from "./gas_profile.js";
import { gpuDeviceProblem } from "./gpu_devices.js";

const KFD = "/dev/kfd";
const RENDER = "/dev/dri/renderD128";
const errno = (code) => Object.assign(new Error(code), { code });
const posix = process.platform === "win32" ? "the GPU capability is Linux" : false;

test("a GPU capability needs its nodes there, amdgpu's, and open to this user", { skip: posix }, () => {
  const sysDev = mkdtempSync(join(tmpdir(), "gpu-sys-"));
  try {
    const holds = (number, driver) => {
      mkdirSync(join(sysDev, number, "device"), { recursive: true });
      symlinkSync(`/sys/bus/pci/drivers/${driver}`, join(sysDev, number, "device", "driver"));
    };
    holds("226:128", "amdgpu");
    holds("226:129", "nvidia");
    // makedev(226, 128), (226, 129) and (226, 300): the last has minor bits above the major's.
    const nodes = { [KFD]: 511 * 256, [RENDER]: 226 * 256 + 128, "/dev/dri/renderD129": 226 * 256 + 129, "/dev/dri/renderD300": 1048576 + 226 * 256 + 44 };
    const host = (over = {}) => ({
      sysDev,
      stat: (p) => {
        if (!(p in nodes)) throw errno("ENOENT");
        return { rdev: nodes[p], isCharacterDevice: () => true };
      },
      access: () => {},
      ...over,
    });
    assert.equal(gpuDeviceProblem([KFD, RENDER], host()), null);
    assert.match(gpuDeviceProblem([KFD, "/dev/dri/renderD130"], host()), /renderD130 is not there: .*amdgpu driver did not load/);
    assert.match(gpuDeviceProblem([KFD, "/dev/dri/renderD129"], host()), /renderD129 is driven by nvidia, not amdgpu/);
    assert.match(gpuDeviceProblem(["/dev/dri/renderD300"], host()), /held by no driver GAS can name, not amdgpu/);
    holds("226:300", "amdgpu");
    assert.equal(gpuDeviceProblem(["/dev/dri/renderD300"], host()), null, "a minor past 255 is read whole");
    assert.match(gpuDeviceProblem([KFD], host({ stat: () => ({ rdev: 0, isCharacterDevice: () => false }) })), /\/dev\/kfd is not a device/);
    assert.match(gpuDeviceProblem([KFD], host({ access: () => { throw errno("EACCES"); } })), /cannot open \/dev\/kfd read-write: add it to the render group/);
  } finally {
    rmSync(sysDev, { recursive: true, force: true });
  }
});

test("the probe skips a machine without ROCm or a user outside render, and fails a GPU that should work", () => {
  const open = (code) => () => { if (code) throw errno(code); };
  assert.deepEqual(gpuUse({ rocminfo: true, open: open() }), { use: true });
  assert.match(gpuUse({ rocminfo: false, open: open("ENOENT") }).skip, /ROCm is not installed/);
  assert.match(gpuUse({ rocminfo: true, open: open("EACCES") }).skip, /sg render/);
  for (const code of ["ENOENT", "ENXIO", "EIO"]) assert.match(gpuUse({ rocminfo: true, open: open(code) }).fail, new RegExp(`${code}.*did the amdgpu driver load`));
});

test("no GPU counts only when rocminfo started", { skip: posix }, () => {
  const dir = mkdtempSync(join(tmpdir(), "gpu-rocminfo-"));
  try {
    const run = (body) => {
      const bin = join(dir, "rocminfo");
      writeFileSync(bin, `#!/bin/sh\n${body}\n`);
      chmodSync(bin, 0o755);
      return rocminfoResult(spawnSync("bash", ["-c", rocminfoCommand(bin, "/rocm/lib")], { encoding: "utf8" }).stdout);
    };
    const two = run('[ "$LD_LIBRARY_PATH" = /rocm/lib ] || exit 127\necho "  Device Type:             CPU"\necho "  Device Type:             GPU"\necho "  Device Type:             GPU"');
    assert.deepEqual([two.gpus, two.started], [2, true], "and it is told where ROCm's libraries are");
    const none = run('echo "HSA_STATUS_ERROR_OUT_OF_RESOURCES"; exit 1');
    assert.deepEqual(none, { gpus: 0, started: true, last: "HSA_STATUS_ERROR_OUT_OF_RESOURCES" });
    const loader = run('echo "rocminfo: error while loading shared libraries: libhsa-runtime64.so.1" >&2; exit 127');
    assert.deepEqual([loader.gpus, loader.started], [0, false]);
    assert.match(loader.last, /error while loading shared libraries/, "the probe can say why");
    assert.equal(rocminfoResult("").started, false, "a call that never ran");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("no probe sets a setting GAS refuses to start with", () => {
  const scripts = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts");
  const refused = [...removedSettingKeys(), ...Object.keys(RENAMED_SETTINGS)];
  for (const f of readdirSync(scripts).filter((n) => n.endsWith("_probe.mjs"))) {
    const text = readFileSync(join(scripts, f), "utf8");
    for (const key of refused) assert.doesNotMatch(text, new RegExp(`\\b${key}\\s*:`), `${f} sets ${key}`);
  }
});
