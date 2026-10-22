// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { test } from "node:test";
import assert from "node:assert/strict";

import {
  parseSecureBoot,
  readPlatformSnapshot,
} from "../../../shared/platform_snapshot.js";

function bufSecureBoot(on) {
  const b = Buffer.alloc(5);
  b[4] = on ? 1 : 0;
  return b;
}

test("parseSecureBoot reads the EFI data byte after attributes", () => {
  assert.equal(parseSecureBoot(bufSecureBoot(true)), true);
  assert.equal(parseSecureBoot(bufSecureBoot(false)), false);
  assert.equal(parseSecureBoot(Buffer.alloc(3)), null);
  assert.equal(parseSecureBoot(null), null);
});

test("readPlatformSnapshot fills DMI/GPU/TPM from injectable files and nulls the rest", () => {
  const files = {
    "/sys/class/dmi/id/sys_vendor": "AMD\n",
    "/sys/class/dmi/id/product_name": "Strix Halo\n",
    "/sys/class/dmi/id/product_sku": "100-000001246-00\n",
    "/sys/class/dmi/id/product_serial": "To Be Filled By O.E.M.\n",
    "/sys/class/dmi/id/bios_version": "1.2.3\n",
    "/proc/cpuinfo": "processor\t: 0\nmodel name\t: AMD Ryzen AI MAX+ 395\n",
    "/etc/os-release": 'PRETTY_NAME="Ubuntu 24.04"\nID=ubuntu\nVERSION_ID="24.04"\n',
    "/proc/sys/kernel/ostype": "Linux\n",
    "/proc/sys/kernel/osrelease": "6.8.0-halo\n",
    "/sys/class/drm/card0/device/vendor": "0x1002\n",
    "/sys/class/drm/card0/device/device": "0x15bf\n",
    "/sys/class/drm/card0/device/revision": "0xc1\n",
    "/sys/class/drm/card0/device/uevent": "DRIVER=amdgpu\nPCI_SLOT_NAME=0000:c6:00.0\n",
    "/opt/rocm/.info/version": "6.3.0\n",
    "/sys/block/dm-0/dm/uuid": "CRYPT-LUKS2-abcdef\n",
  };
  const present = new Set(["/sys/class/tpm/tpm0", "/sys/firmware/efi/efivars", "/sys/block", "/opt/rocm"]);
  const dirs = {
    "/sys/class/drm": ["card0", "card0-DP-1"],
    "/sys/firmware/efi/efivars": ["SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"],
    "/sys/block": ["nvme0n1", "dm-0"],
  };
  const snap = readPlatformSnapshot({
    read: (p) => files[p] ?? null,
    readBin: () => bufSecureBoot(true),
    list: (p) => dirs[p] ?? [],
    exists: (p) => present.has(p),
    env: { ROCM_PATH: "/opt/rocm" },
  });
  assert.equal(snap.os.pretty_name, "Ubuntu 24.04");
  assert.equal(snap.os.release, "6.8.0-halo");
  assert.equal(snap.dmi.sys_vendor, "AMD");
  assert.equal(snap.dmi.product_name, "Strix Halo");
  assert.equal(snap.dmi.product_sku, "100-000001246-00");
  assert.equal(snap.dmi.product_serial, null, "OEM placeholder is not a serial");
  assert.equal(snap.dmi.bios_version, "1.2.3");
  assert.equal(snap.cpu.model, "AMD Ryzen AI MAX+ 395");
  assert.deepEqual(snap.gpu, {
    vendor_id: "0x1002",
    device_id: "0x15bf",
    revision: "0xc1",
    driver: "amdgpu",
  });
  assert.equal(snap.tpm.present, true);
  assert.equal(snap.secure_boot, true);
  assert.equal(snap.disk.crypt_mapped, true);
  assert.deepEqual(snap.rocm, { present: true, version: "6.3.0", path: "/opt/rocm" });
});

test("readPlatformSnapshot is all-null / false when sysfs is missing", () => {
  const snap = readPlatformSnapshot({
    read: () => null,
    readBin: () => null,
    list: () => [],
    exists: () => false,
    env: {},
  });
  assert.equal(snap.dmi.product_serial, null);
  assert.equal(snap.gpu.device_id, null);
  assert.equal(snap.tpm.present, false);
  assert.equal(snap.secure_boot, null);
  assert.equal(snap.disk.crypt_mapped, null);
  assert.equal(snap.rocm.present, false);
});
