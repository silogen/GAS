// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// One-shot host inventory for session_start. Linux sysfs /proc only; no root.
// A file that is missing or not readable is null. This is DMI/sysfs state,
// not Cloud Control enrollment and not a TPM-backed node identity.

import { readdirSync, readFileSync, statSync } from "node:fs";
import { posix } from "node:path";

const join = posix.join;

const AMD_VENDOR = "0x1002";
const CLIP = 256;
const EMPTY_DMI = /^(none|to be filled by o\.e\.m\.|not specified|default string)$/i;

function clip(s) {
  if (typeof s !== "string") return null;
  const t = s.replace(/\0/g, "").trim();
  if (!t || EMPTY_DMI.test(t)) return null;
  return t.slice(0, CLIP);
}

function readText(path) {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

function readBuf(path) {
  try {
    return readFileSync(path);
  } catch {
    return null;
  }
}

function exists(path) {
  try {
    statSync(path);
    return true;
  } catch {
    return false;
  }
}

function listDir(path) {
  try {
    return readdirSync(path);
  } catch {
    return [];
  }
}

function dmi(read, key) {
  return clip(read(`/sys/class/dmi/id/${key}`));
}

function cpuModel(read) {
  const text = read("/proc/cpuinfo");
  const m = text?.match(/^model name\s*:\s*(.+)$/m);
  return clip(m?.[1]);
}

function osRelease(read) {
  const text = read("/etc/os-release") || "";
  const pick = (k) => {
    const m = text.match(new RegExp(`^${k}=(?:"([^"]*)"|(\\S+))`, "m"));
    return clip(m?.[1] ?? m?.[2]);
  };
  return {
    type: clip(read("/proc/sys/kernel/ostype")) || (process.platform === "linux" ? "Linux" : clip(process.platform)),
    release: clip(read("/proc/sys/kernel/osrelease")),
    pretty_name: pick("PRETTY_NAME"),
    id: pick("ID"),
    version_id: pick("VERSION_ID"),
  };
}

function findAmdGpu(list, read, drmRoot = "/sys/class/drm") {
  const cards = list(drmRoot).filter((e) => /^card\d+$/.test(e)).sort();
  for (const c of cards) {
    const dev = join(drmRoot, c, "device");
    if (clip(read(join(dev, "vendor"))) === AMD_VENDOR) return dev;
  }
  return null;
}

function gpuIds(list, read, drmRoot) {
  const dev = findAmdGpu(list, read, drmRoot);
  if (!dev) {
    return { vendor_id: null, device_id: null, revision: null, driver: null };
  }
  const uevent = read(join(dev, "uevent")) || "";
  const driver = clip(uevent.split("\n").find((l) => l.startsWith("DRIVER="))?.slice("DRIVER=".length));
  return {
    vendor_id: clip(read(join(dev, "vendor"))),
    device_id: clip(read(join(dev, "device"))),
    revision: clip(read(join(dev, "revision"))),
    driver,
  };
}

/** EFI SecureBoot: 4-byte attributes + 1 data byte. Unreadable → null. */
export function parseSecureBoot(buf) {
  if (!buf || buf.length < 5) return null;
  const v = buf[4];
  if (v === 0) return false;
  if (v === 1) return true;
  return null;
}

function secureBoot(list, readBin, exist, efiRoot = "/sys/firmware/efi/efivars") {
  if (!exist(efiRoot)) return null;
  const names = list(efiRoot).filter((n) => n.startsWith("SecureBoot-"));
  if (!names.length) return false;
  return parseSecureBoot(readBin(join(efiRoot, names.sort()[0])));
}

function cryptMapped(list, read, exist, blockRoot = "/sys/block") {
  if (!exist(blockRoot)) return null;
  for (const b of list(blockRoot)) {
    const uuid = clip(read(join(blockRoot, b, "dm", "uuid")));
    if (uuid && /^CRYPT-/i.test(uuid)) return true;
  }
  return false;
}

function rocm(read, exist, env) {
  const pin = clip(env.ROCM_PATH) || "/opt/rocm";
  const version = clip(read(join(pin, ".info", "version"))) || clip(read(join(pin, "bin", ".info", "version")));
  const present = version != null || exist(pin);
  return { present, version: version || null, path: present ? pin : null };
}

/**
 * Inventory we can read without privilege. Injectable `read` / `list` / `exists`
 * / `readBin` for tests. Never throws.
 */
export function readPlatformSnapshot({
  read = readText,
  readBin = readBuf,
  list = listDir,
  exists: existsFn = exists,
  env = process.env,
  drmRoot = "/sys/class/drm",
} = {}) {
  const exist = existsFn;
  return {
    os: osRelease(read),
    dmi: {
      sys_vendor: dmi(read, "sys_vendor"),
      product_name: dmi(read, "product_name"),
      product_version: dmi(read, "product_version"),
      product_sku: dmi(read, "product_sku"),
      product_family: dmi(read, "product_family"),
      board_vendor: dmi(read, "board_vendor"),
      board_name: dmi(read, "board_name"),
      bios_vendor: dmi(read, "bios_vendor"),
      bios_version: dmi(read, "bios_version"),
      bios_date: dmi(read, "bios_date"),
      product_serial: dmi(read, "product_serial"),
      board_serial: dmi(read, "board_serial"),
      chassis_serial: dmi(read, "chassis_serial"),
      product_uuid: dmi(read, "product_uuid"),
    },
    cpu: { model: cpuModel(read) },
    gpu: gpuIds(list, read, drmRoot),
    tpm: { present: exist("/sys/class/tpm/tpm0") },
    secure_boot: secureBoot(list, readBin, exist),
    disk: { crypt_mapped: cryptMapped(list, read, exist) },
    rocm: rocm(read, exist, env),
  };
}
