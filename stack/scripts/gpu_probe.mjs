// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What lease_policy_halo_probe.mjs concludes about the GPU, apart from it so
// that it is tested without one.

/**
 * Whether the probe can use the GPU: { use }, { skip: why } for a machine or a
 * user that is not set up for it, or { fail: why } for a GPU that should work
 * and does not. `open` opens /dev/kfd read-write, and throws as open(2) does.
 */
export function gpuUse({ rocminfo, open }) {
  if (!rocminfo) return { skip: "ROCm is not installed (no rocminfo)" };
  try {
    open();
    return { use: true };
  } catch (e) {
    if (e.code === "EACCES" || e.code === "EPERM") return { skip: "this user cannot open /dev/kfd read-write (run under sg render)" };
    return { fail: `/dev/kfd does not open (${e.message}): did the amdgpu driver load?` };
  }
}

/** Count rocminfo's GPU agents in the call, and say how it exited. A lease
 *  refuses the readlinkat behind $ORIGIN, so the loader is told where ROCm's
 *  libraries are. */
export const rocminfoCommand = (rocminfo, lib = "/opt/rocm/lib") =>
  `out=$(LD_LIBRARY_PATH=${lib} ${rocminfo} 2>&1); code=$?; ` +
  `n=$(printf '%s\\n' "$out" | grep -cE 'Device Type:[[:space:]]+GPU'); echo "gpus=$n exit=$code"; ` +
  `[ "$n" -gt 0 ] || printf '%s\\n' "$out" | tail -n 1`;

/** { gpus, started, last }: `started` is false when the shell or the loader
 *  could not start rocminfo (126, 127), so that no GPU then means nothing. */
export function rocminfoResult(stdout) {
  const m = /^gpus=(\d+) exit=(\d+)$/m.exec(stdout);
  return {
    gpus: m ? Number(m[1]) : 0,
    started: Boolean(m) && !["126", "127"].includes(m[2]),
    last: stdout.trim().split("\n").pop() ?? "",
  };
}
