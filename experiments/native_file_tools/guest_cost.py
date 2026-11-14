#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""Run inside the session VM by vm_cost.mjs, as the tool user, in the lease's
directory (or anywhere, by hand, to try it). It writes a tree of the budget's
size under ./tree, times what the view's sync point and copy back would do,
measures change-time granularity, removes what it wrote, and prints one line:
VMCOST <json>.
"""

import hashlib
import json
import os
import shutil
import subprocess
import time


def ms(t):
    return round((time.perf_counter() - t) * 1000, 1)


def walk(top):
    rec = {}
    for dirpath, _, files in os.walk(top):
        for name in files:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            rec[os.path.relpath(p, top)] = (st.st_ino, st.st_size, st.st_ctime_ns)
    return rec


def copy_tree(src, dst):
    """Directories made and file contents copied, nothing else: the sandbox
    refuses copying a directory's mode, times or extended attributes."""
    for dirpath, _, files in os.walk(src):
        target = os.path.join(dst, os.path.relpath(dirpath, src))
        os.makedirs(target, exist_ok=True)
        for name in files:
            shutil.copyfile(os.path.join(dirpath, name), os.path.join(target, name))


def hash_all(top, algo):
    n = 0
    for dirpath, _, files in os.walk(top):
        for name in files:
            h = hashlib.new(algo)
            with open(os.path.join(dirpath, name), "rb") as f:
                while chunk := f.read(1 << 20):
                    h.update(chunk)
                    n += len(chunk)
    return n


def main():
    out = {}
    try:
        measure(out)
    except Exception as error:  # what was measured so far is still reported
        out["error"] = f"{type(error).__name__}: {error}"
    print("VMCOST " + json.dumps(out))


def measure(out):
    out.update({"nproc": os.cpu_count(), "kernel": os.uname().release})
    # The sandbox's policy may keep /proc from the tool user; sysconf asks the
    # kernel directly.
    try:
        out["MemTotal"] = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // (1 << 20)
        out["MemAvailable"] = os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // (1 << 20)
    except (OSError, ValueError):
        pass
    try:
        for line in open("/proc/self/mountinfo"):
            parts = line.split()
            if parts[4] == "/work/session":
                out["workspace_fs"] = parts[parts.index("-") + 1]
    except OSError:
        out["workspace_fs"] = "not readable"

    root, view = "tree", "view"
    shutil.rmtree(root, ignore_errors=True)
    shutil.rmtree(view, ignore_errors=True)
    # 10,000 files, 200 MB: 9,000 of 4 KiB, 900 of 64 KiB, 100 of about 1 MiB.
    sizes = [4096] * 9000 + [65536] * 900 + [1064960] * 100
    t = time.perf_counter()
    paths = []
    for i, size in enumerate(sizes):
        d = os.path.join(root, f"d{i % 100:02d}")
        if i < 100:
            os.makedirs(d)
        p = os.path.join(d, f"f{i:05d}.bin")
        with open(p, "wb") as f:
            f.write(os.urandom(size))
        paths.append(p)
    out["files"], out["mb"] = len(paths), round(sum(sizes) / 1e6, 1)
    out["generate_ms"] = ms(t)

    t = time.perf_counter()
    record = walk(root)
    out["stat_walk_ms"] = ms(t)
    t = time.perf_counter()
    walk(root)
    out["stat_walk_again_ms"] = ms(t)
    for algo in ("blake2b", "sha256"):
        t = time.perf_counter()
        hash_all(root, algo)
        out[f"hash_{algo}_ms"] = ms(t)

    # The same walk and hashes in C tools, which cost closer to what the
    # runner's Rust would than Python's per-file overhead does.
    def timed(command):
        t = time.perf_counter()
        done = subprocess.run(command, shell=True, capture_output=True)
        return ms(t) if done.returncode == 0 else None

    # The guest's find has no -printf; du stats every file too.
    out["c_stat_walk_ms"] = timed(f"du -a {root} > /dev/null")
    out["c_hash_sha256_ms"] = timed(f"find {root} -type f -print0 | xargs -0 sha256sum > /dev/null")
    out["c_hash_b2_ms"] = timed(f"find {root} -type f -print0 | xargs -0 b2sum > /dev/null")
    t = time.perf_counter()
    copy_tree(root, view)
    out["refill_full_ms"] = ms(t)
    t = time.perf_counter()
    a, b = walk(root), walk(view)
    out["refill_identical_found_same"] = sorted(a) == sorted(b) and all(a[k][1] == b[k][1] for k in a)
    out["refill_identical_walk_ms"] = ms(t)

    def copy_back(changed):
        for p in paths[:changed]:
            with open(p, "ab") as f:
                f.write(b"x")
        t = time.perf_counter()
        now = walk(root)
        diff = [k for k, v in now.items() if record.get(k) != v]
        for k in diff:
            shutil.copyfile(os.path.join(root, k), os.path.join(view, k))
        took = ms(t)
        record.update({k: now[k] for k in diff})
        return took, len(diff)

    out["copy_back_10_ms"], out["copy_back_10_found"] = copy_back(10)
    out["copy_back_2000_ms"], out["copy_back_2000_found"] = copy_back(2000)

    stamp = "stamp.txt"
    with open(stamp, "w") as f:
        f.write("0")
    last, unchanged, steps = os.stat(stamp).st_ctime_ns, 0, []
    for i in range(20000):
        with open(stamp, "w") as h:
            h.write(str(i % 7))
        now = os.stat(stamp).st_ctime_ns
        if now == last:
            unchanged += 1
        elif now > last:
            steps.append(now - last)
        last = now
    out["ctime_unchanged"], out["ctime_writes"] = unchanged, 20000
    out["ctime_smallest_step_ms"] = round(min(steps) / 1e6, 4) if steps else None

    shutil.rmtree(root, ignore_errors=True)
    shutil.rmtree(view, ignore_errors=True)
    os.remove(stamp)


if __name__ == "__main__":
    main()
