#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# L-B / L-Br eval work: exercise the Blueprint empty-name guard for TEST_SEC
# seconds. This is the 5014 class of check, not a full Flask pytest tree.
# Saving this lineage is meant to dominate mcp_probe startup (unlike grep).

import os
import time

from blueprints import Blueprint

sec = float(os.environ.get("TEST_SEC", "1.0"))
t0 = time.perf_counter()
n = 0
while time.perf_counter() - t0 < sec:
    try:
        Blueprint("")
    except ValueError as e:
        if "may not be empty" not in str(e):
            raise SystemExit(f"wrong error: {e}")
        n += 1
    else:
        raise SystemExit("empty name must raise")
if n < 1:
    raise SystemExit("no checks ran")
print(f"TEST_STEP n={n} sec={sec}")
