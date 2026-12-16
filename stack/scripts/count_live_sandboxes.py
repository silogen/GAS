#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Count helper `list` JSON handles on stdin.

Empty, malformed, missing `handles`, or `handles: null` is a failure — not zero.
`|| echo 0` on this parser is the CVE-2025-66479 shape: an error becomes the
safe number. Exit 2 on unparseable input; print the count on success.
"""
from __future__ import annotations

import json
import sys


def main() -> int:
    raw = sys.stdin.read()
    if not raw.strip():
        print("FAIL: empty sandbox list output (not zero live)", file=sys.stderr)
        return 2
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        print(f"FAIL: unparseable sandbox list: {error}", file=sys.stderr)
        return 2
    if not isinstance(data, dict) or "handles" not in data:
        print("FAIL: sandbox list JSON missing handles", file=sys.stderr)
        return 2
    handles = data["handles"]
    if handles is None:
        print("FAIL: handles is null (not zero live)", file=sys.stderr)
        return 2
    if not isinstance(handles, list):
        print("FAIL: handles is not a list", file=sys.stderr)
        return 2
    print(len(handles))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
