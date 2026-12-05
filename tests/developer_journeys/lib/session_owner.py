#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Whose session is live, from `gas status` on stdin.

Prints the owner's account, or "-" when no session is live; prints nothing
when the session is someone else's: only its owner gets the session's fields,
anyone else gets "started" and "you". Exits 1 when the status shows no session
(the caller is not in gas-session, or the door is gone).
"""
import json
import sys

text = sys.stdin.read()
try:
    d = json.loads(text.split("\nsession:\n", 1)[1].split("\nwork:", 1)[0])
except (IndexError, ValueError):
    sys.exit("no session in gas status")
if d.get("started") is False:
    print("-")
elif "session" in d and isinstance(d.get("user"), str):
    print(d["user"])
else:
    print("")
