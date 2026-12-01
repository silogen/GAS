#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Summarize replay.py output: totals per variant, and per tool.

Usage: replay_report.py REPLAY.json
"""
import json
import sys
from collections import defaultdict

rows = json.load(open(sys.argv[1]))
variants = defaultdict(lambda: {"sent": 0, "saved": 0, "sessions": 0, "requests": 0})
tools = defaultdict(lambda: defaultdict(lambda: {"sent": 0, "saved": 0, "messages": 0, "compressed": 0}))
actions = defaultdict(set)
for r in rows:
    v = variants[r["variant"]]
    v["sent"] += r["sent"]
    v["saved"] += r["saved"]
    v["sessions"] += 1
    v["requests"] += r["requests"]
    actions[r["variant"]].update(r["actions"])
    for t, s in r["by_tool"].items():
        for k in s:
            tools[r["variant"]][t][k] += s[k]

print(f"{'variant':8} {'sessions':>8} {'requests':>8} {'tokens sent':>12} {'saved':>10} {'saved %':>7}")
for name, v in variants.items():
    print(f"{name:8} {v['sessions']:8} {v['requests']:8} {v['sent']:12} {v['saved']:10} {100 * v['saved'] / max(v['sent'], 1):6.1f}%")
for name, ts in tools.items():
    print(f"\n{name}: per message kind (tokens summed over every request that carries the message)")
    print(f"  {'kind':28} {'messages':>8} {'compressed':>10} {'tokens sent':>12} {'saved':>10} {'saved %':>7}")
    for t, s in sorted(ts.items(), key=lambda x: -x[1]["sent"])[:10]:
        print(f"  {t[:28]:28} {s['messages']:8} {s['compressed']:10} {s['sent']:12} {s['saved']:10} {100 * s['saved'] / max(s['sent'], 1):6.1f}%")
    print(f"  actions: {', '.join(sorted(actions[name]))}")
