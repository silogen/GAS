#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Replay real Claude Code transcripts through Headroom offline, as its proxy runs in cache mode.

Each request of a session is rebuilt from the transcript and passed to headroom.compress() with
the messages of the previous request frozen, as the proxy does. The proxy keeps a compressed
message compressed in later requests, so a message's saving counts once per request that
carries it. Tool definitions and the system prompt are not in the transcript, so the totals
cover messages only.

Variants:
  native  Claude Code's tool names (Read, Bash, ...)
  gas     the same calls under GAS's names (mcp__axis__read, mcp__axis__run, ...), results
          ending in "[exit N]" as GAS prints them
  gas+rl  gas, with Headroom's read lifecycle taught GAS's names (patched in memory)

Usage: replay.py TRANSCRIPT.jsonl... [--variants native,gas,gas+rl] [--out FILE]
Run with Headroom's venv python.
"""
import argparse
import json
import logging
import sys
import time

GAS_NAMES = {"Read": "mcp__axis__read", "Bash": "mcp__axis__run", "Grep": "mcp__axis__grep",
             "Glob": "mcp__axis__glob", "Edit": "mcp__axis__edit", "Write": "mcp__axis__write"}


def load(path):
    """API messages in order, and the index where each request (an assistant turn) starts."""
    msgs, ids = [], []
    for line in open(path, errors="replace"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        m = e.get("message")
        if e.get("type") not in ("user", "assistant") or not isinstance(m, dict):
            continue
        role, content = m.get("role"), m.get("content")
        if role not in ("user", "assistant"):
            continue
        if isinstance(content, str):
            content = [{"type": "text", "text": content}]
        if not isinstance(content, list):
            continue
        content = [b for b in content if isinstance(b, dict) and b.get("type") in ("text", "tool_use", "tool_result")]
        if not content:
            continue
        key = m.get("id") if role == "assistant" else None
        if msgs and msgs[-1]["role"] == role and (role == "user" or ids[-1] == key):
            msgs[-1]["content"].extend(content)
        else:
            msgs.append({"role": role, "content": list(content)})
            ids.append(key)
    starts = [i for i, m in enumerate(msgs) if m["role"] == "assistant"]
    return msgs, starts


def to_gas(msgs):
    out = json.loads(json.dumps(msgs))
    for m in out:
        for b in m["content"]:
            if b["type"] == "tool_use" and b.get("name") in GAS_NAMES:
                b["name"] = GAS_NAMES[b["name"]]
            elif b["type"] == "tool_result":
                tail = f"\n[exit {1 if b.get('is_error') else 0}]"
                c = b.get("content")
                if isinstance(c, str):
                    b["content"] = c + tail
                elif isinstance(c, list) and c and isinstance(c[-1], dict) and c[-1].get("type") == "text":
                    c[-1]["text"] += tail
    return out


def teach_read_lifecycle():
    import headroom.config as cfg
    import headroom.transforms.read_lifecycle as rl
    names = {"read": {"mcp__axis__read"}, "edit": {"mcp__axis__edit"}, "write": {"mcp__axis__write"}}
    for mod in (cfg, rl):
        mod._READ_TOOL_NAMES = frozenset(mod._READ_TOOL_NAMES | names["read"])
        if hasattr(mod, "_EDIT_TOOL_NAMES"):
            mod._EDIT_TOOL_NAMES = frozenset(mod._EDIT_TOOL_NAMES | names["edit"])
        if hasattr(mod, "_WRITE_TOOL_NAMES"):
            mod._WRITE_TOOL_NAMES = frozenset(mod._WRITE_TOOL_NAMES | names["write"])
        mod._MUTATING_TOOL_NAMES = frozenset(mod._MUTATING_TOOL_NAMES | names["edit"] | names["write"])


def tool_names(msgs):
    names = {}
    for m in msgs:
        for b in m["content"]:
            if b["type"] == "tool_use":
                names[b["id"]] = b.get("name", "?")
    return names


def message_tool(m, names):
    tools = {names.get(b.get("tool_use_id"), "?") for b in m["content"] if b["type"] == "tool_result"}
    return "+".join(sorted(tools)) if tools else m["role"]


def replay(msgs, starts, compress):
    """Per message: tokens as sent, tokens saved, and how many requests carry it."""
    saved = [0] * len(msgs)
    size = [0] * len(msgs)
    actions = [""] * len(msgs)
    prev_end = 0
    for k, end in enumerate(starts):
        if end == 0:
            continue
        r = compress(msgs[:end], model="claude-sonnet-4-5-20250929", savings_profile="coding",
                     frozen_message_count=prev_end, diagnostics=True)
        for d in r.diagnostics or []:
            i = d.message_index
            if prev_end <= i < end:
                size[i] = d.tokens_before
                saved[i] = max(0, d.tokens_before - d.tokens_after)
                actions[i] = d.action
        prev_end = end
    carried = [sum(1 for e in starts if e > i) for i in range(len(msgs))]
    return size, saved, carried, actions


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("transcripts", nargs="+")
    ap.add_argument("--variants", default="native,gas,gas+rl")
    ap.add_argument("--out")
    a = ap.parse_args()
    logging.disable(logging.WARNING)
    from headroom.compress import compress

    variants = a.variants.split(",")
    rows = []
    for v in variants:
        if v == "gas+rl":
            teach_read_lifecycle()
        for path in a.transcripts:
            msgs, starts = load(path)
            if v != "native":
                msgs = to_gas(msgs)
            t0 = time.time()
            size, saved, carried, actions = replay(msgs, starts, compress)
            names = tool_names(msgs)
            by_tool = {}
            for i, m in enumerate(msgs):
                t = message_tool(m, names)
                s = by_tool.setdefault(t, {"sent": 0, "saved": 0, "messages": 0, "compressed": 0})
                s["sent"] += size[i] * carried[i]
                s["saved"] += saved[i] * carried[i]
                s["messages"] += 1
                s["compressed"] += saved[i] > 0
            row = {"variant": v, "transcript": path, "requests": len(starts), "messages": len(msgs),
                   "sent": sum(s["sent"] for s in by_tool.values()),
                   "saved": sum(s["saved"] for s in by_tool.values()),
                   "by_tool": by_tool, "seconds": round(time.time() - t0, 1),
                   "actions": sorted({x for x in actions if x})}
            rows.append(row)
            pct = 100 * row["saved"] / max(row["sent"], 1)
            print(f"{v:7} {path[-60:]:60} requests {row['requests']:4} sent {row['sent']:10} "
                  f"saved {row['saved']:9} ({pct:4.1f}%) {row['seconds']}s", flush=True)
    if a.out:
        json.dump(rows, open(a.out, "w"), indent=1)


if __name__ == "__main__":
    sys.exit(main())
