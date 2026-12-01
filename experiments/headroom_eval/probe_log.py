#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Send one command output to Headroom's /v1/compress as a tool result and report which
needle lines survive.

Usage: probe_log.py LOG TOOL_NAME [--url http://127.0.0.1:8795] [--needle REGEX ...]
Without --needle, the needles are pytest's failure lines: FAILED ids and `E   ` lines.
"""
import argparse, json, re, urllib.request


def compress(url, tool, text, model="claude-sonnet-5"):
    messages = [
        {"role": "user", "content": "Run the tests and tell me why they fail."},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": tool, "input": {"command": "pytest -v"}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text}]},
    ]
    req = urllib.request.Request(f"{url}/v1/compress", json.dumps({"model": model, "messages": messages}).encode(),
                                 {"content-type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=120))
    block = out["messages"][2]["content"][0]["content"]
    if isinstance(block, list):
        block = "".join(b.get("text", "") for b in block)
    return out, block


def squash(s):
    """Headroom collapses runs of spaces, so needles are compared with whitespace squashed."""
    return re.sub(r"[ \t]+", " ", s)


def needles_of(text):
    return [l for l in text.splitlines() if re.match(r"^(E\s{3}|FAILED |.* FAILED \[)", l)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log"); ap.add_argument("tool")
    ap.add_argument("--url", default="http://127.0.0.1:8795")
    ap.add_argument("--needle", action="append")
    a = ap.parse_args()
    text = open(a.log, errors="replace").read()
    needles = a.needle or needles_of(text)
    out, after = compress(a.url, a.tool, text)
    flat = squash(after)
    kept = [n for n in needles if (re.search(n, after) if a.needle else squash(n) in flat)]
    print(json.dumps({
        "tool": a.tool, "chars_before": len(text), "chars_after": len(after),
        "tokens_before": out.get("tokens_before"), "tokens_after": out.get("tokens_after"),
        "transforms": out.get("transforms_applied"),
        "needles": len(needles), "needles_kept": len(kept),
        "lost": [n[:140] for n in needles if n not in kept][:10],
    }, indent=1))


if __name__ == "__main__":
    main()
