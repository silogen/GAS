#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Does Headroom keep what explains a failure? Each corpus log (make_corpus.sh) is compressed as an
`mcp__axis__run` tool result, as GAS sends command output, by Headroom proxies started with the
settings below. A needle (corpus/<log>.needles, one regex per line) counts only if it matches the
original; it is kept if it still matches the compressed text. Whitespace is squashed on both sides,
since Headroom collapses runs of spaces.

Usage: fidelity.py [SETTING ...]    (default: all) -> results/fidelity.json and a table
HEADROOM names the headroom binary (default: headroom on PATH).
"""
import json, os, pathlib, re, subprocess, sys, time, urllib.request

HERE = pathlib.Path(__file__).resolve().parent
HEADROOM = os.environ.get("HEADROOM", "headroom")
SETTINGS = {
    "cache": ["--no-ccr"],
    "token": ["--no-ccr", "--mode", "token"],
    "token-0.4": ["--no-ccr", "--mode", "token", "--target-ratio", "0.4"],
    "lossless": ["--lossless"],
    "token-ccr": ["--mode", "token"],
}
TOOL = "mcp__axis__run"


def squash(s):
    return re.sub(r"[ \t]+", " ", s)


def start(name, port):
    (HERE / "out").mkdir(exist_ok=True)
    log = open(HERE / "out" / f"headroom-{name}.log", "w")
    p = subprocess.Popen([str(HEADROOM), "proxy", "--port", str(port), "--no-tray", "--no-telemetry", *SETTINGS[name]],
                         stdout=log, stderr=subprocess.STDOUT)
    for _ in range(60):
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=2)
            return p
        except OSError:
            time.sleep(1)
    p.kill()
    raise SystemExit(f"headroom {name} did not start")


def commands_of(log):
    """Commands that could have produced the log, as the model's tool call names them. Headroom
    picks a compressor from the command text, so each log is sent under several."""
    if log.stem.startswith("pytest-"):
        return ["pytest -v", "python -m pytest -v", "make test"]
    return ["docker build -t app .", "podman build -t app .", "make image"]


def compress(port, text, command):
    messages = [
        {"role": "user", "content": "Run the build and tests, and fix what fails."},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": TOOL, "input": {"command": command}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text}]},
        {"role": "assistant", "content": "Let me look at the failure."},
        {"role": "user", "content": "Go on."},
    ]
    req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/compress",
                                 json.dumps({"model": "claude-sonnet-5", "messages": messages}).encode(),
                                 {"content-type": "application/json"})
    out = json.load(urllib.request.urlopen(req, timeout=300))
    block = out["messages"][2]["content"][0]["content"]
    if isinstance(block, list):
        block = "".join(b.get("text", "") for b in block)
    return out, block


def main():
    names = sys.argv[1:] or list(SETTINGS)
    logs = sorted((HERE / "corpus").glob("*.log"))
    rows = []
    for k, name in enumerate(names):
        port = 8800 + k
        p = start(name, port)
        try:
            for log in logs:
                text = log.read_text(errors="replace")
                needles = [n for n in log.with_suffix(".needles").read_text().splitlines() if n.strip()]
                valid = [n for n in needles if re.search(n, squash(text))]
                for command in commands_of(log):
                    out, after = compress(port, text, command)
                    lost = [n for n in valid if not re.search(n, squash(after))]
                    rows.append({
                        "setting": name, "log": log.stem, "command": command,
                        "chars_before": len(text), "chars_after": len(after),
                        "tokens_before": out.get("tokens_before"), "tokens_after": out.get("tokens_after"),
                        "transforms": out.get("transforms_applied"), "needles": len(valid),
                        "needles_kept": len(valid) - len(lost), "lost": lost[:5],
                        "ccr_markers": len(re.findall(r"<<ccr:|headroom_retrieve", after)),
                    })
                    (HERE / "out").mkdir(exist_ok=True)
                    (HERE / "out" / f"{name}--{log.stem}--{command.split()[0]}{len(command)}.txt").write_text(after)
        finally:
            p.terminate()
            p.wait(timeout=30)
    res = HERE / "results"
    res.mkdir(exist_ok=True)
    (res / "fidelity.json").write_text(json.dumps(rows, indent=1))
    print(f"{'setting':10} {'log':34} {'command':22} {'chars':>7} {'saved':>6} {'kept':>7}  transforms")
    for r in rows:
        saved = 1 - r["chars_after"] / r["chars_before"] if r["chars_before"] else 0
        print(f"{r['setting']:10} {r['log']:34} {r['command']:22} {r['chars_before']:7} {saved:6.0%} {r['needles_kept']:>3}/{r['needles']:<3}  {','.join(r['transforms'] or [])[:50]}")


if __name__ == "__main__":
    main()
