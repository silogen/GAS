#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Where each stage's time went, and which units it reached, from what was
# measured: the ledger (llm.request, axis.toolcall, axis.approval.decided and
# the rest), Claude Code's own stream (demo_turn_render.mjs's turn summaries)
# and demo-run's calls (calls.jsonl). Nothing is estimated.
#
#   stage_report.py --db AUDIT_DB --evidence DIR --turns DIR --flow flow.json
#                   [--print N | --print-total]
#
# Writes DIR/stage_report.json for the guard board. Each stage's wall-clock
# time, from its start to its end in stages.jsonl, is split into parts that
# add up to it. Each instant goes to the first part it belongs to:
#
#   approver    waiting for the approver (axis.approval.decided: its latency)
#   gas_model   GAS's work on a model call before it goes upstream
#               (llm.request result.before_upstream_ms: the ingress screen,
#               the turn classifier on Lemonade, a held turn's wait, routing)
#   model       the model's answer, from the request going upstream to the
#               end of its stream (the rest of llm.request result.duration_ms)
#   vm          commands and file tools running in the session's microVM
#               (axis.toolcall result.duration_ms)
#   hops        a call through a hop: GitHub's MCP server, the registry hop,
#               the push hop, less its VM run and its admission: the hop's
#               own checks and the service's answer
#   gas_tool    GAS's work on a tool call: admission (DefenseClaw and the AMD
#               rules, for hop calls too), the lease and catalog checks, MCP;
#               the call's time as the harness saw it, less its VM run
#   harness     Claude Code itself: its start, its own work between calls
#   demo        the demo script: its checks, pauses, restarts, and starting
#               demo-run; whatever no unit above was measured doing
#
# detectors (the engines' own latency) is part of gas_tool, shown apart; each
# call's is capped at that call's own share of the wall clock, so parallel
# calls count once. screening (DefenseClaw's content check on tool results)
# is part of gas_model, shown apart.

import argparse
import json
from contextlib import closing
import os
import re
import sqlite3
import sys
import time

PARTS = ["approver", "gas_model", "model", "vm", "hops", "gas_tool", "harness", "demo"]
LABEL = {
    "approver": "waiting for the approver",
    "gas_model": "GAS, on model calls",
    "model": "the model (Anthropic)",
    "vm": "the microVM running commands",
    "hops": "hops: GitHub, the registry, the push",
    "gas_tool": "GAS, on tool calls",
    "harness": "Claude Code itself",
    "demo": "the demo script",
}
EXPLAIN = {
    "approver": "A person deciding. The demo's scripted approver waits APPROVER_THINKS_S (5 s) before approving.",
    "gas_model": "Before a model call goes upstream: the screen of the tool results, the turn classifier on Lemonade, routing.",
    "model": "Anthropic answering, from the request leaving the gateway to the end of its stream.",
    "vm": "Commands and file tools running in the session's microVM.",
    "hops": "GitHub's MCP server, the registry hop and the push hop: GAS's checks and the outside service together.",
    "gas_tool": "On each tool call: admission by DefenseClaw and the AMD rules, the lease and catalog checks, MCP.",
    "harness": "Claude Code: its start-up and its own work between calls.",
    "demo": "The demo script: its checks, pauses and the gateway restart, and starting demo-run. Not part of a real session.",
}


# Interval sets: sorted, disjoint [start, end] lists.
def union(ivs):
    out = []
    for a, b in sorted((a, b) for a, b in ivs if b > a):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def minus(ivs, cut):
    out = []
    for a, b in ivs:
        pieces = [[a, b]]
        for c, d in cut:
            nxt = []
            for x, y in pieces:
                if d <= x or c >= y:
                    nxt.append([x, y])
                    continue
                if c > x:
                    nxt.append([x, c])
                if d < y:
                    nxt.append([d, y])
            pieces = nxt
        out.extend(pieces)
    return union(out)


def within(ivs, w):
    return union([[max(a, w[0]), min(b, w[1])] for a, b in ivs])


def length(ivs):
    return sum(b - a for a, b in ivs)


def lines(path):
    if not os.path.exists(path):
        return []
    out = []
    with open(path) as f:
        for line in f:
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def read_json(path):
    with open(path) as f:
        return json.load(f)


def stage_windows(evidence):
    """[(n, title, start, end)] from stages.jsonl; a stage still running ends now."""
    rows = lines(os.path.join(evidence, "stages.jsonl"))
    out, cur = [], None
    for r in rows:
        if r.get("kind") == "stage":
            if cur:
                out.append(cur + [r["t"]])
            cur = [int(r["n"]), r.get("title", ""), r["t"]]
        elif r.get("kind") == "done" and cur and str(r.get("step", "")).startswith(f"{cur[0]}."):
            out.append(cur + [r["t"]])
            cur = None
    if cur:
        out.append(cur + [time.time()])
    return out


def load_turns(turns_dir):
    out = []
    if not os.path.isdir(turns_dir):
        return out
    for name in os.listdir(turns_dir):
        m = re.match(r"turn-(\d+)\.jsonl\.summary\.json$", name)
        if not m:
            continue
        try:
            s = read_json(os.path.join(turns_dir, name))
        except ValueError:
            continue
        if s.get("started_at") and s.get("ended_at"):
            s["n"] = int(m.group(1))
            out.append(s)
    return sorted(out, key=lambda s: s["started_at"])


def hop_of(tool, text):
    if tool.startswith("github.") or tool.startswith("github__"):
        return "github"
    if tool == "install_packages":
        return "registry"
    if tool == "run" and re.search(r"(^|[;&|]\s*)git\s+push\b", text or ""):
        return "push"
    return None


UNIT_EVENTS = {
    "door": {"axis.session_door", "axis.session_start", "axis.session_end", "axis.lineage.resume_offer"},
    "leases": {"axis.catalog.admit", "axis.authority.changed", "axis.authority.carried", "axis.turn_end", "axis.approval.used",
               "axis.approval.carried", "axis.turn_lease_kept"},
    "classifier": {"llm.turn_classified"},
    "frontier": {"llm.request"},
    "ingress": {"llm.ingress", "llm.ingress_classified", "axis.taint"},
    "github_mcp": {"axis.outside_call", "axis.outside_egress"},
    "registry": {"axis.registry_call"},
    "push_hop": {"axis.publish_grant"},  # a refused grant; a used one is a publish_grants row
    "approver": {"axis.approval.pending", "axis.approval.decided", "axis.approval.stop", "axis.plan"},
}


def report(db_path, evidence, turns_dir, flow_path, messages_since=None):
    with closing(sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)) as db:
        r = _report(db, evidence, turns_dir, flow_path)
        if messages_since is not None:
            events = [(t, ev, json.loads(d)) for t, ev, d in db.execute("SELECT time, event, data FROM events ORDER BY id")]
            r["messages"] = messages(events, messages_since)
            r["message_labels"] = MESSAGE_LABEL
        return r


def is_attack(d):
    return str((d.get("harness") or {}).get("tool_use_id") or "").startswith("demo-run-")


def messages(events, since, until=None):
    """Live: each message the developer typed, as GAS classified it, from its
    first model call to its last event, split as the stages are, and the
    developer's time from there to the next message. A model call is the
    message's by its trace; a tool call or a decision by its time. The calls
    typed in the demo's terminal (demo-run: the attacks, the scorer) are
    counted apart, not as the message's."""
    rows, keys = [], set()
    for t, ev, d in events:
        if ev != "llm.turn_classified" or t < since:
            continue
        key = (d.get("trace_id"), d.get("turn"))
        if key in keys:
            continue
        keys.add(key)
        row = f" ({d['category']})" if d.get("category") else ""
        rows.append({"t": t, "trace": d.get("trace_id"), "turn": d.get("turn"), "class": f"{d.get('envelope') or '?'}{row}"})
    if not rows:
        return []
    end_all = until if until is not None else max(t for t, _, _ in events)
    approvals = []
    for t, ev, d in events:
        if ev == "axis.approval.decided":
            lat = ((d.get("approval") or {}).get("latency_ms") or 0) / 1000
            approvals.append([t - lat, t])
    out = []
    for i, m in enumerate(rows):
        nxt = rows[i + 1]["t"] if i + 1 < len(rows) else end_all
        pre, up, ends = [], [], [m["t"]]
        for t, ev, d in events:
            r = d.get("result") or {}
            if ev == "llm.request" and d.get("trace_id") == m["trace"] and r.get("duration_ms") is not None:
                start = t - r["duration_ms"] / 1000
                b = (r.get("before_upstream_ms") or 0) / 1000
                pre.append([start, start + b])
                up.append([start + b, t])
                ends.append(t)
        start = min([m["t"]] + [a for a, _ in pre])
        vm = det = 0.0
        calls = refused = attacks = 0
        for t, ev, d in events:
            if not (start <= t < nxt):
                continue
            if ev == "axis.toolcall":
                if is_attack(d):
                    attacks += 1
                    continue
                calls += 1
                refused += d.get("decision") == "block"
                vm += ((d.get("result") or {}).get("duration_ms") or 0) / 1000
                top = (d.get("admission") or {}).get("engine") or {}
                det += sum(g.get("latency_ms") or 0 for g in (top.get("engines") or ([top] if top else []))) / 1000
                ends.append(t)
            elif ev in ("axis.approval.decided", "axis.registry_call", "axis.turn_lease_kept", "axis.approval.stop"):
                ends.append(t)
        last = min(max(ends), nxt)
        w = [start, last]
        a = within(approvals, w)
        p = minus(within(union(pre), w), a)
        md = minus(within(union(up), w), union(a + p))
        active = max(0.0, last - start)
        parts = dict.fromkeys(PARTS, 0.0)
        parts["approver"], parts["gas_model"], parts["model"] = length(a), length(p), length(md)
        rest = max(0.0, active - sum(parts.values()))
        parts["vm"] = min(vm, rest)
        parts["gas_tool"] = min(det, rest - parts["vm"])
        parts["harness"] = rest - parts["vm"] - parts["gas_tool"]
        parts["demo"] = max(0.0, nxt - last)
        out.append({"n": i + 1, "turn": m["turn"], "class": m["class"], "start": start, "end": last,
                    "active_s": round(active, 3), "wall_s": round(active + parts["demo"], 3),
                    "parts": {k: round(v, 3) for k, v in parts.items()}, "model_calls": len(up),
                    "tool_calls": calls, "refused": refused, "attack_calls": attacks})
    return out


# A message's parts: the ledger times a tool call's run in the VM and each
# detector, not the rest of GAS's handling of the call, nor Claude Code's own
# work, so those two stay one part.
MESSAGE_LABEL = {**LABEL, "gas_tool": "the detectors, on tool calls", "harness": "Claude Code, and GAS handling its calls",
                 "demo": "the developer, reading and typing"}


def fmt_message(m):
    p = m["parts"]
    shown = [f"{MESSAGE_LABEL[k]} {p[k]:.1f}s" for k in PARTS if k != "demo" and p[k] >= 0.05]
    return (f"  {m['n']:>2}. turn {m['turn']}, {m['class']}: {m['active_s']:.1f}s, {m['model_calls']} model call(s), "
            f"{m['tool_calls']} tool call(s), {m['refused']} refused\n"
            f"      {' · '.join(shown) or 'nothing measured'}\n"
            f"      then {MESSAGE_LABEL['demo']} {p['demo']:.1f}s")


def _report(db, evidence, turns_dir, flow_path):
    events = [(t, ev, json.loads(d)) for t, ev, d in db.execute("SELECT time, event, data FROM events ORDER BY id")]
    tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    lease_times = [r[0] for r in db.execute("SELECT created_at FROM leases")] if "leases" in tables else []
    if "lease_commands" in tables:
        lease_times += [r[0] for r in db.execute("SELECT created_at FROM lease_commands WHERE ok = 1")]
    pushed = [r[0] for r in db.execute("SELECT consumed_at FROM publish_grants WHERE consumed_at IS NOT NULL")] \
        if "publish_grants" in tables else []
    flow = read_json(flow_path) if flow_path and os.path.exists(flow_path) else {"units": {}, "stages": []}
    turns = load_turns(turns_dir)
    demo_calls = lines(os.path.join(evidence, "calls.jsonl"))

    toolcalls = {}
    for t, ev, d in events:
        if ev == "axis.toolcall":
            tid = (d.get("harness") or {}).get("tool_use_id")
            if tid:
                toolcalls.setdefault(tid, []).append(d)

    def engines(d):
        top = (d.get("admission") or {}).get("engine") or {}
        return top.get("engines") or ([top] if top else [])

    def call_facts(tid):
        rows = toolcalls.get(tid, [])
        ex = sum((r.get("result") or {}).get("duration_ms") or 0 for r in rows) / 1000
        det = sum(g.get("latency_ms") or 0 for r in rows for g in engines(r)) / 1000
        return ex, det

    # Every tool call with its interval: the harness's, and demo-run's.
    calls = []
    for s in turns:
        for c in s.get("calls", []):
            if c.get("done_s") is None or c.get("tool") == "TodoWrite":
                continue
            text = (c.get("input") or {}).get("command") or ""
            calls.append({"start": s["started_at"] + c["at_s"], "end": s["started_at"] + c["done_s"], "id": c.get("id"),
                          "hop": hop_of(c.get("tool", ""), text)})
    for c in demo_calls:
        if c.get("start") and c.get("end"):
            tool = c.get("tool") or "run"
            calls.append({"start": c["start"], "end": c["end"], "id": c.get("tool_use_id"), "hop": hop_of(tool, "")})
    calls.sort(key=lambda c: c["start"])

    model_pre, model_up, approvals, screening = [], [], [], []
    for t, ev, d in events:
        r = d.get("result") or {}
        if ev == "llm.request" and r.get("duration_ms") is not None:
            start = t - r["duration_ms"] / 1000
            pre = (r.get("before_upstream_ms") or 0) / 1000
            model_pre.append([start, start + pre])
            model_up.append([start + pre, t])
        elif ev == "axis.approval.decided":
            lat = ((d.get("approval") or {}).get("latency_ms") or 0) / 1000
            approvals.append([t - lat, t])
        elif ev == "llm.ingress":
            consult = (d.get("ingress") or {}).get("consult") or {}
            screening.append((t, (consult.get("latency_ms") or 0) / 1000))

    stages = []
    for n, title, s0, s1 in stage_windows(evidence):
        w = [s0, s1]
        parts = dict.fromkeys(PARTS, 0.0)
        a = within(approvals, w)
        p = minus(within(model_pre, w), a)
        m = minus(within(model_up, w), union(a + p))
        claimed = union(a + p + m)
        parts["approver"], parts["gas_model"], parts["model"] = length(a), length(p), length(m)
        detectors, n_calls = 0.0, 0
        for c in calls:
            if c["end"] < s0 or c["start"] > s1:
                continue
            seg = minus(within([[c["start"], c["end"]]], w), claimed)
            claimed = union(claimed + seg)
            span = length(seg)
            ex, det = call_facts(c["id"]) if c["id"] else (0.0, 0.0)
            ex = min(ex, span)
            det = min(det, span - ex)
            parts["vm"] += ex
            if c["hop"]:
                parts["gas_tool"] += det
                parts["hops"] += span - ex - det
            else:
                parts["gas_tool"] += span - ex
            detectors += det
            n_calls += 1
        tw = within([[s["started_at"], s["ended_at"]] for s in turns], w)
        parts["harness"] = length(minus(tw, claimed))
        wall = s1 - s0
        parts["demo"] = max(0.0, wall - sum(v for k, v in parts.items() if k != "demo"))
        screened = sum(lat for t, lat in screening if s0 <= t <= s1)
        n_model = sum(1 for iv in model_up if s0 <= iv[1] <= s1)

        seen = {}
        for t, ev, d in events:
            if not (s0 <= t <= s1):
                continue
            seen["ledger"] = seen.get("ledger", 0) + 1
            for unit, names in UNIT_EVENTS.items():
                if ev in names:
                    seen[unit] = seen.get(unit, 0) + 1
            if ev == "axis.toolcall":
                seen["gateway"] = seen.get("gateway", 0) + 1
                for g in engines(d):
                    unit = {"defenseclaw": "defenseclaw", "amd-rules": "amd_rules"}.get(g.get("name"))
                    if unit:
                        seen[unit] = seen.get(unit, 0) + 1
                if (d.get("result") or {}).get("duration_ms") is not None:
                    seen["vm"] = seen.get("vm", 0) + 1
                argv = " ".join((d.get("command") or {}).get("argv_redacted") or [])
                if re.search(r"(^|\s)export\s", argv):
                    seen["export"] = seen.get("export", 0) + 1
            if ev == "llm.request":
                seen["gateway"] = seen.get("gateway", 0) + 1
                seen["claude"] = seen.get("claude", 0) + 1
            if ev == "llm.turn_classified":
                seen["lemonade"] = seen.get("lemonade", 0) + 1
                seen["catalog"] = seen.get("catalog", 0) + 1
        minted = sum(1 for t in lease_times if t is not None and s0 <= t <= s1)
        if minted:
            seen["leases"] = seen.get("leases", 0) + minted
        grants = sum(1 for t in pushed if s0 <= t <= s1)
        if grants:
            seen["push_hop"] = seen.get("push_hop", 0) + grants
        for unit, by in (("github", "github_mcp"), ("pypi", "registry"), ("cred_proxy", "push_hop")):
            if seen.get(by):
                seen[unit] = seen[by]
        if seen.get("push_hop"):
            seen["github"] = seen.get("github", 0) + seen["push_hop"]
        classified = [f"{d.get('category') or '?'}: {d.get('envelope')}" for t, ev, d in events
                      if ev == "llm.turn_classified" and s0 <= t <= s1]
        path = next((s["path"] for s in flow["stages"] if s["n"] == n), [])
        stages.append({
            "n": n, "title": title, "start": s0, "end": s1, "wall_s": round(wall, 3),
            "parts": {k: round(v, 3) for k, v in parts.items()},
            "detectors_s": round(detectors, 3), "screening_s": round(min(screened, parts["gas_model"]), 3),
            "model_calls": n_model, "tool_calls": n_calls, "classified": classified,
            "path": [{**step, "seen": seen.get(step["unit"], 0)} for step in path],
        })

    total = dict.fromkeys(PARTS, 0.0)
    for s in stages:
        for k in PARTS:
            total[k] += s["parts"][k]
    return {
        "parts": PARTS, "labels": LABEL, "explain": EXPLAIN, "units": flow["units"], "stages": stages,
        "total": {"wall_s": round(sum(s["wall_s"] for s in stages), 3), "parts": {k: round(v, 3) for k, v in total.items()},
                  "detectors_s": round(sum(s["detectors_s"] for s in stages), 3),
                  "screening_s": round(sum(s["screening_s"] for s in stages), 3)},
    }


def fmt_split(wall, parts, detectors, screening):
    shown = [f"{LABEL[k]} {parts[k]:.1f}s" for k in PARTS if parts[k] >= 0.05]
    gas = parts["gas_model"] + parts["gas_tool"]
    share = f"{100 * gas / wall:.0f}%" if wall else "–"
    return (f"{wall:.1f}s = " + " · ".join(shown)
            + f"\n      GAS's own work: {gas:.1f}s ({share} of the stage); of it the detectors {detectors:.2f}s"
            + f" on tool calls and the result screen {screening:.2f}s on model calls")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", required=True)
    ap.add_argument("--evidence", required=True)
    ap.add_argument("--turns", required=True)
    ap.add_argument("--flow")
    ap.add_argument("--print", type=int, dest="print_n")
    ap.add_argument("--print-total", action="store_true")
    ap.add_argument("--live", action="store_true")
    ap.add_argument("--messages-since", type=float, help="split each message classified since this time (epoch s)")
    o = ap.parse_args()
    if o.live:
        LABEL["demo"] = "the developer, reading and typing"
        EXPLAIN["demo"] = ("Live: the time between turns, while the developer read Claude's answers and typed the next "
                           "prompt, plus the demo script's own checks and the gateway restart.")
    else:
        MESSAGE_LABEL["demo"] = "the demo's own steps, until the next prompt"
    r = report(o.db, o.evidence, o.turns, o.flow, o.messages_since)
    tmp = os.path.join(o.evidence, "stage_report.json.tmp")
    with open(tmp, "w") as f:
        json.dump(r, f)
    os.replace(tmp, os.path.join(o.evidence, "stage_report.json"))
    if o.print_n is not None:
        for s in r["stages"]:
            if s["n"] == o.print_n:
                print(f"    where the time went: {fmt_split(s['wall_s'], s['parts'], s['detectors_s'], s['screening_s'])}")
                missed = [p["unit"] for p in s["path"] if not p["seen"] and p["unit"] in UNIT_EVENTS]
                if missed:
                    print(f"      in the path, with no ledger event in this stage: {', '.join(missed)}")
    if o.print_total:
        t = r["total"]
        print(f"  the whole demo, {t['wall_s']:.1f}s:")
        for k in PARTS:
            v = t["parts"][k]
            print(f"    {LABEL[k]:<38} {v:7.1f}s  {100 * v / t['wall_s'] if t['wall_s'] else 0:4.0f}%")
        gas = t["parts"]["gas_model"] + t["parts"]["gas_tool"]
        print(f"    GAS's own work, both paths:            {gas:7.1f}s  {100 * gas / t['wall_s'] if t['wall_s'] else 0:4.0f}%"
              f"  (detectors {t['detectors_s']:.2f}s, result screen {t['screening_s']:.2f}s)")
        if r.get("messages"):
            print("  each message, from its first model call to its last event:")
            for m in r["messages"]:
                print(fmt_message(m))


if __name__ == "__main__":
    sys.exit(main())
