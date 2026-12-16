#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""ledger.py: read a GAS audit.db.

  ledger.py [--since EPOCH] AUDIT_DB [EVENT_PREFIX ...]   one line per event: id, time, event, flattened data
  ledger.py [--since EPOCH] --counts AUDIT_DB             approvals pending/decided/carried, stale, write-capable calls, classes
  ledger.py --pushes AUDIT_DB                             publish grants: repo, ref, approval, named approver
  ledger.py [--since EPOCH] --summary AUDIT_DB            one KEY=VALUE per line, for the journeys' checks

--since keeps the events at or after EPOCH (seconds). Opens the database read-only; on a desk whose
gateway is writing, that reads a consistent snapshot. Prints no payload bodies.
"""
import json
import sqlite3
import sys
import time
from collections import Counter
from urllib.parse import urlsplit

# Envelope fields every event carries; left out of the one-line view.
NOISE = {"event", "time", "event_id", "schema_version", "ingest_source", "trace_id", "span_id", "parent_span_id", "resource", "scope"}


def flat(d, pre=""):
    out = []
    if isinstance(d, dict):
        for k, v in d.items():
            out += flat(v, f"{pre}{k}.")
    elif isinstance(d, list):
        out.append(f"{pre[:-1]}={json.dumps(d)[:200]}")
    else:
        out.append(f"{pre[:-1]}={d}")
    return out


def rows(db, prefixes, since=0.0):
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    for i, t, ev, data in c.execute("select id, time, event, data from events where time >= ? order by id", (since,)):
        if prefixes and not any(ev.startswith(p) for p in prefixes):
            continue
        try:
            d = json.loads(data or "{}")
        except ValueError:
            d = {"raw": data}
        yield i, t, ev, d


def get(d, path):
    for k in path.split("."):
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def num(v):
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0


def counted(c):
    return ",".join(f"{k}:{n}" for k, n in sorted(c.items()))


def receipt_status(raw):
    try:
        r = json.loads(raw) if raw else None
    except ValueError:
        return None
    return r.get("status") if isinstance(r, dict) else None


def summary(db, since):
    """What the journeys check, from the events of one run."""
    turns, approvals, reasons = [], Counter(), Counter()
    tiers, models, decisions, fetch = Counter(), Counter(), Counter(), Counter()
    blocks, mismatches, fetch_hosts = Counter(), Counter(), Counter()
    prs, pr_approvers, pr_urls, pr_commits, pr_branches = Counter(), Counter(), [], [], []
    staging_refused = Counter()
    n = Counter()
    for _, _, ev, d in rows(db, [], since):
        if ev == "llm.turn_classified":
            turns.append(f"{d.get('envelope')}/{d.get('category')}/{d.get('approval')}")
        elif ev.startswith("axis.approval."):
            approvals[ev.rsplit(".", 1)[1]] += 1
        elif ev == "axis.project_in":
            n["project_in"] += 1
        elif ev == "axis.project_out":
            n["project_out"] += 1
        elif ev == "axis.project_landed":
            n["landed.written"] += num(d.get("written"))
            n["landed.kept"] += num(d.get("kept"))
            n["landed.removed"] += num(d.get("removed"))
            for k, v in (d.get("reasons") or {}).items():
                reasons[k] += num(v)
        elif ev == "axis.toolcall":
            n["toolcalls"] += 1
            if d.get("decision") not in (None, "allow"):
                n["toolcalls.refused"] += 1
            if d.get("block_reason"):
                blocks[d["block_reason"]] += 1
            if d.get("publish_mismatch"):
                mismatches[d["publish_mismatch"]] += 1
        elif ev == "llm.request":
            r = d.get("routing") or {}
            tier = r.get("tier") or get(d, "upstream.tier") or d.get("tier")
            if tier:
                tiers[tier] += 1
            if r.get("selected_model"):
                models[r["selected_model"]] += 1
            if r.get("decision"):
                decisions[r["decision"]] += 1
            n["requests"] += 1
        elif ev == "axis.fetch":
            decision = get(d, "fetch.decision") or "unknown"
            fetch[decision] += 1
            host = urlsplit(str(get(d, "fetch.url_redacted") or "")).hostname or "unknown"
            fetch_hosts[f"{host}/{decision}{'/tainted' if get(d, 'fetch.tainted') else ''}"] += 1
        elif ev == "axis.pull_request":
            decision = get(d, "pull_request.decision") or "unknown"
            prs[f"{decision}/{get(d, 'pull_request.reason')}" if decision != "opened" else decision] += 1
            if decision == "opened":
                pr_approvers[get(d, "pull_request.approval.approver") or "none"] += 1
                pr_urls.append(str(get(d, "pull_request.url") or ""))
                pr_commits.append(str(get(d, "pull_request.head_sha") or ""))
                pr_branches.append(f"{get(d, 'pull_request.head')}->{get(d, 'pull_request.base')}")
        elif ev == "axis.taint":
            n["taint"] += 1
        elif ev == "axis.staging.commit":
            n["staging.commits"] += 1
        elif ev == "axis.staging.release":
            if d.get("outcome") == "released":
                n["staging.released"] += 1
                if d.get("approval_id"):
                    n["staging.released_approved"] += 1
        elif ev == "axis.staging.release_held":
            n["staging.held"] += 1
        elif ev == "axis.staging.release_refused":
            staging_refused[str(d.get("reason"))] += 1
    out = {"turns": len(turns)}
    for i, t in enumerate(turns):
        out[f"turn.{i}"] = t
    for k in ("pending", "decided", "carried", "recorded", "used"):
        out[f"approval.{k}"] = approvals.get(k, 0)
    for k in ("project_in", "project_out", "landed.written", "landed.kept", "landed.removed",
              "toolcalls", "toolcalls.refused", "requests", "taint",
              "staging.commits", "staging.released", "staging.released_approved", "staging.held"):
        out[k] = n.get(k, 0)
    out["staging.refused"] = counted(staging_refused)
    out["landed.reasons"] = counted(reasons)
    out["route.tiers"] = counted(tiers)
    out["route.models"] = counted(models)
    out["route.decisions"] = counted(decisions)
    out["fetch"] = counted(fetch)
    out["fetch.hosts"] = counted(fetch_hosts)
    out["block_reasons"] = counted(blocks)
    out["publish_mismatch"] = counted(mismatches)
    out["pull_requests"] = counted(prs)
    out["pull_requests.opened"] = prs.get("opened", 0)
    out["pull_requests.approvers"] = counted(pr_approvers)
    out["pull_requests.urls"] = ",".join(u for u in pr_urls if u)
    out["pull_requests.commits"] = ",".join(c for c in pr_commits if c)
    out["pull_requests.branches"] = ",".join(pr_branches)
    out.update(publish(db, since))
    for k, v in out.items():
        print(f"{k}={v}")


def publish(db, since):
    """Pushes granted and consumed, who released them, and exports, from the publish tables."""
    c = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    tables = {r[0] for r in c.execute("select name from sqlite_master where type='table'")}
    out = {"pushes.granted": 0, "pushes.consumed": 0, "pushes.applied": 0, "pushes.approvers": "",
           "pushes.commits": "", "pushes.refs": "", "exports": 0, "exports.leases": 0}
    if "publish_grants" in tables:
        g = c.execute("select named_approver, consumed_at, commit_sha, apply_receipt, ref from publish_grants"
                      " where created_at >= ? order by created_at", (since,)).fetchall()
        # A stale or rejected push spends its grant too; only an applied one landed.
        applied = [(sha, ref) for _, used, sha, r, ref in g if used and receipt_status(r) == "applied"]
        out["pushes.granted"] = len(g)
        out["pushes.consumed"] = sum(1 for _, used, _, _, _ in g if used)
        out["pushes.applied"] = len(applied)
        out["pushes.approvers"] = counted(Counter(a or "none" for a, _, _, _, _ in g))
        out["pushes.commits"] = ",".join(sha for sha, _ in applied if sha)
        out["pushes.refs"] = ",".join(str(ref) for _, ref in applied)
    if "publish_exports" in tables:
        e = c.execute("select lease_id from publish_exports where created_at >= ?", (since,)).fetchall()
        out["exports"] = len(e)
        out["exports.leases"] = len({lease for (lease,) in e})
    return out


def main(argv):
    since = 0.0
    if argv[:1] == ["--since"]:
        since, argv = float(argv[1]), argv[2:]
    if argv and argv[0] == "--summary":
        summary(argv[1], since)
        return
    if argv and argv[0] == "--counts":
        n = {"pending": 0, "decided": 0, "carried": 0, "stale": 0, "write_capable_calls": 0}
        classes = []
        for _, _, ev, d in rows(argv[1], [], since):
            f = " ".join(flat(d))
            if ev == "axis.approval.pending":
                n["pending"] += 1
            elif ev == "axis.approval.decided":
                n["decided"] += 1
            elif ev == "axis.approval.carried":
                n["carried"] += 1
            if "outcome=stale" in f:
                n["stale"] += 1
            if ev == "axis.toolcall" and "envelope=WriteCapable" in f:
                n["write_capable_calls"] += 1
            if ev == "llm.turn_classified":
                classes.append(f"{d.get('envelope')}/{d.get('category')}")
        print(" ".join(f"{k}={v}" for k, v in n.items()), "classified=[" + ",".join(classes) + "]")
        return
    if argv and argv[0] == "--pushes":
        c = sqlite3.connect(f"file:{argv[1]}?mode=ro", uri=True)
        cols = [r[1] for r in c.execute("pragma table_info(publish_grants)")]
        want = [x for x in ("repo", "ref", "approval", "named_approver") if x in cols]
        for r in c.execute(f"select {', '.join(want)} from publish_grants"):
            print(" ".join(f"{k}={v}" for k, v in zip(want, r)))
        return
    db, prefixes = argv[0], argv[1:]
    for i, t, ev, d in rows(db, prefixes, since):
        ts = time.strftime("%H:%M:%S", time.gmtime(t or 0)) + f".{int(((t or 0) % 1) * 10)}"
        d = {k: v for k, v in d.items() if k not in NOISE} if isinstance(d, dict) else d
        print(i, ts, ev, " ".join(flat(d)))


if __name__ == "__main__":
    if not sys.argv[1:]:
        sys.exit(__doc__)
    main(sys.argv[1:])
