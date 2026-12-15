#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""report.py RESULTS_DIR KNOWN_FAILURES: results.md and results.json from checks.tsv.

A check's result over its runs: pass when every run passed; known when a run
failed and known-failures.yaml lists the check for this environment; fail
otherwise. Exits 1 when a check failed, else 0.
"""
import json
import sys
from collections import OrderedDict
from pathlib import Path

COLS = ["run", "journey", "cell", "n", "check", "status", "text", "finding", "evidence"]


def known_failures(path):
    """The entries of known-failures.yaml: a list of flat maps, environments a list."""
    entries, cur = [], None
    for raw in Path(path).read_text().splitlines():
        line = raw.split(" #", 1)[0].rstrip() if not raw.lstrip().startswith("#") else ""
        if not line.strip():
            continue
        if line.startswith("- "):
            cur = {}
            entries.append(cur)
            line = line[2:]
        elif cur is None or not line.startswith("  "):
            sys.exit(f"{path}: cannot read: {raw}")
        key, _, val = line.strip().partition(":")
        val = val.strip()
        if val.startswith("[") and val.endswith("]"):
            val = [v.strip() for v in val[1:-1].split(",") if v.strip()]
        cur[key] = val.strip('"') if isinstance(val, str) else val
    for e in entries:
        missing = {"check", "finding", "environments"} - e.keys()
        if missing:
            sys.exit(f"{path}: entry {e} lacks {', '.join(sorted(missing))}")
    return entries


def main(results, known_path):
    results = Path(results)
    build = dict(line.split("=", 1) for line in (results / "build.txt").read_text().splitlines() if "=" in line)
    env = build.get("environment", "")
    known = [e for e in known_failures(known_path) if "all" in e["environments"] or env in e["environments"]]

    def known_for(check, cell):
        return next((e for e in known if e["check"] == check and cell in e.get("cells", [cell])), None)

    rows = [dict(zip(COLS, line.split("\t"))) for line in (results / "checks.tsv").read_text().splitlines() if line]
    checks, notes, not_run, blocked = OrderedDict(), [], [], []
    for r in rows:
        if r["status"] == "note":
            notes.append(r)
        elif r["status"] == "not-run":
            not_run.append(r)
        elif r["status"] == "blocked":
            blocked.append(r)
        else:
            c = checks.setdefault((r["journey"], r["cell"], r["check"]), {"pass": 0, "fail": 0, "text": r["text"], "runs": []})
            c[r["status"]] = c.get(r["status"], 0) + 1
            c["runs"].append(r["run"])

    out, failed = [], False
    for (journey, cell, check), c in checks.items():
        total = c["pass"] + c["fail"]
        k = known_for(check, cell)
        if c["fail"] == 0:
            result = "pass" if not k else "pass: known failure did not show, is it fixed?"
        elif k:
            result = "known"
        else:
            result, failed = "FAIL", True
        out.append({"journey": journey, "cell": cell, "check": check, "text": c["text"],
                    "passed": f"{c['pass']}/{total}", "result": result,
                    "finding": (k or {}).get("finding", ""), "issue": (k or {}).get("issue", ""), "runs": c["runs"]})

    md = [f"# GAS developer journeys on {env}", "", "| | |", "|---|---|"]
    for key, label in [("package", "Package"), ("toolkit", "Toolkit"), ("skill", "Skill"), ("platform", "Desk"),
                       ("harness", "Harness"), ("catalog", "Catalog"), ("route", "Model route"), ("host", "Host"),
                       ("runs", "Runs per cell"), ("started", "Started (UTC)"), ("github_clock", "Clock")]:
        if key in build:
            md.append(f"| {label} | {build[key]} |")
    md += ["", "## Checks", "", "| Journey | Cell | Check | What the docs promise | Passed | Result | Finding |",
           "|---|---|---|---|---|---|---|"]
    for o in out:
        finding = o["finding"] + (f" ({o['issue']})" if o["issue"] else "")
        md.append(f"| {o['journey']} | {o['cell']} | `{o['check']}` | {o['text']} | {o['passed']} | {o['result']} | {finding} |")
    if notes:
        md += ["", "## For a person to judge", "",
               "Each line is something a check cannot decide. Open the evidence and say whether the finding reproduces.", ""]
        for n in notes:
            label = f"**{n['finding']}** " if n["finding"] else ""
            md.append(f"- {label}`{n['run']}`: {n['text']} (`{n['evidence']}`)")
    if blocked:
        md += ["", "## Could not complete", ""] + [f"- `{b['run']}`: {b['text']}" for b in blocked]
    if not_run:
        md += ["", "## Not run on this desk", ""] + [f"- {r['journey']}: {r['text'].strip()}" for r in not_run]
    (results / "results.md").write_text("\n".join(md) + "\n")
    (results / "results.json").write_text(json.dumps(
        {"build": build, "checks": out, "notes": notes, "blocked": blocked, "not_run": not_run}, indent=2) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
