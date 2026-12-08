# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

"""Compute combined coverage from captured line and branch counts."""

import argparse
import json
from fractions import Fraction
from pathlib import Path


def ratio(counts):
    covered = total = 0
    for metric in ("lines", "branches"):
        hit, found = counts[metric]
        if type(hit) is not int or type(found) is not int or not 0 <= hit <= found:
            raise ValueError(f"{metric}: expected integer counts with 0 <= covered <= total")
        covered += hit
        total += found
    if not total:
        raise ValueError("coverage requires at least one executable line or branch outcome")
    return Fraction(covered, total)


def summary(data):
    baseline = data["baseline"]
    remeasured = data.get("remeasured", {})
    if not baseline:
        raise ValueError("baseline has no coverage areas")
    if unknown := remeasured.keys() - baseline.keys():
        raise ValueError(f"remeasured areas absent from baseline: {', '.join(sorted(unknown))}")
    return [
        (name, ratio(counts), ratio(remeasured[name]) if name in remeasured else None)
        for name, counts in sorted(baseline.items())
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("counts", type=Path, nargs="?", default=Path(__file__).with_name("baseline.json"))
    args = parser.parse_args()
    try:
        data = json.loads(args.counts.read_text(encoding="utf-8"))
        rows = summary(data)
        commit = data["baseline_commit"]
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(2, f"{args.counts}: {error}\n")

    width = max(len(name) for name, _, _ in rows)
    print(f"Coverage at {commit}")
    print(f"{'Area':<{width}}  {'Baseline':>9}  {'Remeasured':>10}")
    for name, before, after in rows:
        latest = f"{float(after):.1%}" if after is not None else "—"
        print(f"{name:<{width}}  {float(before):>9.1%}  {latest:>10}")

    minimum = min((after if after is not None else before, name) for name, before, after in rows)
    print(f"\nLowest recorded score: {minimum[1]} ({float(minimum[0]):.1%})")


if __name__ == "__main__":
    main()
