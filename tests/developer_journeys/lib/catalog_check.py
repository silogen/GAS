#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""catalog_check.py INSTALLED SHIPPED [PUSH_REPO]: is the installed catalog the shipped one?

Compares the rows' label, envelope and approval, so a catalog the installer
pinned to a repository (--publish-repo) still matches the one it came from.
With PUSH_REPO, the Publish row's github egress must name that repository.
INSTALLED may be - for stdin (the installed catalog is root's).
"""
import json
import sys


def rows(path):
    d = json.load(sys.stdin if path == "-" else open(path))
    return d["rows"]


def main(installed, shipped, push_repo=None):
    have, want = rows(installed), rows(shipped)

    def shape(rs):
        return [(r.get("label"), r.get("envelope"), r.get("approval")) for r in rs]
    if shape(have) != shape(want):
        print(f"rows differ: installed {shape(have)}, {shipped} {shape(want)}")
        return 1
    if push_repo:
        publish = [r for r in have if r.get("label") == "Publish"]
        repos = [e.get("repo") for r in publish for e in r.get("egress") or [] if e.get("audience") == "github"]
        if push_repo not in repos:
            print(f"the Publish row pushes to {repos or 'no pinned repository'}, not {push_repo}: install with --publish-repo {push_repo}")
            return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) not in (3, 4):
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
