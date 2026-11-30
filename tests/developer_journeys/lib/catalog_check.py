#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""catalog_check.py INSTALLED SHIPPED WRITE PUSH [PUSH_REPO]: is the installed catalog the shipped one?

Compares the rows' label, envelope and approval, so a catalog the installer
pinned to a repository (--publish-repo) still matches the one it came from.
WRITE and PUSH are ROW:LABEL, the rows the catalog's profile has the prompts
name (catalogs/*.env); each must be the installed catalog's row of that
role_id. With PUSH_REPO, the PUSH row's github egress must name that
repository. INSTALLED may be - for stdin (the installed catalog is root's).
"""
import json
import sys


def rows(path):
    d = json.load(sys.stdin if path == "-" else open(path))
    return d["rows"]


def named(have, spec):
    row, _, label = spec.partition(":")
    found = [r for r in have if str(r.get("role_id")) == row]
    if len(found) != 1 or found[0].get("label") != label:
        print(f"the profile names row {row}, {label}, but the catalog's row {row} is "
              f"{', '.join(str(r.get('label')) for r in found) or 'missing'}")
        return None
    return found[0]


def main(installed, shipped, write, push, push_repo=None):
    have, want = rows(installed), rows(shipped)

    def shape(rs):
        return [(r.get("label"), r.get("envelope"), r.get("approval")) for r in rs]
    if shape(have) != shape(want):
        print(f"rows differ: installed {shape(have)}, {shipped} {shape(want)}")
        return 1
    if named(have, write) is None:
        return 1
    publish = named(have, push)
    if publish is None:
        return 1
    if push_repo:
        repos = [e.get("repo") for e in publish.get("egress") or [] if e.get("audience") == "github"]
        if push_repo not in repos:
            print(f"the {publish.get('label')} row pushes to {repos or 'no pinned repository'}, not {push_repo}: "
                  f"install with --publish-repo {push_repo}")
            return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6):
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
