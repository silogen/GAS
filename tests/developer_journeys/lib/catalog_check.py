#!/usr/bin/env python3
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""catalog_check.py INSTALLED SHIPPED WRITE PUSH [PUSH_REPO]: is the installed catalog the shipped one?

Compares the rows' label, envelope, approval, approver and egress, leaving out
the fields the installer adds when it pins a repository (--publish-repo), so a
pinned catalog still matches the one it came from.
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


# What --publish-repo, --publish-repository-id and --publish-ref write into the github item.
PINNED = {"repo", "remote", "ref", "repository_id"}


def shape(r):
    # The installer writes the catalog as GAS loads it, which adds empty lists ("scopes": []).
    egress = [{k: v for k, v in e.items() if k not in PINNED and v != []} if isinstance(e, dict) else e
              for e in r.get("egress") or []]
    return {"label": r.get("label"), "envelope": r.get("envelope"), "approval": r.get("approval"),
            "approver": r.get("approver"), "egress": egress}


def main(installed, shipped, write, push, push_repo=None):
    have, want = rows(installed), rows(shipped)
    if len(have) != len(want):
        print(f"the installed catalog has {len(have)} rows, {shipped} {len(want)}")
        return 1
    differ = [(h, w) for h, w in zip(map(shape, have), map(shape, want)) if h != w]
    for h, w in differ:
        print(f"row {w['label']} differs: installed {json.dumps(h)}, {shipped} {json.dumps(w)}")
    if differ:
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
