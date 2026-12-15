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

catalog_check.py --profile PROFILE CATALOG_DIR: does a profile (catalogs/*.env)
fit the shipped catalog it names, with no desk? It has only the keys run.sh
reads; the catalog has one github egress item, which --publish-repo pins; its
rows exist under their labels; its write row can export a file (ExecuteLocal or WriteCapable, no
github egress) and CATALOG_CODE_CHANGE_WAITS says whether it waits for an
approver; its push row is WriteCapable, waits for one and its github egress
pushes (scopes as a list, as the gateway reads them);
CATALOG_PULL_REQUESTS says whether that egress opens pull requests from
branches under a refs pattern, and with yes the pattern holds J10's branch.
A catalog change that breaks what a profile says fails here, in its own pull
request, and the change or the profile (and the docs it follows) is fixed.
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


# The envelopes the gateway exports a file from (stack/shared/publish.js, canExportFromLease).
EXPORT_ENVELOPES = {"ExecuteLocal", "WriteCapable"}

# J10's pull-request cell pushes agent/e2e-<suite>-<run> (journeys/J10-push.sh).
PR_BRANCH_PREFIX = "agent/e2e-"
PR_BRANCH = f"{PR_BRANCH_PREFIX}20261201T000000Z-J10-pull-request-1"


def refs_allow(pattern, ref):
    """Whether a refs pattern (agent/*, agent/fixes/*) holds ref, as the gateway reads it."""
    if not isinstance(pattern, str) or not pattern.startswith("agent/") or not pattern.endswith("/*"):
        return False
    prefix = pattern[:-1]
    return ref.startswith(prefix) and len(ref) > len(prefix)


# The keys run.sh reads from a profile (its profile_keys); it refuses any other.
PROFILE_KEYS = ("CATALOG_SHIPPED", "CATALOG_CODE_CHANGE_WAITS", "CATALOG_WRITE_ROW", "CATALOG_WRITE_LABEL",
                "CATALOG_PUSH_ROW", "CATALOG_PUSH_LABEL", "CATALOG_PULL_REQUESTS")


def scopes(item):
    """An egress item's scopes as the gateway loads them: anything but a list is none."""
    s = item.get("scopes")
    return [str(x) for x in s] if isinstance(s, list) else []


def read_profile(path):
    """KEY=VALUE lines, as run.sh reads them: comments and blank lines skipped."""
    out = {}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\r\n")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition("=")
        if not sep:
            raise ValueError(f"{path}: not a KEY=VALUE line: {line}")
        out[key] = value
    return out


def profile_problems(profile, catalog_dir):
    """What in a profile does not fit the shipped catalog it names, or []."""
    p = read_profile(profile)
    problems = [f"{k} is not a profile key: run.sh refuses it" for k in p if k not in PROFILE_KEYS]
    path = f"{catalog_dir}/{p.get('CATALOG_SHIPPED', '')}"
    try:
        have = rows(path)
    except (OSError, ValueError, KeyError) as e:
        return problems + [f"CATALOG_SHIPPED: cannot read {path}: {e}"]
    # --publish-repo pins the catalog's one github item (stack/shared/catalog.js, pinGithubDest).
    items = sum(1 for r in have for e in r.get("egress") or [] if isinstance(e, dict) and e.get("audience") == "github")
    if items != 1:
        problems.append(f"{path} has {items} github egress items: --publish-repo pins a catalog with exactly one")
    found = {}
    for key in ("WRITE", "PUSH"):
        spec = f"{p.get(f'CATALOG_{key}_ROW', '')}:{p.get(f'CATALOG_{key}_LABEL', '')}"
        row, _, label = spec.partition(":")
        match = [r for r in have if str(r.get("role_id")) == row]
        if len(match) != 1 or match[0].get("label") != label:
            problems.append(f"CATALOG_{key}_ROW and _LABEL name row {spec}, which {path} does not have")
        else:
            found[key] = match[0]
    if "WRITE" in found:
        write = found["WRITE"]
        waits = "yes" if write.get("approval") == "require_approval" else "no"
        if p.get("CATALOG_CODE_CHANGE_WAITS") != waits:
            problems.append(f"CATALOG_CODE_CHANGE_WAITS={p.get('CATALOG_CODE_CHANGE_WAITS')}, but the "
                            f"{write.get('label')} row's approval is {write.get('approval')}")
        if write.get("envelope") not in EXPORT_ENVELOPES:
            problems.append(f"the {write.get('label')} row's envelope is {write.get('envelope')}: "
                            f"a file exports only from {' or '.join(sorted(EXPORT_ENVELOPES))}")
        if any(isinstance(e, dict) and e.get("audience") == "github" for e in write.get("egress") or []):
            problems.append(f"the {write.get('label')} row has github egress: a file does not export from a row that pushes")
    if "PUSH" in found:
        push = found["PUSH"]
        if push.get("envelope") != "WriteCapable":
            problems.append(f"the {push.get('label')} row's envelope is {push.get('envelope')}: "
                            "a push and a pull request need WriteCapable")
        if push.get("approval") != "require_approval":
            problems.append(f"the {push.get('label')} row's approval is {push.get('approval')}: a push waits for an approver")
        github = [e for e in push.get("egress") or [] if isinstance(e, dict) and e.get("audience") == "github"]
        if not any("repo.push" in scopes(e) for e in github):
            problems.append(f"the {push.get('label')} row's github egress has no repo.push scope: it cannot push")
        prs = [e for e in github if "repo.pull_request" in scopes(e) and e.get("refs")]
        opens = "yes" if prs else "no"
        if p.get("CATALOG_PULL_REQUESTS") != opens:
            problems.append(f"CATALOG_PULL_REQUESTS={p.get('CATALOG_PULL_REQUESTS')}, but the {push.get('label')} "
                            f"row's github egress {'opens' if opens == 'yes' else 'opens no'} pull requests")
        elif opens == "yes" and not any("repo.push" in scopes(e) and refs_allow(e["refs"], PR_BRANCH) for e in prs):
            problems.append(f"the {push.get('label')} row's refs ({', '.join(str(e['refs']) for e in prs)}) do not "
                            f"hold J10's branch {PR_BRANCH_PREFIX}…, so its push and pull request would be refused")
    return problems


if __name__ == "__main__":
    if sys.argv[1:2] == ["--profile"] and len(sys.argv) == 4:
        found = profile_problems(sys.argv[2], sys.argv[3])
        for problem in found:
            print(f"{sys.argv[2]}: {problem}")
        sys.exit(1 if found else 0)
    if len(sys.argv) not in (5, 6):
        sys.exit(__doc__)
    sys.exit(main(*sys.argv[1:]))
