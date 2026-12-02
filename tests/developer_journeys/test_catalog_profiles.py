# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
"""Each catalog profile (catalogs/*.env) fits the shipped catalog it names."""
import json
import pathlib
import shutil
import sys

import pytest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "lib"))
import catalog_check  # noqa: E402

CATALOGS = HERE.parent.parent / "stack" / "catalog"
PROFILES = sorted((HERE / "catalogs").glob("*.env"))


@pytest.mark.parametrize("profile", PROFILES, ids=lambda p: p.name)
def test_profile_fits_its_shipped_catalog(profile):
    assert catalog_check.profile_problems(profile, CATALOGS) == []


def changed(tmp_path, profile_name, edit):
    """The profile and a copy of its catalog with EDIT applied to its rows."""
    profile = HERE / "catalogs" / profile_name
    shipped = catalog_check.read_profile(profile)["CATALOG_SHIPPED"]
    d = json.loads((CATALOGS / shipped).read_text())
    rows = {r["label"]: r for r in d["rows"]}
    edit(rows)
    (tmp_path / shipped).write_text(json.dumps(d))
    return catalog_check.profile_problems(profile, tmp_path)


def test_a_write_row_that_starts_to_wait_fails(tmp_path):
    def edit(rows):
        rows["Development"]["approval"] = "require_approval"
    assert any("CATALOG_CODE_CHANGE_WAITS" in p for p in changed(tmp_path, "interactive.env", edit))


def test_a_write_row_that_stops_waiting_fails(tmp_path):
    def edit(rows):
        rows["Remediation"]["approval"] = "allow"
    assert any("CATALOG_CODE_CHANGE_WAITS" in p for p in changed(tmp_path, "production.env", edit))


@pytest.mark.parametrize("profile_name,row", [("interactive.env", "Development"), ("production.env", "Remediation")])
def test_a_write_row_that_cannot_export_fails(tmp_path, profile_name, row):
    def edit(rows):
        rows[row]["envelope"] = "ReadOnly"
    assert any("exports only from" in p for p in changed(tmp_path, profile_name, edit))


def test_a_write_row_with_github_egress_fails(tmp_path):
    def edit(rows):
        rows["Development"]["egress"] = [dict(rows["Publish"]["egress"][0])]
    assert any("does not export" in p for p in changed(tmp_path, "interactive.env", edit))


@pytest.mark.parametrize("profile_name", ["interactive.env", "production.env"])
def test_a_push_row_that_is_not_write_capable_fails(tmp_path, profile_name):
    def edit(rows):
        rows["Publish"]["envelope"] = "ExecuteLocal"
    assert any("need WriteCapable" in p for p in changed(tmp_path, profile_name, edit))


def test_a_push_that_stops_waiting_fails(tmp_path):
    def edit(rows):
        rows["Publish"]["approval"] = "allow"
    assert any("a push waits" in p for p in changed(tmp_path, "interactive.env", edit))


def test_a_push_row_without_pull_requests_fails(tmp_path):
    def edit(rows):
        rows["Publish"]["egress"][0]["scopes"] = ["repo.push"]
    assert any("CATALOG_PULL_REQUESTS" in p for p in changed(tmp_path, "interactive.env", edit))


def test_pull_requests_with_no_refs_pattern_fail(tmp_path):
    def edit(rows):
        rows["Publish"]["egress"][0].pop("refs")
    assert any("CATALOG_PULL_REQUESTS" in p for p in changed(tmp_path, "interactive.env", edit))


def test_a_push_row_that_starts_pull_requests_fails(tmp_path):
    def edit(rows):
        rows["Publish"]["egress"][0].update(scopes=["repo.push", "repo.pull_request"], refs="agent/*")
    assert any("CATALOG_PULL_REQUESTS" in p for p in changed(tmp_path, "production.env", edit))


@pytest.mark.parametrize("profile_name", ["interactive.env", "production.env"])
def test_a_push_row_without_github_egress_fails(tmp_path, profile_name):
    def edit(rows):
        rows["Publish"]["egress"] = [e for e in rows["Publish"]["egress"] if e.get("audience") != "github"]
    assert any("cannot push" in p for p in changed(tmp_path, profile_name, edit))


def test_a_push_row_without_the_push_scope_fails(tmp_path):
    def edit(rows):
        rows["Publish"]["egress"][0]["scopes"] = ["repo.pull_request"]
    assert any("cannot push" in p for p in changed(tmp_path, "interactive.env", edit))


@pytest.mark.parametrize("refs", ["agent/review/*", "agent/e2e/*"])
def test_a_refs_pattern_without_j10s_branch_fails(tmp_path, refs):
    def edit(rows):
        rows["Publish"]["egress"][0]["refs"] = refs
    assert any("J10's branch" in p for p in changed(tmp_path, "interactive.env", edit))


def test_j10_pushes_the_branch_the_check_tests():
    j10 = (HERE / "journeys" / "J10-push.sh").read_text()
    assert f'local branch="{catalog_check.PR_BRANCH_PREFIX}$E2E_SUITE-$E2E_RUN"' in j10


@pytest.mark.parametrize("where", ["Publish", "Research"])
def test_a_second_github_item_fails(tmp_path, where):
    def edit(rows):
        rows[where]["egress"].insert(0, {"audience": "github"})
    assert any("exactly one" in p for p in changed(tmp_path, "interactive.env", edit))


@pytest.mark.parametrize("profile_name,value", [("interactive.env", "repo.push,repo.pull_request"),
                                                ("production.env", "repo.push")])
def test_scopes_that_are_not_a_list_fail(tmp_path, profile_name, value):
    def edit(rows):
        next(e for e in rows["Publish"]["egress"] if e.get("audience") == "github")["scopes"] = value
    assert any("cannot push" in p for p in changed(tmp_path, profile_name, edit))


def test_a_key_run_sh_refuses_fails(tmp_path):
    profile = tmp_path / "p.env"
    profile.write_text((HERE / "catalogs" / "interactive.env").read_text() + "CATALOG_PULL_REQUEST=yes\n")
    assert any("CATALOG_PULL_REQUEST is not a profile key" in p for p in catalog_check.profile_problems(profile, CATALOGS))


def test_the_profile_keys_are_run_shs():
    run_sh = (HERE / "run.sh").read_text()
    line = next(x for x in run_sh.splitlines() if x.startswith("profile_keys="))
    assert line.split("=", 1)[1].strip('" ').split() == list(catalog_check.PROFILE_KEYS)


def test_a_renamed_row_fails(tmp_path):
    def edit(rows):
        rows["Publish"]["label"] = "Release"
    assert any("CATALOG_PUSH_ROW" in p for p in changed(tmp_path, "interactive.env", edit))


def test_a_missing_catalog_fails(tmp_path):
    shutil.copy(HERE / "catalogs" / "interactive.env", tmp_path / "p.env")
    assert any("cannot read" in p for p in catalog_check.profile_problems(tmp_path / "p.env", tmp_path))
