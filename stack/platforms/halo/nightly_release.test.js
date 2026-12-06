// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { runInNewContext } from "node:vm";
import { parse } from "yaml";

const { jobs, env } = parse(readFileSync(new URL("../../../.github/workflows/release.yml", import.meta.url), "utf8"));

test("nightly retention runs after publishing or on a no-build run, but not after a failed gate", () => {
  const cleanup = Object.values(jobs).find((job) =>
    job.steps?.some((step) => step.run?.includes("gh release delete")),
  );
  assert.deepEqual(cleanup.needs, ["plan", "nightly"], "cleanup must not run inside the publish job");
  assert.match(cleanup.if, /!cancelled\(\)/, "override the implicit success check so a skipped publish does not skip cleanup");
  // This guard is a boolean expression shared by Actions and JavaScript.
  const runs = ({ event = "schedule", ref = "refs/heads/main", plan = "success", nightly = "skipped", published = "", cancelled = false } = {}) =>
    runInNewContext(cleanup.if, {
      github: { event_name: event, ref },
      needs: { plan: { result: plan, outputs: { published } }, nightly: { result: nightly } },
      cancelled: () => cancelled,
    });
  assert.equal(runs({ nightly: "success" }), true, "fresh schedule");
  assert.equal(runs({ published: "true" }), true, "nothing to rebuild, including after a prior cleanup failure");
  assert.equal(runs({ event: "workflow_dispatch", published: "true" }), true);
  assert.equal(runs(), false, "build did not reach publication");
  assert.equal(runs({ nightly: "failure" }), false);
  assert.equal(runs({ plan: "failure", published: "true" }), false);
  assert.equal(runs({ ref: "refs/heads/topic", published: "true" }), false);
  assert.equal(runs({ event: "pull_request", published: "true" }), false);
  assert.equal(runs({ event: "push", nightly: "success" }), false);
  assert.equal(runs({ published: "true", cancelled: true }), false);
});

test("nightly publication creates or reuses only a tag pointing to the built commit", {
  skip: process.platform === "win32" && "Linux release shell",
}, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-nightly-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const sha = "a".repeat(40);
  const version = `nightly-${sha}`;
  const publish = jobs.nightly.steps.find((step) => step.name === "Nightly prerelease").run;
  const stub = `
gh() {
  local api="repos/$GITHUB_REPOSITORY"
  case "$1 $2" in
    "api $api/git/matching-refs/tags/$VERSION")
      [ "$TAG_STATE" != lookup-error ] || return 7
      case "$TAG_STATE" in
        missing|create-error) printf 'refs/tags/%s-unrelated\\n' "$VERSION" ;;
        *) printf 'refs/tags/%s\\n' "$VERSION" ;;
      esac ;;
    "api $api/git/refs")
      [ "$*" = "api $api/git/refs --method POST -f ref=refs/tags/$VERSION -f sha=$GITHUB_SHA" ] || return 8
      echo "create tag" >&2
      [ "$TAG_STATE" != create-error ] || return 9
      TAG_STATE=match ;;
    "api $api/commits/refs%2Ftags%2F$VERSION")
      case "$TAG_STATE" in
        match) echo "$GITHUB_SHA" ;;
        mismatch) echo "$OTHER_SHA" ;;
        *) return 10 ;;
      esac ;;
    "release create") echo "$*" ;;
    *) return 11 ;;
  esac
}
eval "$1"
`;
  const run = (state) => spawnSync("/bin/bash", ["-e", "-o", "pipefail", "-c", stub, "bash", publish], {
    encoding: "utf8",
    env: { PATH: "/usr/bin:/bin", RUNNER_TEMP: dir, GITHUB_REPOSITORY: "silogen/GAS", GITHUB_SHA: sha, VERSION: version,
      TAG_STATE: state, OTHER_SHA: "b".repeat(40) },
  });
  const matching = run("match");
  assert.equal(matching.status, 0, matching.stderr);
  assert.doesNotMatch(matching.stderr, /create tag/);
  assert.match(matching.stdout, /release create .* --verify-tag /);
  const missing = run("missing");
  assert.equal(missing.status, 0, missing.stderr);
  assert.match(missing.stderr, /create tag/);
  assert.match(missing.stdout, /release create .* --verify-tag /);
  assert.ok(missing.stdout.includes(` --target ${sha} `), "the release request still pins a tag recreated during publication");

  const mismatched = run("mismatch");
  assert.notEqual(mismatched.status, 0, "a different commit must prevent publication");
  assert.match(mismatched.stderr, /points to/);
  assert.doesNotMatch(mismatched.stdout, /release create/);
  for (const state of ["lookup-error", "create-error"]) {
    const failed = run(state);
    assert.notEqual(failed.status, 0, state);
    assert.doesNotMatch(failed.stdout, /release create/, state);
  }
});

test("nightly release lookups distinguish confirmed absence from API failure", {
  skip: process.platform === "win32" && "Linux release shell",
}, (t) => {
  const dir = mkdtempSync(join(tmpdir(), "gas-nightly-lookup-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const output = join(dir, "output");
  const sha = "a".repeat(40);
  const plan = jobs.plan.steps.find((step) => step.id === "nightly").run;
  const publishGate = jobs.nightly.steps.find((step) => step.name === "The commit is on main and has no nightly yet").run;
  const stub = `
git() { [ "$*" = "merge-base --is-ancestor $GITHUB_SHA origin/main" ]; }
gh() {
  case "$1 $2" in
    "api repos/silogen/GAS/commits/main") echo "$GITHUB_SHA" ;;
    "release view") echo 'release not found' >&2; return 1 ;;
    "api graphql")
      [ "$RELEASE" != api-error ] || { echo "lookup failed" >&2; return 1; }
      [ "$4" = "query=$NIGHTLY_RELEASE_QUERY" ] &&
        [ "$6" = owner=silogen ] && [ "$8" = name=GAS ] && [ "\${10}" = "tag=$VERSION" ] || return 12
      while [ "$1" != --jq ]; do shift; done
      jq -r "$2" <<<"$RELEASE" ;;
    *) return 11 ;;
  esac
}
eval "$1"
`;
  const run = (script, release, findRepo = true) => spawnSync("/bin/bash", ["-e", "-o", "pipefail", "-c", stub, "bash", script], {
    encoding: "utf8",
    env: { PATH: "/usr/bin:/bin", RUNNER_TEMP: dir, GITHUB_REPOSITORY: "silogen/GAS", GITHUB_SHA: sha, GITHUB_REF: "refs/heads/main",
      VERSION: `nightly-${sha}`, GITHUB_OUTPUT: output,
      NIGHTLY_RELEASE_QUERY: env.NIGHTLY_RELEASE_QUERY,
      RELEASE: release === "api-error" ? release : JSON.stringify({ data: { repository: findRepo ? { release } : null } }) },
  });
  for (const script of [plan, publishGate]) {
    assert.equal(run(script, null).status, 0, "confirmed absence allows the build or publish");
    const failed = run(script, "api-error");
    assert.notEqual(failed.status, 0, "a failed lookup must not allow publication");
    assert.match(failed.stderr, /lookup failed/);
    assert.notEqual(run(script, null, false).status, 0, "a missing repository is not a missing release");
    assert.notEqual(run(script, { isDraft: true, isPrerelease: true }).status, 0, "a draft is not reusable");
  }
  const published = { isDraft: false, isPrerelease: true };
  const found = run(plan, published);
  assert.equal(found.status, 0, found.stderr);
  assert.equal(readFileSync(output, "utf8"), "published=true\n");
  assert.notEqual(run(publishGate, published).status, 0, "never replace an existing nightly");
});
