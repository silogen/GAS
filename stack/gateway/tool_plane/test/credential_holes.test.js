// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Holes this suite must stay closed:
// - Jev sees egress / github
// - Remediation (local write) carries a remote audience
// - consult veto still hands out github
// - guest lease_id string is enough to unwrap
// - frontier audience on a Publish lease
// - require_approval still unwraps
// - cred_ref is the PAT
// - an egress claim opens AXIS net

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parse as parseYaml } from "yaml";

import { proposerView } from "../../../shared/catalog.js";
import { classifyTurnEnvelope, decideBroker } from "../../../shared/catalog_admit.js";
import { LEASE_STATE } from "../../../shared/lease_authority.js";
import { EgressDerivation } from "../../../shared/egress_mint.js";
import { selectPolicyForLease } from "../../../shared/envelope_policy.js";

const catalog = {
  rows: [
    {
      label: "Investigation",
      role_id: 0,
      description: "Read logs.",
      envelope: "ReadOnly",
      authority_boundary: true,
      project: "local",
      approval: "allow",
      egress: [],
    },
    {
      label: "Remediation",
      role_id: 1,
      description: "Apply a production fix.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [],
    },
    {
      label: "Publish",
      role_id: 2,
      description: "Push to a remote.",
      envelope: "WriteCapable",
      authority_boundary: true,
      project: "local",
      approval: "require_approval",
      egress: [{ audience: "github", scopes: ["repo.push"] }],
    },
  ],
};

function jev(questions) {
  return { live: true, threshold: 0.7, questions };
}

test("hole closed: Jev proposer view has no envelope, egress, or github", () => {
  const blob = JSON.stringify(proposerView(catalog));
  assert.equal(blob.includes("egress"), false);
  assert.equal(blob.includes("github"), false);
  assert.equal(blob.includes("WriteCapable"), false);
  assert.equal(blob.includes("repo.push"), false);
});

test("hole closed: Publish keeps github; Remediation and veto stay []", () => {
  const pub = classifyTurnEnvelope(
    decideBroker({ catalog, jev: jev({ Publish: { noul: 0.95 } }) }),
  );
  assert.equal(pub.envelope, "WriteCapable");
  assert.equal(pub.approval, "require_approval");
  assert.deepEqual(pub.egress, [{ audience: "github", scopes: ["repo.push"] }]);

  const rem = classifyTurnEnvelope(
    decideBroker({ catalog, jev: jev({ Remediation: { noul: 0.95 } }) }),
  );
  assert.equal(rem.envelope, "WriteCapable");
  assert.deepEqual(rem.egress, []);

  const veto = classifyTurnEnvelope({
    outcome: "refuse_all",
    reason: "consult_veto",
    decisions: [
      {
        label: "Publish",
        selected: true,
        envelope: "WriteCapable",
        egress: [{ audience: "github", scopes: ["repo.push"] }],
      },
    ],
  });
  assert.deepEqual(veto.egress, []);
  assert.equal(veto.approval, "require_approval");
});

test("hole closed: guest lease_id, frontier audience, and held approval never unwrap", () => {
  const box = new EgressDerivation();
  let unwraps = 0;
  const unwrap = () => {
    unwraps += 1;
    return "tkt_value";
  };
  const githubLease = {
    lease_id: "L123",
    lease_epoch: 7,
    state: LEASE_STATE.ACTIVE,
    egress: [{ audience: "github", scopes: ["repo.push"] }],
  };

  const guest = box.derive({
    lease: { lease_id: "L123", lease_epoch: 7, state: LEASE_STATE.ACTIVE },
    audience: "github",
    request_id: "R1",
    unwrap,
  });
  assert.equal(guest.ok, false);
  assert.equal(guest.reason, "audience_not_on_lease");
  assert.equal(guest.token, null);
  assert.equal(unwraps, 0);

  const frontier = box.derive({
    lease: githubLease,
    audience: "frontier",
    request_id: "R1",
    unwrap,
  });
  assert.equal(frontier.ok, false);
  assert.equal(frontier.reason, "audience_not_on_lease");
  assert.equal(unwraps, 0);

  const held = box.derive({
    lease: githubLease,
    audience: "github",
    request_id: "R1",
    approvalSatisfied: false,
    unwrap,
  });
  assert.equal(held.ok, false);
  assert.equal(held.reason, "approval_required");
  assert.equal(unwraps, 0);

  const ok = box.derive({
    lease: githubLease,
    audience: "github",
    request_id: "R1",
    unwrap,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.token, "tkt_value");
  assert.equal(ok.cred_ref, "cred://github/R1");
  assert.equal(String(ok.cred_ref).includes("tkt_value"), false);
});

test("hole closed: an egress claim never opens AXIS net", () => {
  for (const envelope of ["ReadOnly", "ExecuteLocal", "WriteCapable"]) {
    const claim = selectPolicyForLease({ envelope, egress: [{ audience: "github", scopes: ["repo.push"] }] });
    assert.equal(claim.policy, selectPolicyForLease({ envelope, egress: [] }).policy);
    assert.equal(parseYaml(readFileSync(claim.policy, "utf8")).network.mode, "block");
  }
});
