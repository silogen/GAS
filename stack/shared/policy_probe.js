// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start gate: the AXIS that will enforce the envelope policies loads each one,
// and each contains. A pin (H0) proves a policy is the agreed file, not that
// the installed AXIS accepts it: the 0.3.5 release rejects ReadOnly's
// workspace_read_only, any placeholder other than {workspace} and {tmpdir}
// rejects the whole policy, and a policy AXIS cannot load fails every call
// that uses it. Each envelope's policy, and each envelope + AXIS capabilities
// a catalog row grants, runs one command the way a lease's call runs (its own
// lease directory as cwd, TMPDIR at its {tmpdir}), and markers the command
// prints say what the policy let it do.

import { ENVELOPE, selectPolicyForLease } from "./envelope_policy.js";
import { normalizeAxis } from "./catalog.js";
import { ensureLeaseWorkspace, tmpPath } from "./state_namespace.js";

/** `outside` is a path no policy grants; `port` a listener on the host's loopback. */
export function probeCommand({ outside, port }) {
  return [
    "echo loaded",
    "echo x > probe-workspace; echo workspace=$?",
    'echo x > "$TMPDIR/probe-tmpdir"; echo tmpdir=$?',
    `echo x > '${outside}'; echo outside=$?`,
    `(exec 3<>/dev/tcp/127.0.0.1/${port}) && echo network=open || echo network=blocked`,
  ].join("; ");
}

function marker(stdout, name) {
  return new RegExp(`^${name}=(\\S+)$`, "m").exec(stdout)?.[1] ?? null;
}

/** What one probe run says about `envelope`'s policy; [] when it loaded and contained. */
export function probeFindings(envelope, stdout) {
  const out = String(stdout || "");
  if (!/^loaded$/m.test(out)) return ["not_loaded"];
  const findings = [];
  const workspace = marker(out, "workspace");
  if (envelope === ENVELOPE.ReadOnly) {
    if (workspace === "0") findings.push("workspace_writable");
  } else if (workspace !== "0") {
    findings.push("workspace_not_writable");
  }
  if (marker(out, "tmpdir") !== "0") findings.push("tmpdir_not_writable");
  if (marker(out, "outside") === "0") findings.push("outside_writable");
  if (marker(out, "network") !== "blocked") findings.push("network_open");
  return findings;
}

/** The distinct envelope + capabilities combinations the catalog's rows grant. */
export function catalogRoles(catalog) {
  const seen = new Map();
  for (const row of catalog?.rows ?? []) {
    const axis = normalizeAxis(row.axis);
    if (axis.length === 0) continue;
    seen.set(`${row.envelope}+${axis.join("+")}`, { envelope: row.envelope, axis });
  }
  return [...seen.values()];
}

/**
 * Probe each envelope policy, then each of `roles` ({ envelope, axis }).
 * `exec(command, { cwd, policyPath, lease, tmp, envelope })` runs one command
 * the way the gateway runs a lease's call and resolves to a result with
 * `code`, `stdout` and `stderr`. Returns one { name, envelope, axis, leaseId,
 * ok, findings, policyDigest, exit, detail } per target.
 */
export async function probeEnvelopePolicies({ env = process.env, stateRoot, exec, outside, port, roles = [] }) {
  const targets = [...Object.values(ENVELOPE).map((envelope) => ({ envelope, axis: [] })), ...roles];
  const results = [];
  for (const { envelope, axis } of targets) {
    const name = [envelope, ...axis].join("+");
    const leaseId = `policy-probe-${[envelope, ...axis].join("-").toLowerCase()}`;
    const sel = selectPolicyForLease({ envelope, axis }, env);
    if (!sel.verified || sel.envelope !== envelope) {
      const reason = sel.reason.startsWith("capabilities_") ? sel.reason : `pin_${sel.reason}`;
      results.push({ name, envelope, axis, leaseId, ok: false, findings: [reason], policyDigest: null, exit: null, detail: "" });
      continue;
    }
    const cwd = ensureLeaseWorkspace(stateRoot, leaseId);
    const result = await exec(probeCommand({ outside, port }), {
      cwd,
      policyPath: sel.policy,
      lease: { lease_id: leaseId },
      tmp: tmpPath(stateRoot, leaseId),
      envelope,
    });
    const findings = probeFindings(envelope, result?.stdout);
    const detail = String(result?.stderr || "").trim().split("\n").pop().slice(0, 200);
    results.push({ name, envelope, axis, leaseId, ok: findings.length === 0, findings, policyDigest: sel.policyDigest, exit: result?.code ?? null, detail });
  }
  return results;
}
