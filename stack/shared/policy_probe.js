// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Start gate: the AXIS that will enforce the envelope policies loads each one,
// and each contains. A pin (H0) proves a policy is the agreed file, not that
// the installed AXIS accepts it: the 0.3.5 release rejects ReadOnly's
// workspace_read_only, any placeholder other than {workspace} and {tmpdir}
// rejects the whole policy, and a policy AXIS cannot load fails every call
// that uses it. Each envelope's policy runs one command the way a lease's call
// runs (its own lease directory as cwd, TMPDIR at its {tmpdir}), and markers
// the command prints say what the policy let it do.

import { ENVELOPE, verifyEnvelopePolicyDigest } from "./envelope_policy.js";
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

/**
 * Probe every envelope policy. `exec(command, { cwd, policyPath, lease, tmp })`
 * runs one command the way the gateway runs a lease's call and resolves to a
 * result with `code`, `stdout` and `stderr`. Returns one
 * { envelope, ok, findings, policyDigest, exit, detail } per envelope.
 */
export async function probeEnvelopePolicies({ env = process.env, stateRoot, exec, outside, port }) {
  const results = [];
  for (const envelope of Object.values(ENVELOPE)) {
    const pin = verifyEnvelopePolicyDigest(envelope, env);
    if (!pin.ok) {
      results.push({ envelope, ok: false, findings: [`pin_${pin.reason}`], policyDigest: pin.actual, exit: null, detail: "" });
      continue;
    }
    const leaseId = `policy-probe-${envelope.toLowerCase()}`;
    const cwd = ensureLeaseWorkspace(stateRoot, leaseId);
    const result = await exec(probeCommand({ outside, port }), {
      cwd,
      policyPath: pin.policyPath,
      lease: { lease_id: leaseId },
      tmp: tmpPath(stateRoot, leaseId),
    });
    const findings = probeFindings(envelope, result?.stdout);
    const detail = String(result?.stderr || "").trim().split("\n").pop().slice(0, 200);
    results.push({ envelope, ok: findings.length === 0, findings, policyDigest: pin.actual, exit: result?.code ?? null, detail });
  }
  return results;
}
