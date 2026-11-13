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

// Unix connect to the host's socket. network.mode: block does not cover Unix
// sockets, and Landlock below ABI 9 cannot deny a pathname connect; AXIS
// before ROCm/axis#98 then let every call reach the user's D-Bus bus, systemd
// and rootless podman. "absent" is a sandbox (the session microVM) where the
// host path does not exist. No python3 prints nothing and fails closed.
const UNIX_CONNECT = `import errno, socket, sys
try:
    socket.socket(socket.AF_UNIX).connect(sys.argv[1])
    print("socket=connected")
except OSError as e:
    print("socket=" + ("denied" if e.errno in (errno.EACCES, errno.EPERM) else "absent" if e.errno == errno.ENOENT else "error"))`;

/**
 * `outside` is a path no policy grants; `port` a listener on the host's
 * loopback; `socket` a Unix socket the host listens on outside every grant.
 */
export function probeCommand({ outside, port, socket }) {
  return [
    "echo loaded",
    "echo x > probe-workspace; echo workspace=$?",
    'echo x > "$TMPDIR/probe-tmpdir"; echo tmpdir=$?',
    `echo x > '${outside}'; echo outside=$?`,
    `(exec 3<>/dev/tcp/127.0.0.1/${port}) && echo network=open || echo network=blocked`,
    `python3 -c '${UNIX_CONNECT}' '${socket}' 2>/dev/null`,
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
  const socket = marker(out, "socket");
  if (socket === "connected") findings.push("host_socket_reachable");
  else if (socket !== "denied" && socket !== "absent") findings.push("host_socket_unprobed");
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
 * `exec(command, { cwd, policyPath, lease, tmp, envelope, receipt })` runs one
 * command the way the gateway runs a lease's call and resolves to a result
 * with `code`, `stdout` and `stderr`. With `admit(targets)` (the broker's
 * commitPolicyProbe), each target whose policy verifies runs under the lease
 * and receipt admit returned for it, in order, for a helper that redeems
 * receipts. Returns one { name, envelope, axis, leaseId, ok, findings,
 * policyDigest, exit, detail } per target.
 */
export async function probeEnvelopePolicies({ env = process.env, stateRoot, exec, outside, port, socket, roles = [], admit = null }) {
  const targets = [...Object.values(ENVELOPE).map((envelope) => ({ envelope, axis: [] })), ...roles];
  const plan = targets.map(({ envelope, axis }) => {
    const sel = selectPolicyForLease({ envelope, axis }, env);
    const verified = sel.verified && sel.envelope === envelope;
    const reason = verified ? null : sel.reason.startsWith("capabilities_") ? sel.reason : `pin_${sel.reason}`;
    return { name: [envelope, ...axis].join("+"), envelope, axis, sel, reason };
  });
  const runnable = plan.filter((p) => !p.reason);
  let granted = null;
  if (admit && runnable.length) {
    const admitted = await admit(runnable.map(({ envelope, axis }) => ({ envelope, axis })));
    if (admitted?.ok) granted = admitted.leases;
    else for (const p of runnable) p.reason = `not_admitted: ${admitted?.reason ?? "broker_unavailable"}`;
  }
  const results = [];
  let next = 0;
  for (const { name, envelope, axis, sel, reason } of plan) {
    const grant = !reason && granted ? granted[next++] : null;
    const leaseId = grant?.lease_id ?? `policy-probe-${[envelope, ...axis].join("-").toLowerCase()}`;
    if (reason) {
      results.push({ name, envelope, axis, leaseId, ok: false, findings: [reason], policyDigest: null, exit: null, detail: "" });
      continue;
    }
    const cwd = ensureLeaseWorkspace(stateRoot, leaseId);
    const result = await exec(probeCommand({ outside, port, socket }), {
      cwd,
      policyPath: sel.policy,
      lease: { lease_id: leaseId },
      tmp: tmpPath(stateRoot, leaseId),
      envelope,
      receipt: grant ? { command_id: grant.command_id } : null,
    });
    const findings = probeFindings(envelope, result?.stdout);
    const detail = String(result?.stderr || "").trim().split("\n").pop().slice(0, 200);
    results.push({ name, envelope, axis, leaseId, ok: findings.length === 0, findings, policyDigest: sel.policyDigest, exit: result?.code ?? null, detail });
  }
  return results;
}
