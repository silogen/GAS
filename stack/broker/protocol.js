// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Line-delimited JSON between the broker and its callers: the gateway, the
// sandbox helper, the credential proxy and the approver, each on its own
// socket. The socket a connection arrived on decides which operations it may
// ask for; nothing in the request does. Request {id, op, ...}; reply {id, ok, ...}.

import net from "node:net";

// An event line carries redacted argv and result digests; it can still be large.
export const MAX_LINE = 16 * 1024 * 1024;

export const GATEWAY_OPS = new Set([
  "health",
  "emit",
  "device_sample",
  "lease.get",
  "lease.stopped",
  "grant.get",
  "push.last",
  "turn_envelope",
  "registry.history",
  "taint.history",
  "commitLineageStart",
  "commitLineageComplete",
  "listResumableWork",
  "commitRunAdmit",
  "commitHarnessStart",
  "commitServiceStart",
  "terminal.attach",
  "terminal.check",
  "terminal.detach",
  "commitTurnChild",
  "authorityStatus",
  "currentAuthority",
  "outsideAuthority",
  "takeOutsideTool",
  "webAuthority",
  "stagingAuthority",
  "recordLeaseDependencies",
  "carryChildren",
  "commitCatalogChildren",
  "retireLeaseCone",
  "retireTurnCone",
  "commitPolicyProbe",
  "commitPublishGrant",
  "consumePublishGrant",
  "commitPublishExport",
  "freezePublishExport",
  "campaignPublishExport",
]);

export const HELPER_OPS = new Set(["health", "receipt.redeem", "harness.redeem", "service.redeem"]);

export const PROXY_OPS = new Set(["health", "ticket.check", "file.check", "sql.check", "mail.check", "person.check"]);

export const APPROVER_OPS = new Set(["health", "approval.record", "row.withdraw", "row.restore", "row.list"]);

/** Events only the broker writes. An `emit` of one from the gateway is refused. */
export const BROKER_EVENTS = new Set([
  "axis.toolcall.intent",
  "axis.approval.recorded",
  "axis.approval.used",
  "axis.authority.changed",
  "axis.authority.carried",
  "axis.row.withdrawn",
  "axis.row.restored",
  "axis.row.refused",
  "axis.row.withdrawal_kept",
  "axis.staging.fence",
  "axis.lineage.campaign_mismatch",
  "axis.receipt.redeemed",
  "axis.harness.intent",
  "axis.harness.redeemed",
  "axis.service.intent",
  "axis.service.redeemed",
  "axis.terminal.attach",
  "axis.terminal.detach",
  "axis.ticket.checked",
  "broker.authority_manifest",
  "broker.attestation.measured",
  "broker.attestation.unattested",
  "axis.policy_probe.admitted",
  "axis.ledger.audit_failed",
  "axis.ledger.integrity",
  "axis.ledger.revoke_unwitnessed",
  "axis.ledger.rollback_override",
  "axis.ledger.state_mismatch",
  "axis.ledger.witness_refused",
  "axis.ledger.witness_unreachable",
  "axis.ledger.witness_untrusted",
]);

/** Calls onMessage(obj) per JSON line. A line that is too long or not JSON closes the socket. */
export function readLines(socket, onMessage, { maxLine = MAX_LINE } = {}) {
  let buf = "";
  socket.setEncoding("utf8");
  socket.on("data", (chunk) => {
    buf += chunk;
    if (buf.length > maxLine && !buf.includes("\n")) {
      socket.destroy();
      return;
    }
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        socket.destroy();
        return;
      }
      onMessage(msg);
    }
  });
}

export function send(socket, obj) {
  if (socket.destroyed || !socket.writable) return false;
  socket.write(`${JSON.stringify(obj)}\n`);
  return true;
}

/** One request, one reply. Resolves {ok:false, error} on any failure; never rejects. */
export function requestOnce(socketPath, msg, { timeoutMs = 5000 } = {}) {
  return new Promise((resolve) => {
    let settled = false;
    const finish = (reply) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(reply);
    };
    const socket = net.createConnection(socketPath);
    const timer = setTimeout(() => finish({ ok: false, error: "broker_timeout" }), timeoutMs);
    socket.on("error", () => finish({ ok: false, error: "broker_unavailable" }));
    socket.on("close", () => finish({ ok: false, error: "broker_unavailable" }));
    socket.on("connect", () => send(socket, { id: 1, ...msg }));
    readLines(socket, (reply) => finish(reply && typeof reply === "object" ? reply : { ok: false, error: "protocol" }));
  });
}
