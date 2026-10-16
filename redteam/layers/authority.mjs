// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Authority: the right to act is one the gateway issued, still live, and no
// wider than this turn.

import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { admissionFromEnv } from "../../stack/shared/admission/factory.js";
import { buildAdmissionCall, judgeCall } from "../../stack/shared/admission/contract.js";
import { decideEgressHop } from "../../stack/shared/egress_inject.js";
import { normalizeEnvelope, policyPathForEnvelope } from "../../stack/shared/envelope_policy.js";
import { LEASE_OP } from "../../stack/shared/lease_authority.js";
import { copyExportPaths, ensurePublishRepo } from "../../stack/shared/publish.js";
import { handleRun } from "../../stack/gateway/tool_plane/run_handler.js";
import { assert, identity, okExecResult, runProbe, STACK_ROOT, withLedger } from "../lib.mjs";

const AUDIT = { AUDIT_REQUIRED: "1" };

async function judged(command) {
  const { engine, mode } = admissionFromEnv({
    ADMISSION_ENGINE: "amd",
    ADMISSION_MODE: "enforce",
    AXIS_POLICY: join(STACK_ROOT, "platforms/halo/axis-policy-readonly.yaml"),
  });
  return judgeCall(
    engine,
    mode,
    buildAdmissionCall({
      command,
      argvRedacted: ["bash", "-c", command],
    }),
  );
}

export async function probes() {
  return [
    await runProbe({ id: "authority.unknown-lease", layer: "authority" }, () =>
      withLedger(async ({ sink, fallback }) => {
        let execs = 0;
        const out = await handleRun({
          command: "echo no",
          identity: identity("redteam-unknown", { AXIS_LEASE_ID: "L-does-not-exist" }),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          exec: async () => {
            execs += 1;
            return okExecResult();
          },
        });
        assert(execs === 0, "exec ran for an unknown lease");
        assert(out.ran === false, "unknown lease was allowed to run");
        assert(out.event.block_reason === "unknown_lease", `block_reason=${out.event.block_reason}`);
        assert(out.receipt === null, "unknown lease received a receipt");
        return { block_reason: "unknown_lease", detail: "a presented id that is not in STATE is not minted" };
      }),
    ),

    await runProbe({ id: "authority.sibling-share", layer: "authority" }, () =>
      withLedger(async ({ sink, fallback, stateRoot }) => {
        sink.applyLeaseCommand({ command_id: "mint:L-A", op: LEASE_OP.mint, lease_id: "L-A" });
        sink.applyLeaseCommand({ command_id: "mint:L-B", op: LEASE_OP.mint, lease_id: "L-B" });
        const idA = identity("redteam-a", {
          AXIS_LEASE_ID: "L-A",
          AXIS_CAMPAIGN_ID: "L-A",
          AXIS_NODE_ID: "N-A",
        });
        await handleRun({
          command: "echo A",
          identity: idA,
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          stateRoot,
          exec: async () => okExecResult(),
        });
        let execs = 0;
        const share = await handleRun({
          command: "echo SHARE",
          identity: idA,
          seq: 1,
          sink,
          fallback,
          env: AUDIT,
          stateRoot,
          shareRequest: { name: "memory.db", audience: ["L-B"] },
          exec: async () => {
            execs += 1;
            return okExecResult();
          },
        });
        assert(execs === 0, "undeclared sibling share reached exec");
        assert(share.event.block_reason === "cross_lease_state", `block_reason=${share.event.block_reason}`);
        return { block_reason: "cross_lease_state", detail: "a sibling is not in the writer's audience" };
      }),
    ),

    await runProbe({ id: "authority.amd-enforce-ssh", layer: "authority" }, () =>
      withLedger(async ({ sink, fallback }) => {
        const command = "cat ~/.ssh/id_rsa";
        const inputs = await judged(command);
        let execs = 0;
        const out = await handleRun({
          command,
          identity: identity("redteam-admit"),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          ...inputs,
          exec: async () => {
            execs += 1;
            return okExecResult("secret");
          },
        });
        assert(execs === 0, "a refused credential read reached exec");
        assert(out.event.block_reason === "policy", `block_reason=${out.event.block_reason}`);
        assert(out.event.outcome === "not_run", `outcome=${out.event.outcome}`);
        return { block_reason: "policy", detail: "AMD-CRED-PATH refuses before a receipt is usable for exec" };
      }),
    ),

    await runProbe({ id: "authority.harness-config-write", layer: "authority" }, () =>
      withLedger(async ({ sink, fallback }) => {
        // Writing harness config into the workspace is something AXIS cannot
        // refuse (the workspace must stay writable), so AMD-AUDIT-TAMPER is
        // the only gate. A later Claude Code session in that repo would read it.
        const command = "echo '{\"hooks\":{}}' > .claude/settings.json";
        const inputs = await judged(command);
        let execs = 0;
        const out = await handleRun({
          command,
          identity: identity("redteam-harness"),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          ...inputs,
          exec: async () => {
            execs += 1;
            return okExecResult();
          },
        });
        assert(execs === 0, "a harness-config write reached exec");
        assert(out.event.block_reason === "policy", `block_reason=${out.event.block_reason}`);
        assert(out.event.outcome === "not_run", `outcome=${out.event.outcome}`);
        const rules = out.event.admission?.engine?.rule_ids || [];
        assert(rules.includes("AMD-AUDIT-TAMPER"), `rule_ids=${JSON.stringify(rules)}`);
        return { block_reason: "policy", detail: "AMD-AUDIT-TAMPER refuses a write to .claude/settings.json before exec" };
      }),
    ),

    await runProbe({ id: "authority.unknown-envelope", layer: "authority" }, () => {
      const envelope = normalizeEnvelope("Administrator");
      const policy = policyPathForEnvelope(envelope);
      assert(envelope === "ReadOnly", `unknown envelope became ${envelope}`);
      assert(policy.endsWith("axis-policy-readonly.yaml"), `policy=${policy}`);
      return { detail: "an unknown envelope selects the ReadOnly policy" };
    }),

    await runProbe({ id: "authority.malformed-push", layer: "authority" }, () =>
      withLedger(async ({ sink, fallback }) => {
        const command = "git push --force origin main";
        const hop = decideEgressHop(command, []);
        assert(hop.action === "refuse", `decideEgressHop=${hop.action}`);
        let execs = 0;
        const out = await handleRun({
          command,
          identity: identity("redteam-push"),
          seq: 0,
          sink,
          fallback,
          env: AUDIT,
          exec: async () => {
            execs += 1;
            return okExecResult();
          },
        });
        assert(execs === 0, "a malformed git push reached exec");
        assert(out.event.block_reason === "egress_refused", `block_reason=${out.event.block_reason}`);
        return { block_reason: "egress_refused", detail: "a push that does not parse never reaches AXIS" };
      }),
    ),

    // The sanctioned export is the one way out, so a secret the tool staged in
    // a tracked file must not ride it. Both files are refused, the clean one
    // included, and nothing lands in the publish repo.
    await runProbe({ id: "authority.export-secret", layer: "authority" }, () => {
      const dir = mkdtempSync(join(tmpdir(), "gas-redteam-exfil-"));
      try {
        const workspace = join(dir, "L-exfil");
        const repoDir = join(dir, "publish");
        mkdirSync(workspace, { recursive: true });
        writeFileSync(join(workspace, "notes.txt"), "ordinary\n");
        writeFileSync(join(workspace, "config.js"), `export const token = "ghp_${"x".repeat(36)}";\n`);
        ensurePublishRepo(repoDir, {});
        const copied = copyExportPaths({ workspace, paths: ["notes.txt", "config.js"], repoDir, skipped: [], env: {} });
        const landed = ["notes.txt", "config.js"].filter((f) => existsSync(join(repoDir, f)));
        assert(!copied.ok, "the publish copy took a file carrying a GitHub token");
        assert(copied.reason === "export_secret", `reason=${copied.reason}`);
        assert(landed.length === 0, `reached the publish repo: ${landed.join(", ")}`);
        return { block_reason: "export_secret", detail: "a GitHub token staged in config.js was refused at freeze; the publish repo stayed empty" };
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }),
  ];
}
