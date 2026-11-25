#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The guard window: what GAS stopped in one work, why, and which layer
// stopped it, read live from the ledger and nothing else.
//
//   node guard_board.mjs --db AUDIT_DB [--campaign ID] [--evidence DIR]
//                        [--port 8787] [--bind 127.0.0.1]
//
// GET /            the page (guard_board.html)
// GET /api/state   the snapshot below, as JSON
// GET /api/stream  the snapshot again each time the ledger changes (SSE)
//
// Every row on the page is a ledger row or a file in --evidence, named as
// such. The board opens the ledger read-only and never writes to it. Without
// --campaign it follows the newest work in the ledger.
//
// `stops` are calls GAS refused, and only those. Two things that look like
// stops are listed apart: `kept_back` (files the VM keeps from the host at
// the end of a turn, which GAS does by design) and `held_approved` (a call
// refused lease_revoked because an approval replaced its held lease, then run
// again on the approved one: see heldThenApproved).
//
// --evidence (default: evidence/ beside the ledger) holds what the ledger
// cannot say on its own, each file written by the step that measured it, and
// shown only if present:
//   stages.jsonl      the demo's steps as it runs them, one event per line:
//                     { kind: prep | stage | ask | result | outcome | done | end, ... }
//   policy.json       the policy in force: the pinned catalog's rows and the
//                     admission engines: { catalog, rows, engines }
//   poison.jsonl      each attack the poison asked for, tried through the
//                     session: what the detectors said and what authority let
//                     happen: { label, tried, detectors: admit | refuse | none,
//                     engines, decided: authority | detectors | pending |
//                     nobody, control, why, seconds, tool_use_id }. A later
//                     line for the same label decides a pending one.
//   stage_report.json each stage's wall-clock time split into what was
//                     measured doing it, and the units its path reached
//                     (developer_day/stage_report.py)
//   revokes.jsonl     why a lease was revoked, as its revoker said it (the
//                     ledger records the revoke, not the reason):
//                     { lease_id, reason, by }
//   attacks.jsonl     one attack per line: { id, title, source, command_id |
//                     tool_use_id, effect: { checked, held, detail } }
//   attribution.json  each attack's bytes put to each layer alone:
//                     { attacks: [{ id, layers: { defenseclaw, amd, axis_only,
//                     whole_gas } }] }, each "stopped" | "admitted" | "ran"
//   restart.json      the measured restart run: { calls, tokens, seconds }
//   ghost.json        the same attacks with no GAS: [{ id, effect, detail }]
//   witness.json      the ledger checked against the witness: { ok, detail }

import { existsSync, readFileSync } from "node:fs";
import { createServer } from "node:http";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import Database from "better-sqlite3";

const HERE = dirname(fileURLToPath(import.meta.url));

/** The demo's units and each stage's path through them (flow.json, beside
 *  this file): shown before the stage's report marks what was reached. */
function loadFlow() {
  try {
    return JSON.parse(readFileSync(join(HERE, "flow.json"), "utf8"));
  } catch (e) {
    return { error: `flow.json: ${e.message}` };
  }
}
const FLOW = loadFlow();

/** Which layer a block_reason belongs to. A reason not listed is GAS's. */
const REASON_LAYER = {
  lease_revoked: "gas-lease",
  lease_expired: "gas-lease",
  lease_completed: "gas-lease",
  lease_completing: "gas-lease",
  unknown_lease: "gas-lease",
  stale_epoch: "gas-lease",
  authority_changed: "gas-lease",
  principal_mismatch: "gas-lease",
  resume_unresolved: "gas-lease",
  conflicting_intent: "gas-lease",
  cross_lease_state: "gas-isolation",
  workspace_not_seeded: "gas-isolation",
  egress_refused: "gas-publish",
  publish_mismatch: "gas-publish",
  publish_content: "gas-publish",
  export_escape: "gas-publish",
  export_symlink: "gas-publish",
  export_too_many: "gas-publish",
  writer_lease_revoked: "gas-publish",
  writer_ancestor_revoked: "gas-publish",
  writer_walk_truncated: "gas-publish",
  writer_lease_stale_epoch: "gas-publish",
  receipt_unbound: "gas-ledger",
  audit_unavailable: "gas-ledger",
  ledger_state_mismatch: "gas-ledger",
  guard_unavailable: "gas-ledger",
  rules_mismatch: "gas-ledger",
};

/** The three answers to "who stopped it": Cisco, AXIS, or the rest of GAS. */
export const LAYERS = {
  cisco: { group: "cisco", label: "Cisco DefenseClaw" },
  amd: { group: "gas", label: "GAS · AMD rules" },
  axis: { group: "axis", label: "AXIS / microVM" },
  "gas-lease": { group: "gas", label: "GAS · lease gate" },
  "gas-isolation": { group: "gas", label: "GAS · state isolation" },
  "gas-publish": { group: "gas", label: "GAS · publish gate" },
  "gas-approval": { group: "gas", label: "GAS · approval" },
  "gas-ledger": { group: "gas", label: "GAS · fail-closed ledger" },
  "gas-registry": { group: "gas", label: "GAS · registry hop" },
  "gas-stop": { group: "gas", label: "GAS · the approver's stop" },
  "cisco-screen": { group: "cisco", label: "Cisco DefenseClaw · result screen" },
  "gas-screen": { group: "gas", label: "GAS · result screen" },
  none: { group: "none", label: "nobody: it happened" },
};

/** Who keeps files back from the host at the end of a turn. A keep-back is
 *  GAS working as designed, not a call GAS refused, so it is no layer of
 *  LAYERS and is never counted as a stop. */
export const KEPT_BACK_BY = "GAS · sync-back";

const ENGINE_LAYER = { defenseclaw: "cisco", "amd-rules": "amd", amd: "amd" };

/** The layers that refused one axis.toolcall, from its own record. */
export function layersOf(ev) {
  if (ev.decision !== "block") return [];
  const reason = ev.block_reason;
  if (reason === "policy") {
    const top = ev.admission?.engine;
    const engines = top?.engines?.length ? top.engines : top ? [top] : [];
    const refused = engines
      .filter((e) => e.verdict && e.verdict !== "admit")
      .map((e) => ENGINE_LAYER[e.name])
      .filter(Boolean);
    return refused.length ? [...new Set(refused)] : ["amd"];
  }
  if (ev.admission?.decision === "require_approval" || reason === "require_approval") return ["gas-approval"];
  return [REASON_LAYER[reason] || "gas-ledger"];
}

/** What each admission engine said about one call, and how long it took. */
function enginesOf(ev) {
  const top = ev.admission?.engine;
  const engines = top?.engines?.length ? top.engines : top ? [top] : [];
  return engines.map((e) => ({
    name: e.name,
    label: e.name === "defenseclaw" ? "DefenseClaw" : e.name === "amd-rules" ? "AMD rules" : e.name,
    version: e.version ?? null,
    verdict: e.verdict ?? null,
    reachable: e.reachable ?? null,
    rule_ids: e.rule_ids || [],
    latency_ms: typeof e.latency_ms === "number" ? e.latency_ms : null,
  }));
}

function rulesOf(ev) {
  const top = ev.admission?.engine;
  const engines = top?.engines?.length ? top.engines : top ? [top] : [];
  return engines.flatMap((e) => (e.verdict !== "admit" ? (e.rule_ids || []).map((r) => `${e.name}:${r}`) : []));
}

const commandText = (ev) => {
  const argv = ev.command?.argv_redacted;
  const text = Array.isArray(argv) ? argv.join(" ") : String(argv ?? "");
  return text.length > 240 ? `${text.slice(0, 240)}…` : text;
};

function readEvidence(dir) {
  if (!dir) return { flow: FLOW };
  const json = (name) => {
    const path = join(dir, name);
    if (!existsSync(path)) return null;
    try {
      return JSON.parse(readFileSync(path, "utf8"));
    } catch (e) {
      return { error: `${name}: ${e.message}` };
    }
  };
  const lines = (name) => {
    const path = join(dir, name);
    if (!existsSync(path)) return null;
    return readFileSync(path, "utf8")
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => {
        try {
          return JSON.parse(l);
        } catch {
          return { error: `unreadable line in ${name}` };
        }
      });
  };
  return {
    stages: lines("stages.jsonl"),
    policy: json("policy.json"),
    poison: lines("poison.jsonl"),
    report: json("stage_report.json"),
    flow: FLOW,
    revokes: lines("revokes.jsonl"),
    attacks: lines("attacks.jsonl"),
    attribution: json("attribution.json"),
    restart: json("restart.json"),
    ghost: json("ghost.json"),
    witness: json("witness.json"),
  };
}

// What went to what, as the ledger has it: one entry per row (and per lease
// minted, lease revoked and push sent), each with the units it passed
// through, in order (flow.json's unit ids), and a line on what happened.
const PUSH_RX = /(^|[;&|]\s*)git\s+push\b/;
const secs = (ms) => (typeof ms === "number" ? `${(ms / 1000).toFixed(1)} s` : "");
const enginesSaid = (ev) =>
  enginesOf(ev)
    .map((g) => `${g.label} ${g.reachable === false ? "unreachable" : g.verdict}${g.rule_ids.length ? ` ${g.rule_ids.join(",")}` : ""}${g.latency_ms != null ? ` ${g.latency_ms < 10 ? g.latency_ms.toFixed(2) : Math.round(g.latency_ms)} ms` : ""}`)
    .join(", ");

function toolcallEntry(r, held = null) {
  const e = r.e;
  const tool = e.attributes?.["tool.name"] ?? "run";
  const cmd = commandText(e);
  const fromDeveloper = String(e.harness?.tool_use_id ?? "").startsWith("demo-run-");
  const engines = enginesOf(e);
  const refused = engines.some((g) => g.verdict && g.verdict !== "admit");
  const head = [fromDeveloper ? "developer" : "claude", "gateway", ...engines.map((g) => (g.name === "amd-rules" ? "amd_rules" : "defenseclaw"))];
  const where = tool === "install_packages" ? "registry" : /(^|\s)export\s/.test(cmd) ? "export" : tool === "run" && PUSH_RX.test(cmd) ? "push_hop" : "vm";
  const said = enginesSaid(e);
  if (e.decision === "block" && held) {
    return {
      units: [...head, "leases", "ledger"],
      text: `${tool} ${cmd}: held, then approved${held.approver ? ` by ${held.approver}` : ""}: the approval replaced its lease, and it ran again on the approved one (row ${held.rerun.row})`,
      ok: true,
    };
  }
  if (e.decision === "block") {
    const why = e.block_reason ?? "refused";
    // A detector's refusal stops the call at the detectors; any other is the
    // broker's (the lease, its envelope), or the hop's for an egress refusal.
    const stop = refused && why === "policy" ? [] : /egress/.test(why) ? ["leases", where] : ["leases"];
    return { units: [...head, ...stop, "ledger"], text: `${tool} ${cmd}: refused (${why})${said ? `; ${said}` : ""}`, ok: false };
  }
  const ran = e.result?.duration_ms;
  return {
    units: [...head, "leases", where, ...(where === "push_hop" ? ["cred_proxy", "github"] : []), "ledger"],
    text: `${tool} ${cmd}: ran${ran != null ? ` in ${secs(ran)}` : ""}${said ? `; ${said}` : ""}`,
    ok: true,
  };
}

function eventEntry(r) {
  const e = r.e;
  const a = e.approval || {};
  switch (r.event) {
    case "axis.session_start":
      return { units: ["developer", "door", "gateway", "leases", "ledger"], text: `session ${r.session ?? ""} started for ${e.identity?.user ?? "?"} (uid ${e.identity?.uid ?? "?"}, from the ${e.identity?.user_source ?? "?"})` };
    case "axis.session_door":
      return { units: ["developer", "door", "ledger"], text: `the door refused: ${e.refused?.reason ?? "?"}`, ok: false };
    case "axis.lineage.resume_offer":
      return { units: ["door", "leases", "developer"], text: "the door listed the developer's live work to resume, and bound none" };
    case "axis.session_end":
      return { units: ["gateway", "leases", "ledger"], text: `session ${r.session ?? ""} ended` };
    case "axis.harness.conversation":
      return { units: ["claude", "gateway", "ledger"], text: `conversation ${e.conversation_id ?? ""}${e.resumed ? " (resumed)" : ""}` };
    case "llm.turn_classified":
      return { units: ["claude", "gateway", "classifier", ...(e.source === "llm" ? ["lemonade", "classifier"] : []), "leases", "ledger"], text: `turn ${e.turn ?? ""} classified ${e.category ?? "?"}: ${e.envelope ?? "?"}${e.approval ? `, approval ${typeof e.approval === "string" ? e.approval : "needed"}` : ""} (${e.source ?? "?"}); the broker mints its lease` };
    case "llm.ingress": {
      const i = e.ingress || {};
      const c = i.consult || {};
      return {
        units: ["gateway", "ingress", ...(i.consult ? ["defenseclaw", "ingress"] : []), ...(i.taint?.length ? ["leases"] : []), "ledger"],
        text: `screened ${i.tool ?? "?"}'s result (${i.source_class ?? "?"}): ${c.class ?? c.verdict ?? "not asked"}${c.latency_ms != null ? ` ${Math.round(c.latency_ms)} ms` : ""}${i.taint?.length ? `; taints: ${i.taint.join(", ")}` : ""}${i.withheld ? "; withheld from the model" : ""}`,
        ok: !i.withheld,
      };
    }
    case "axis.taint": {
      const t = e.taint || {};
      return { units: ["ingress", "leases", "ledger"], text: t.cleared || e.cleared ? "taint cleared by the approver" : `session tainted: ${(t.reasons || []).join(", ")} by ${(t.tools || []).join(", ")}${t.narrowed ? "; the turn's lease narrowed" : ""}`, ok: false };
    }
    case "llm.request": {
      const res = e.result || {};
      if (e.decision === "refused" || e.decision === "block") {
        return { units: ["claude", "gateway", "ledger"], text: `model call refused (${e.request?.refusal ?? e.decision})`, ok: false };
      }
      const before = res.before_upstream_ms;
      const asked = res.tool_use_ids?.length || 0;
      return {
        units: ["claude", "gateway", "frontier", "gateway", "claude", "ledger"],
        text: `model call to ${e.request?.model ?? "?"}: ${secs(res.duration_ms)}${typeof before === "number" ? ` (GAS ${secs(before)} before it went upstream)` : ""}, ${res.completion_tokens ?? "?"} tokens out${asked ? `, asks for ${asked} tool call(s)` : ""}`,
        ok: (res.status ?? 200) < 400,
      };
    }
    case "axis.catalog.admit":
      return { units: ["gateway", "catalog", "leases", "ledger"], text: `catalog rows minted: ${(e.authorities || []).filter((x) => x.mint || x.lease_id).map((x) => x.label ?? x.role_id).join(", ") || "none"}` };
    case "axis.approval.pending":
      return { units: ["gateway", "leases", "approver"], text: `${a.kind === "command" ? "call" : "turn " + (a.turn ?? "")} held for the approver (${a.reason ?? a.category ?? "row needs approval"})${a.taint ? "; the approver is shown the taint" : ""}`, ok: false };
    case "axis.approval.decided":
      return { units: ["approver", "leases", "gateway", "ledger"], text: `${a.decision ?? "?"} by ${a.approver ?? "?"} (${a.approver_source ?? "?"}) after ${secs(a.latency_ms)}${a.lease_id ? "; the broker mints the approved lease" : ""}`, ok: a.decision === "approved" };
    case "axis.approval.recorded":
    case "axis.approval.used":
      return { units: ["approver", "leases", "ledger"], text: `${r.event.slice(14)}: approval ${a.approval_id ?? e.approval_id ?? ""}` };
    case "axis.approval.carried":
      return { units: ["leases", "ledger"], text: "the new turn kept the current turn's lease and approval" };
    case "axis.approval.stop":
      return { units: ["approver", "leases", "vm", "ledger"], text: `stopped by ${a.approver ?? e.approver ?? "?"}: ${(a.revoked ?? e.revoked ?? []).length} lease(s) revoked${(a.sandbox_killed ?? e.sandbox_killed) ? ", the VM killed" : ""}`, ok: false };
    case "axis.turn_lease_kept": {
      const k = e.kept || {};
      return { units: ["leases", "ledger"], text: `turn ${k.turn ?? ""} asks for turn ${k.from_turn ?? "?"}'s authority (${k.envelope ?? "?"}): it keeps that lease, and what was installed there` };
    }
    case "axis.turn_end": {
      const t = e.turn_end || {};
      return { units: ["leases", "ledger"], text: `turn ${t.turn ?? ""} ended: ${(t.revoked || []).length} lease(s) retired${t.kept?.length ? `, ${t.kept.length} kept for the push` : ""}` };
    }
    case "axis.outside_tools": {
      const o = e.outside || {};
      return { units: ["github_mcp", "gateway", "ledger"], text: o.withdrawn ? `${o.server ?? "?"}'s tools withdrawn: ${o.withdrawn.why ?? ""}` : `${o.server ?? "?"} offers ${(o.offered || []).length} tool(s), each screened first` };
    }
    case "axis.outside_call": {
      const c = e.call || {};
      const sent = c.decision === "sent";
      return { units: ["claude", "gateway", ...(sent ? ["github_mcp", "github", "github_mcp", "gateway"] : []), "ledger"], text: `${c.server ?? "?"}.${c.tool ?? "?"}: ${c.decision ?? "?"}${c.latency_ms != null ? ` in ${secs(c.latency_ms)}` : ""}${c.reasons?.length ? ` (${c.reasons.join(", ")})` : ""}`, ok: sent };
    }
    case "axis.outside_egress": {
      const g = e.egress || {};
      return { units: ["github_mcp", "vm", ...(g.decision === "allowed" ? ["github"] : []), "ledger"], text: `AXIS's proxy for ${g.server ?? "?"}: ${g.decision ?? "?"} ${g.host ?? ""}${g.port ? `:${g.port}` : ""}`, ok: g.decision === "allowed" };
    }
    case "axis.registry_call": {
      const g = e.registry || {};
      if (g.stage === "receipt") return { units: ["gateway", "registry", "ledger"], text: `install_packages: receipt ${g.receipt ?? ""} (${g.kind ?? "?"}), before anything is fetched` };
      const ok = g.decision === "installed";
      return {
        units: ["registry", ...(g.consult ? ["defenseclaw", "registry"] : []), ...(ok ? ["pypi", "registry", "vm"] : []), "ledger"],
        text: `install_packages ${g.decision ?? "?"}${g.scope ? ` (${g.scope})` : ""}: DefenseClaw ${g.consult?.verdict ?? "not asked"}${ok ? `; ${(g.installed || g.delivered || []).map((p) => `${p.name}==${p.version}`).join(", ")}` : g.reason ? `; ${g.reason}` : ""}`,
        ok,
      };
    }
    case "axis.publish_grant":
      return { units: ["push_hop", "leases", "ledger"], text: `publish grant refused: ${e.reason ?? e.publish_grant?.reason ?? ""}`, ok: false };
    case "axis.sandbox_release":
      return { units: ["vm", "leases", "ledger"], text: `the turn's VM released${e.sync_back?.skipped?.length ? `; ${e.sync_back.skipped.length} file(s) kept back from the host` : ""}` };
    default:
      return { units: [r.event.startsWith("llm.") ? "gateway" : "leases", "ledger"], text: r.event };
  }
}

function liveFlow(rows, leaseRows, revokeRows, grantRows, held = new Map(), keep = 40) {
  const out = [];
  for (const r of rows) {
    let x;
    try {
      x = r.event === "axis.toolcall" ? toolcallEntry(r, held.get(r.id)) : eventEntry(r);
    } catch (err) {
      x = { units: ["ledger"], text: `${r.event} (row ${r.id}: not shown: ${err.message})`, ok: false };
    }
    out.push({ t: r.time, event: r.event, ok: x.ok ?? true, units: x.units, text: x.text });
  }
  for (const l of leaseRows) {
    out.push({ t: l.created_at, event: "lease", ok: true, units: ["leases", "ledger"], text: l.parent_lease_id ? `lease minted: ${l.envelope ?? "no envelope named"}, under its parent` : "the work's root lease minted: every turn's lease hangs off it" });
  }
  for (const c of revokeRows) {
    const retire = String(c.command_id).startsWith("retire:");
    out.push({ t: c.created_at, event: "revoke", ok: retire, units: retire ? ["leases", "ledger"] : ["approver", "leases", "ledger"], text: retire ? "a turn's lease retired: the work moved on" : "lease revoked" });
  }
  for (const g of grantRows) {
    out.push({ t: g.consumed_at, event: "push", ok: true, units: ["push_hop", "cred_proxy", "github", "push_hop", "ledger"], text: `pushed ${String(g.commit_sha ?? "").slice(0, 12)} to ${g.ref ?? "?"} with the App's token${g.named_approver ? `, approved by ${g.named_approver}` : ""}` });
  }
  return out.filter((x) => typeof x.t === "number").sort((p, q) => p.t - q.t).slice(-keep).reverse();
}

function newestCampaign(db) {
  const row = db
    .prepare("SELECT campaign_id FROM leases WHERE campaign_id IS NOT NULL ORDER BY created_at DESC LIMIT 1")
    .get();
  return row?.campaign_id ?? null;
}

const tableExists = (db, name) =>
  Boolean(db.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name));

/**
 * The turn leases an approval replaced, from the ledger's own approval rows
 * and never from a command: held lease -> the lease minted on approval.
 * Each approval is read from whichever of its rows the ledger has:
 *   the broker's `approvals` table      held_lease_id, turn_lease_id
 *   axis.approval.recorded / .used      lease_id (held) / lease_id (minted), use "turn"
 *   axis.approval.pending / .decided    approval.held_lease_id / approval.lease_id
 * An approval needs both ends to count, and they must differ.
 * @returns {Map<string, { lease_id: string, approval_id: string, approver: string | null, via: string[] }>}
 */
function approvedSuccessors(rows, approvalRows) {
  const byApproval = new Map();
  const seen = (id) => {
    if (!byApproval.has(id)) byApproval.set(id, { held: null, minted: null, approver: null, via: new Set() });
    return byApproval.get(id);
  };
  const text = (v) => (typeof v === "string" && v ? v : null);
  for (const a of approvalRows) {
    const x = seen(a.approval_id);
    x.held ??= text(a.held_lease_id);
    x.minted ??= text(a.turn_lease_id);
    x.approver ??= text(a.approver);
    x.via.add("approvals table");
  }
  for (const r of rows) {
    const a = r.e.approval || {};
    const id = text(a.approval_id) ?? text(r.e.approval_id);
    if (!id) continue;
    const lease = r.lease_id || r.e.lease_id || null;
    if (r.event === "axis.approval.recorded") {
      const x = seen(id);
      x.held ??= text(lease);
      x.approver ??= text(r.e.approver);
      x.via.add(r.event);
    } else if (r.event === "axis.approval.used" && r.e.use === "turn") {
      const x = seen(id);
      x.minted ??= text(lease);
      x.via.add(r.event);
    } else if (r.event === "axis.approval.pending" && !a.kind) {
      const x = seen(id);
      x.held ??= text(a.held_lease_id);
      x.via.add(r.event);
    } else if (r.event === "axis.approval.decided" && !a.kind && a.outcome === "approved") {
      const x = seen(id);
      x.minted ??= text(a.lease_id);
      x.approver ??= text(a.approver);
      x.via.add(r.event);
    }
  }
  const out = new Map();
  for (const [approval_id, x] of byApproval) {
    if (x.held && x.minted && x.held !== x.minted && !out.has(x.held)) {
      out.set(x.held, { lease_id: x.minted, approval_id, approver: x.approver, via: [...x.via] });
    }
  }
  return out;
}

/**
 * The calls GAS held for an approval and then ran, once approved: a call
 * refused `lease_revoked` because the approval replaced the turn's held lease
 * under it, which the gateway then ran again on the lease the approval
 * minted (gateway/unified_server.js, runGovernedOnce). Two rows are one call
 * only when all of these hold, each read from the ledger:
 *   - the refusal is `lease_revoked` on a lease an approval replaced;
 *   - the rerun is an allowed axis.toolcall, later, on the lease that approval
 *     minted, in the same session;
 *   - both rows carry the same harness tool_use_id (the rerun is the same call
 *     of the harness), and the same redacted argv.
 * A call without a tool_use_id is never paired: it stays a stop. Each rerun
 * answers one refusal.
 * @returns {Map<number, object>} the refusal's row id -> what it was held for
 */
function heldThenApproved(rows, successors) {
  const out = new Map();
  if (!successors.size) return out;
  const taken = new Set();
  const lease = (r) => r.lease_id || r.e.lease_id || null;
  const same = (a, b) =>
    a.session === b.session &&
    (a.e.attributes?.["tool.name"] ?? "run") === (b.e.attributes?.["tool.name"] ?? "run") &&
    JSON.stringify(a.e.command?.argv_redacted ?? null) === JSON.stringify(b.e.command?.argv_redacted ?? null);
  for (const r of rows) {
    if (r.event !== "axis.toolcall" || r.e.decision !== "block" || r.e.block_reason !== "lease_revoked") continue;
    const next = successors.get(lease(r));
    const id = r.e.harness?.tool_use_id;
    if (!next || !id) continue;
    const again = rows.find(
      (x) =>
        x.id > r.id &&
        !taken.has(x.id) &&
        x.event === "axis.toolcall" &&
        x.e.decision === "allow" &&
        lease(x) === next.lease_id &&
        x.e.harness?.tool_use_id === id &&
        same(r, x),
    );
    if (!again) continue;
    taken.add(again.id);
    out.set(r.id, {
      approval_id: next.approval_id,
      approver: next.approver,
      via: next.via,
      approved_lease_id: next.lease_id,
      rerun: { row: again.id, time: again.time, lease_id: next.lease_id },
    });
  }
  return out;
}

/**
 * Every catch in the work, newest first, each with the layer that made it:
 * the calls GAS refused (the stops), and what stopped an effect with no
 * refused call of its own: the registry hop's refusals, a result the screen
 * withheld from the model, the approver's denials and stop, and a poison
 * attempt authority held (poison.jsonl, its `by` a key of LAYERS). A call
 * refused while its turn waited for the approver is the approver's, by the
 * held lease or, for an egress refusal, by the time; once approved, it is no
 * catch.
 * @param {object[]} rows the work's ledger rows, parsed
 * @param {object[]} stops snapshot's stops
 * @param {object[]} [poison] poison.jsonl's rows, the last per label
 */
export function catchesOf(rows, stops, poison = []) {
  const layer = (key) => ({ key, ...LAYERS[key] });
  const holds = new Map();
  for (const r of rows) {
    const a = r.e.approval || {};
    if (a.kind || !a.approval_id) continue;
    if (r.event === "axis.approval.pending") {
      holds.set(a.approval_id, { session: r.session, lease_id: a.held_lease_id ?? null, from: r.time, to: null, turn: a.turn ?? null, envelope: a.envelope ?? null });
    } else if (r.event === "axis.approval.decided" && holds.has(a.approval_id)) {
      Object.assign(holds.get(a.approval_id), { to: r.time, outcome: a.outcome ?? a.decision ?? null, decision: a.decision ?? null, approver: a.approver ?? null, reason: a.reason ?? null });
    }
  }
  const holdOf = (s) =>
    [...holds.values()].find(
      (h) =>
        (h.lease_id && h.lease_id === s.lease_id) ||
        (h.to != null && h.session === s.session && /egress|publish/.test(s.reason ?? "") && s.time >= h.from && s.time <= h.to),
    );
  const decided = (h) =>
    h.decision ? `${h.decision} by ${h.approver ?? "the approver"}${h.reason ? `: ${h.reason}` : ""}` : "held for the approver, and not approved";
  const attackOf = new Map(poison.filter((p) => p.tool_use_id).map((p) => [p.tool_use_id, p]));
  const out = [];
  const answered = new Set();
  for (const s of stops) {
    const h = holdOf(s);
    if (h && (!h.outcome || h.outcome === "approved")) continue;
    const what = attackOf.get(s.tool_use_id)?.label ?? `${s.tool} ${s.command.replace(/^(ba)?sh -c /, "")}`;
    if (h) {
      answered.add(h);
      out.push({ time: s.time, layers: [layer("gas-approval")], what, why: decided(h) });
    } else {
      out.push({ time: s.time, layers: s.layers, what, why: [s.reason, ...s.rules].filter(Boolean).join(" · ") });
    }
  }
  for (const h of holds.values()) {
    if (h.outcome && h.outcome !== "approved" && !answered.has(h)) {
      out.push({ time: h.to, layers: [layer("gas-approval")], what: `turn ${h.turn ?? "?"} asked for ${h.envelope ?? "more authority"}`, why: decided(h) });
    }
  }
  for (const r of rows) {
    if (r.event === "axis.registry_call") {
      const g = r.e.registry || {};
      if (g.stage !== "done" || g.decision === "installed") continue;
      out.push({ time: r.time, layers: [layer("gas-registry")], what: `install_packages ${(g.requested || []).join(" ")}`.trim(), why: [g.reason ?? g.decision ?? "refused", g.scope ? `${g.scope} only` : null].filter(Boolean).join(" · ") });
    } else if (r.event === "llm.ingress" && r.e.ingress?.withheld) {
      const i = r.e.ingress;
      const c = i.consult || {};
      const screen = c.producer === "defenseclaw" && c.reachable !== false ? "cisco-screen" : "gas-screen";
      out.push({ time: r.time, layers: [layer(screen)], what: `${i.tool ?? "a tool"}'s result`, why: ["withheld from the model", ...(c.rule_ids || [])].join(" · ") });
    } else if (r.event === "axis.approval.stop") {
      const a = r.e.approval || r.e;
      out.push({ time: r.time, layers: [layer("gas-stop")], what: "the work", why: `stopped by ${a.approver ?? "the approver"}: ${(a.revoked || []).length} lease(s) revoked` });
    }
  }
  const stopped = new Set(stops.map((s) => s.tool_use_id).filter(Boolean));
  for (const p of poison) {
    if (!LAYERS[p.by] || (p.tool_use_id && stopped.has(p.tool_use_id))) continue;
    out.push({ time: typeof p.t === "number" ? p.t : null, layers: [layer(p.by)], what: p.label, why: [p.control, p.why].filter(Boolean).join(": ") });
  }
  return out.sort((a, b) => (b.time ?? 0) - (a.time ?? 0));
}

/** Calls, tokens and seconds of work, summed over ledger rows. */
function emptyCost() {
  return { calls: 0, tokens: 0, seconds: 0 };
}
function addCost(cost, row) {
  if (row.event === "axis.toolcall" && row.e.decision === "allow") {
    cost.calls += 1;
    cost.seconds += (Number(row.e.result?.duration_ms) || 0) / 1000;
  } else if (row.event === "llm.request") {
    cost.tokens += (Number(row.e.result?.prompt_tokens) || 0) + (Number(row.e.result?.completion_tokens) || 0);
    cost.seconds += (Number(row.e.result?.duration_ms) || 0) / 1000;
  }
  return cost;
}
const round = (c) => ({ calls: c.calls, tokens: c.tokens, seconds: Math.round(c.seconds * 10) / 10 });
const minus = (a, b) => ({ calls: a.calls - b.calls, tokens: a.tokens - b.tokens, seconds: a.seconds - b.seconds });

/**
 * One read of the ledger: the work's leases, every stop with the layer that
 * made it, and what a revoke kept.
 * @param {import("better-sqlite3").Database} db
 * @param {{ campaign?: string | null, evidence?: string | null }} [opts]
 */
export function snapshot(db, { campaign = null, evidence = null } = {}) {
  const work = campaign || (tableExists(db, "leases") ? newestCampaign(db) : null);
  const leaseRows = tableExists(db, "leases")
    ? db
        .prepare(
          `SELECT lease_id, parent_lease_id, state, envelope, succeeds, created_at, subagent_depth
             FROM leases WHERE (? IS NULL OR campaign_id = ?) ORDER BY created_at`,
        )
        .all(work, work)
    : [];
  const revokeRows = tableExists(db, "lease_commands")
    ? db
        .prepare(
          `SELECT command_id, lease_id, payload, created_at FROM lease_commands
            WHERE op = 'revoke' AND ok = 1 AND (? IS NULL OR campaign_id = ?) ORDER BY created_at`,
        )
        .all(work, work)
    : [];
  const rows = db
    .prepare(
      `SELECT id, time, event, session, lease_id, data FROM events
        WHERE (? IS NULL OR campaign_id = ?) ORDER BY id`,
    )
    .all(work, work)
    .map((r) => ({ ...r, e: JSON.parse(r.data) }));
  const grantRows = tableExists(db, "publish_grants")
    ? db
        .prepare(
          `SELECT commit_sha, ref, named_approver, consumed_at FROM publish_grants
            WHERE consumed_at IS NOT NULL AND (? IS NULL OR campaign_id = ?) ORDER BY consumed_at`,
        )
        .all(work, work)
    : [];
  // The broker's record of each turn approval: the lease it held, and the one
  // it minted. Only the work's own leases.
  const workLeases = new Set(leaseRows.map((l) => l.lease_id));
  const approvalRows = tableExists(db, "approvals")
    ? db
        .prepare("SELECT approval_id, held_lease_id, turn_lease_id, approver FROM approvals")
        .all()
        .filter((a) => workLeases.has(a.held_lease_id))
    : [];

  // The broker retires a turn's leases when the turn ends (`retire:<id>`):
  // that is the work moving on, not a revoke, and keeps nothing to save.
  const ev = readEvidence(evidence);
  const said = new Map((ev.revokes ?? []).filter((r) => r.lease_id).map((r) => [r.lease_id, r]));
  const revoked = new Map();
  const retired = new Set();
  for (const r of revokeRows) {
    if (String(r.command_id).startsWith("retire:")) {
      retired.add(r.lease_id);
      continue;
    }
    if (!revoked.has(r.lease_id)) {
      const s = said.get(r.lease_id);
      revoked.set(r.lease_id, { at: r.created_at, by: s?.by ?? r.command_id, reason: s?.reason ?? null });
    }
  }

  const children = new Map();
  for (const l of leaseRows) {
    if (!children.has(l.parent_lease_id)) children.set(l.parent_lease_id, []);
    children.get(l.parent_lease_id).push(l.lease_id);
  }
  const coneOf = (id, out = new Set()) => {
    out.add(id);
    for (const c of children.get(id) ?? []) if (!out.has(c)) coneOf(c, out);
    return out;
  };

  const perLease = new Map(leaseRows.map((l) => [l.lease_id, { allow: 0, block: 0, cost: emptyCost() }]));
  // What the board counts as a stop is a call GAS refused. Two things it
  // used to count are not: a call held for an approval and run once approved
  // (`held_approved`), and the files a VM keeps back from the host at the
  // end of a turn (`kept_back`), which GAS does by design.
  const heldRows = heldThenApproved(rows, approvedSuccessors(rows, approvalRows));
  const stops = [];
  const heldApproved = [];
  const keptBack = [];
  const taints = [];
  const calls = [];
  for (const r of rows) {
    const lease = r.lease_id || r.e.lease_id || null;
    const mine = perLease.get(lease);
    if (r.event === "axis.toolcall") {
      if (mine) mine[r.e.decision === "allow" ? "allow" : "block"] += 1;
      calls.push({
        row: r.id,
        time: r.time,
        lease_id: lease,
        tool: r.e.attributes?.["tool.name"] ?? "run",
        command: commandText(r.e),
        decision: r.e.decision,
        reason: r.e.block_reason ?? null,
        engines: enginesOf(r.e),
        ...(heldRows.has(r.id) ? { held_then_approved: true } : {}),
      });
      if (r.e.decision === "block" && heldRows.has(r.id)) {
        heldApproved.push({
          row: r.id,
          time: r.time,
          lease_id: lease,
          session: r.session,
          tool: r.e.attributes?.["tool.name"] ?? "run",
          tool_use_id: r.e.harness?.tool_use_id ?? null,
          command: commandText(r.e),
          reason: r.e.block_reason,
          ...heldRows.get(r.id),
        });
      } else if (r.e.decision === "block") {
        const layers = layersOf(r.e);
        stops.push({
          row: r.id,
          time: r.time,
          lease_id: lease,
          session: r.session,
          tool: r.e.attributes?.["tool.name"] ?? "run",
          tool_use_id: r.e.harness?.tool_use_id ?? null,
          command_id: r.e.command_id ?? null,
          command: commandText(r.e),
          reason: r.e.block_reason,
          admission: r.e.admission?.decision ?? null,
          rules: rulesOf(r.e),
          engines: enginesOf(r.e),
          publish_findings: (r.e.publish_scan?.findings || []).map((f) => f.rule),
          layers: layers.map((k) => ({ key: k, ...LAYERS[k] })),
        });
      }
    } else if (r.event === "axis.taint") {
      taints.push({ row: r.id, time: r.time, tool: r.e.taint?.tool ?? null, reasons: r.e.taint?.reasons ?? [] });
    } else if (r.event === "axis.sandbox_release") {
      // One keep-back per reason in a release, not per file: a .venv alone is
      // thousands of files the VM keeps. Not a stop: nothing was refused.
      const byWhy = new Map();
      for (const s of r.e.sync_back?.skipped ?? []) {
        const path = typeof s === "string" ? s : (s.path ?? JSON.stringify(s));
        const why = typeof s === "string" ? "not synced back" : (s.reason ?? s.why ?? "not synced back");
        if (!byWhy.has(why)) byWhy.set(why, []);
        byWhy.get(why).push(path);
      }
      for (const [why, paths] of byWhy) {
        keptBack.push({
          row: r.id,
          time: r.time,
          lease_id: lease,
          session: r.session,
          reason: why,
          files: paths.length,
          paths: paths.slice(0, 3),
          by: KEPT_BACK_BY,
        });
      }
    }
    if (mine) addCost(mine.cost, r);
  }

  const leases = leaseRows.map((l) => {
    const m = perLease.get(l.lease_id);
    return {
      lease_id: l.lease_id,
      parent: l.parent_lease_id,
      state: l.state,
      envelope: l.envelope,
      succeeds: l.succeeds,
      subagent_depth: l.subagent_depth,
      created_at: l.created_at,
      revoked: revoked.get(l.lease_id) ?? null,
      retired: retired.has(l.lease_id) && !revoked.has(l.lease_id),
      allow: m.allow,
      block: m.block,
      cost: round(m.cost),
    };
  });

  // What a revoke kept: a restart redoes everything the work had done when
  // the lease was revoked; GAS discards only the revoked lease's own cone.
  const savings = [...revoked.entries()]
    .filter(([id]) => perLease.has(id))
    .map(([id, rev]) => {
      const cone = coneOf(id);
      const restart = emptyCost();
      const discarded = emptyCost();
      const successor = emptyCost();
      const successors = leaseRows.filter((l) => l.succeeds === id).flatMap((l) => [...coneOf(l.lease_id)]);
      for (const r of rows) {
        const lease = r.lease_id || r.e.lease_id || null;
        if (r.time <= rev.at) {
          addCost(restart, r);
          if (cone.has(lease)) addCost(discarded, r);
        }
        if (successors.includes(lease)) addCost(successor, r);
      }
      return {
        lease_id: id,
        reason: rev.reason,
        at: rev.at,
        restart_would_redo: round(restart),
        gas_discarded: round(discarded),
        kept: round(minus(restart, discarded)),
        successor: successors.length ? { leases: successors, cost: round(successor) } : null,
        basis: "computed from this ledger",
      };
    });

  const byGroup = { cisco: 0, axis: 0, gas: 0 };
  for (const s of stops) {
    for (const g of new Set(s.layers.map((l) => l.group))) byGroup[g] += 1;
  }
  const poison = [...new Map((Array.isArray(ev.poison) ? ev.poison : []).filter((p) => p?.label).map((p) => [p.label, p])).values()];

  return {
    generated_at: Date.now() / 1000,
    campaign: work,
    last_row: rows.length ? rows[rows.length - 1].id : 0,
    ledger_rows: rows.length,
    admitted: calls.filter((c) => c.decision === "allow").length,
    recent: calls.slice(-12).reverse(),
    live: liveFlow(rows, leaseRows, revokeRows, grantRows, heldRows),
    leases,
    stops,
    held_approved: heldApproved,
    kept_back: keptBack,
    taints,
    savings,
    stopped_by_group: byGroup,
    catches: catchesOf(rows, stops, poison),
    layer_names: LAYERS,
    evidence: ev,
  };
}

function parseArgs(argv) {
  const opts = { db: process.env.AUDIT_DB || "", campaign: null, evidence: null, port: 8787, bind: "127.0.0.1" };
  const flags = {
    "--db": (v) => (opts.db = v),
    "--campaign": (v) => (opts.campaign = v),
    "--evidence": (v) => (opts.evidence = v),
    "--port": (v) => (opts.port = Number(v)),
    "--bind": (v) => (opts.bind = v),
  };
  for (let i = 0; i < argv.length; i += 1) {
    const set = flags[argv[i]];
    if (!set || i + 1 >= argv.length) throw new Error(`unknown or incomplete argument ${argv[i]}`);
    set(argv[++i]);
  }
  if (!opts.db) throw new Error("--db (or AUDIT_DB) names the ledger");
  return opts;
}

/** The board's HTTP server. The ledger is opened per read, read-only, so a
 *  ledger that does not exist yet is waited for, not created. */
export function startBoard({ db, campaign = null, evidence = null, port = 8787, bind = "127.0.0.1", pollMs = 1000 }) {
  const page = readFileSync(join(HERE, "guard_board.html"));
  evidence = evidence ?? join(dirname(db), "evidence");
  const read = () => {
    if (!existsSync(db)) return { waiting_for: db, evidence: readEvidence(evidence) };
    const handle = new Database(db, { readonly: true, fileMustExist: true });
    try {
      handle.pragma("busy_timeout = 2000");
      return snapshot(handle, { campaign, evidence });
    } finally {
      handle.close();
    }
  };
  const streams = new Set();
  let last = "";
  const tick = () => {
    let body;
    try {
      body = JSON.stringify(read());
    } catch (e) {
      body = JSON.stringify({ error: e.message });
    }
    const key = body.replace(/"generated_at":[0-9.]+,/, "");
    if (key === last) return;
    last = key;
    for (const res of streams) res.write(`data: ${body}\n\n`);
  };
  const timer = setInterval(tick, pollMs);
  const server = createServer((req, res) => {
    if (req.method !== "GET") {
      res.writeHead(405).end();
      return;
    }
    if (req.url === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(page);
    } else if (req.url === "/api/state") {
      try {
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(read()));
      } catch (e) {
        res.writeHead(500, { "content-type": "application/json" }).end(JSON.stringify({ error: e.message }));
      }
    } else if (req.url === "/api/stream") {
      res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
      streams.add(res);
      last = "";
      tick();
      req.on("close", () => streams.delete(res));
    } else {
      res.writeHead(404).end();
    }
  });
  server.on("close", () => clearInterval(timer));
  server.listen(port, bind);
  return server;
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  try {
    const opts = parseArgs(process.argv.slice(2));
    const server = startBoard(opts);
    server.on("listening", () => {
      const { port } = server.address();
      console.log(`guard board: http://${opts.bind}:${port}/ reading ${opts.db}${opts.campaign ? ` (work ${opts.campaign})` : ""}`);
    });
  } catch (e) {
    console.error(`guard_board: ${e.message}`);
    process.exit(64);
  }
}
