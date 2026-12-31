// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Planning in GAS: the agent proposes, GAS authorizes. Whatever the harness,
// a plan reaches the unified gateway (the submit_plan tool, or the gateway's
// permission tool standing in for a harness's own ExitPlanMode), is kept
// beside the ledger under its digest, and goes to GAS's approver. An approved
// plan is what mints the turn's execution lease, with the envelope the plan
// asks for and the plan's digest on the lease row (cited on every call under
// it). A question to the user goes the same way and comes back as the user's
// answer. Nothing here grants anything itself.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { PLAN_MAX_CHARS } from "../approver/server.js";

export { PLAN_MAX_CHARS };

/** The envelopes a plan may ask for. */
export const PLAN_NEEDS = Object.freeze(["ExecuteLocal", "WriteCapable"]);
export const QUESTION_MAX_CHARS = 2000;
export const MAX_OPTIONS = 8;
export const MAX_QUESTIONS = 4;
// The approver reads a request as one JSON line of at most 64 KiB, and a line
// longer than that closes the gateway's connection with every request on it
// (approver/protocol.js); the plan's escaped text must leave room.
const PLAN_WIRE_CHARS = 48 * 1024;

/** Where plans are kept: GAS_PLANS_DIR, or <AUDIT_DB>.plans, beside the ledger and outside every lease. */
export function plansDir(auditDb, env = {}) {
  return String(env.GAS_PLANS_DIR || "").trim() || `${auditDb || "./audit.db"}.plans`;
}

export const digestOf = (text) => `sha256:${createHash("sha256").update(String(text), "utf8").digest("hex")}`;

/** Keep the plan under its digest (mode 600), once. */
export function storePlan(dir, text) {
  const digest = digestOf(text);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const path = join(dir, `${digest.slice("sha256:".length)}.md`);
  if (!existsSync(path)) {
    const tmp = `${path}.${process.pid}.tmp`;
    writeFileSync(tmp, text, { mode: 0o600 });
    renameSync(tmp, path);
  }
  return { digest, bytes: Buffer.byteLength(text, "utf8"), path };
}

/** A plan's arguments, or why they cannot be submitted. */
export function planArgs({ plan, needs } = {}) {
  const text = typeof plan === "string" ? plan : "";
  if (!text.trim()) return { error: "a plan needs its text" };
  if (text.length > PLAN_MAX_CHARS || JSON.stringify(text).length > PLAN_WIRE_CHARS) {
    return { error: `a plan is at most ${PLAN_MAX_CHARS} characters, and ${PLAN_WIRE_CHARS} once escaped` };
  }
  const want = needs ?? "ExecuteLocal";
  if (!PLAN_NEEDS.includes(want)) return { error: `needs is ${PLAN_NEEDS.join(" or ")}` };
  return { text, needs: want };
}

/** A question's arguments, or why it cannot be asked. */
export function questionArgs({ question, options, header } = {}) {
  const text = typeof question === "string" ? question.trim() : "";
  if (!text) return { error: "a question needs its text" };
  if (text.length > QUESTION_MAX_CHARS) return { error: `a question is at most ${QUESTION_MAX_CHARS} characters` };
  const opts = (Array.isArray(options) ? options : [])
    .map((o) => (typeof o === "string" ? o : o?.label))
    .filter((o) => typeof o === "string" && o.trim())
    .map((o) => o.slice(0, 200))
    .slice(0, MAX_OPTIONS);
  return { question: text, options: opts, header: typeof header === "string" ? header.slice(0, 64) : null };
}

/** What the agent is told about its plan. */
export function planMessage(r) {
  switch (r.outcome) {
    case "approved":
      if (r.outside) return `Approved by ${r.approver}, but the plan (${r.plan_digest}) cannot be carried out: ${r.outside}.`;
      return `Approved by ${r.approver}: the plan (${r.plan_digest}) runs under a new ${r.envelope} lease (${r.lease_id}). Carry it out.`;
    case "denied":
      return `Not approved${r.approver ? ` by ${r.approver}` : ""}${r.reason ? `: ${r.reason}` : ""}. The turn keeps its lease; do not act on the plan.`;
    case "expired":
      return `No decision in time. The plan (${r.plan_digest}) is recorded; the turn keeps its lease.`;
    case "unavailable":
      return `No approver can be reached, so nothing can approve the plan. It is recorded (${r.plan_digest}); the turn keeps its lease.`;
    case "vetoed":
      return `DefenseClaw vetoed this turn's request, and a veto cannot be approved. The plan is recorded (${r.plan_digest}); the turn keeps its lease.`;
    case "stale":
      return "The plan was approved after the turn or its lease had changed, or after more content tainted the session; nothing changed. Submit it again if it still stands.";
    case "changes_changed":
      return "The plan was approved with a clear of the taint, but the work's files changed after the approver was shown them; nothing changed. Submit it again if it still stands.";
    case "changes_unread":
      return "The plan was approved with a clear of the taint, but the work's files could not be compared for the approver; nothing changed. Submit it again if it still stands.";
    case "mint_failed":
      return "The plan was approved, but no execution lease could be minted; the turn keeps its lease.";
    default:
      return r.error ?? "The plan could not be submitted.";
  }
}

export const NO_PLAN =
  "GAS approves the plan it is given, and this call carried none. Submit the plan with mcp__axis__submit_plan, " +
  "which plan mode allows; once it is approved, ExitPlanMode goes through. Until then the turn keeps its lease.";

/** What the agent is told about its question. */
export function questionMessage(r) {
  if (r.decision === "answered") return r.answer;
  if (r.decision === "unavailable") return "No one can be reached to answer. Go on without an answer, or stop and report.";
  if (r.decision === "expired") return "No answer in time. Go on without an answer, or stop and report.";
  if (r.decision === "denied") return `The user declined to answer${r.reason ? `: ${r.reason}` : ""}.`;
  return r.error ?? "The question could not be asked.";
}

/**
 * Claude Code's --permission-prompt-tool: GAS answers the two prompts that
 * need a person (ExitPlanMode's plan approval, AskUserQuestion's questions)
 * through its approver, and denies every other prompt. `submit` and `ask` are
 * the gateway's own submitPlan and askUser; `approved` says whether the turn's
 * lease is a plan's approved through submit_plan, as Claude Code 2.1.317's
 * ExitPlanMode carries no plan text.
 */
export async function answerPermission({ tool_name, input } = {}, { submit, ask, approved = () => false }) {
  if (tool_name === "ExitPlanMode") {
    // GAS approves only the text the call carries, or lets plan mode end on a
    // plan it has approved already.
    if (typeof input?.plan !== "string" || !input.plan.trim()) {
      return approved() ? { behavior: "allow", updatedInput: {} } : { behavior: "deny", message: NO_PLAN };
    }
    const r = await submit({ plan: input.plan }, { via: "ExitPlanMode" });
    // An approval grants a lease in GAS and nothing in the harness: whatever
    // else the call asks for (Claude Code's allowedPrompts) is not passed back.
    return r.outcome === "approved" && !r.outside
      ? { behavior: "allow", updatedInput: { plan: input.plan } }
      : { behavior: "deny", message: planMessage(r) };
  }
  if (tool_name === "AskUserQuestion") {
    const questions = Array.isArray(input?.questions) ? input.questions.slice(0, MAX_QUESTIONS) : [];
    if (!questions.length) return { behavior: "deny", message: "No question to ask." };
    const answers = {};
    for (const q of questions) {
      const r = await ask({ question: q?.question, options: q?.options, header: q?.header }, { via: "AskUserQuestion" });
      if (r.decision !== "answered") return { behavior: "deny", message: questionMessage(r) };
      answers[q.question] = r.answer;
    }
    return { behavior: "allow", updatedInput: { ...input, answers } };
  }
  return { behavior: "deny", message: `GAS answers only ExitPlanMode and AskUserQuestion here; ${tool_name || "this tool"} stays closed.` };
}
