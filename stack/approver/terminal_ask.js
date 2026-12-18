// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The question `gas claude` asks in its own terminal when a held turn of its
// session is the developer's to approve (scripts/session_door.mjs). It is fed
// the approver's requester watch, as gas-ask watch reads it, and the keys of
// the host terminal while the question is up; it answers with approve or deny
// on the requester socket, where the kernel names the caller, as gas ask
// approve does. Nothing of it passes through the harness: the caller gives it
// the keys before the harness could see them, and none go on to the harness.
//
// One question at a time, the others waiting in the order they came. y
// approves; n or Enter denies. Esc or Ctrl-C, a timeout, or a detach leaves
// it pending, said on the bottom row with the command that decides it later.
// A decision made elsewhere takes the question down. A held turn that is an
// approver's is said in one line, once, up until it is decided. Keys within guardMs of the question
// going up are dropped: they were typed for the harness. Only a key read by
// itself answers: a paste, a mouse report or a burst of typing does not.

import { shown } from "./show.js";

const SHORT_REASONS = Object.freeze({
  not_a_plan: "only an approver decides it",
  self_approve_off: "this desk does not let you approve your own turns",
  row_approvers: "its catalog row does not say approver: self",
  not_self_row: "its catalog row does not say approver: self",
  beyond_limit: "it needs more than this desk lets you approve",
  beyond_row: "it needs more than its catalog row allows",
  beyond_request: "it needs more than your request asked for",
  held: "your request was held for an approver",
  floor_hold: "something besides its catalog row held it",
  floor_publish: "it sends work off this host",
  tainted: "the session has read untrusted content",
  session_held: "an approver put this work on hold",
});

const DOES = Object.freeze({
  WriteCapable: "This action modifies the filesystem.",
  ExecuteLocal: "This action runs commands on this desk.",
});

const WIDTH = 52;
// A line that says a turn waits: it comes while the harness's spinner runs, so
// it is drawn over it (NoticeBoard's pinMs) rather than waiting for a still screen.
// One that an approver decides stays until the decision: a hold can wait minutes.
const PINNED = Object.freeze({ pinMs: 30_000 });
const UNTIL_DECIDED = Object.freeze({ pinMs: Infinity });

/** Why a held turn is an approver's, in a few words. */
export function shortReason(code) {
  return SHORT_REASONS[code] ?? shown(String(code ?? "an approver decides it"));
}

function wrap(text, width) {
  const lines = [];
  let line = "";
  for (const word of text.split(" ")) {
    if (line && line.length + 1 + word.length > width) {
      lines.push(line);
      line = word;
    } else line = line ? `${line} ${word}` : word;
  }
  if (line) lines.push(line);
  return lines;
}

const listed = (names) => (names.length <= 1 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names.at(-1)}`);

/** The question's lines for a held turn (its listed form on the requester watch), for a terminal `cols` wide. */
export function promptLines(a, cols = 80) {
  const width = Math.max(20, Math.min(WIDTH, cols - 4));
  const env = shown(a.envelope ?? "?");
  const rows = (Array.isArray(a.labels) && a.labels.length ? a.labels : a.category ? [a.category] : []).map((r) => shown(r));
  const asked = typeof a.asked === "string" && a.asked.trim() ? shown(a.asked.trim()) : "";
  const wants = asked ? asked[0].toUpperCase() + asked.slice(1) : `(GAS was not sent the request's words; it asks for ${env})`;
  const rule = rows.length ? `The ${listed(rows)} catalog rule${rows.length > 1 ? "s require" : " requires"}` : "The catalog requires";
  return [
    `GAS: Approval required (Turn ${Number.isInteger(a.turn) ? a.turn : "?"})`,
    "",
    "Claude wants to:",
    ...wrap(wants, width).map((l) => `  ${l}`),
    "",
    "Why approval is needed:",
    ...(DOES[a.envelope] ? [`  ${DOES[a.envelope]}`] : []),
    ...wrap(`${rule} ${env} permission and your approval before proceeding.`, width).map((l) => `  ${l}`),
    "",
    `Permission: ${env}`,
    ...(rows.length ? [`Rule${rows.length > 1 ? "s" : ""}: ${rows.join(", ")}`] : []),
    "",
    "Approve? [y/N] ",
  ];
}

export class TerminalAsk {
  #session;
  #decide;
  #notify;
  #unnotify;
  #open;
  #cols;
  #timeoutMs;
  #guardMs;
  #now;
  #setTimer;
  #clearTimer;
  #queue = [];
  #current = null;
  #said = new Set();
  #ours = new Set();
  #approvers = new Map();
  #stopped = false;

  /**
   * session: this terminal's session; only its held turns are asked.
   * decide(msg): sends { op: "approve"|"deny", approval_id, reason? } on the requester socket, resolves with the reply.
   * notify(text, { pinMs, id }?): one line on the harness's bottom row; pinMs, drawn over a busy screen.
   * unnotify(id): takes down the line raised with id.
   * open({ onKeys, onResize }): takes the screen and the keys, returns { write(text), close() }.
   */
  constructor({ session, decide, notify, unnotify = () => {}, open, cols = () => 80, timeoutMs = 120_000, guardMs = 400, now = Date.now, setTimer = setTimeout, clearTimer = clearTimeout }) {
    this.#session = session;
    this.#decide = decide;
    this.#notify = notify;
    this.#unnotify = unnotify;
    this.#open = open;
    this.#cols = cols;
    this.#timeoutMs = timeoutMs;
    this.#guardMs = guardMs;
    this.#now = now;
    this.#setTimer = setTimer;
    this.#clearTimer = clearTimer;
  }

  /** Whether a question is up. */
  get asking() {
    return this.#current !== null;
  }

  /** One message of the requester watch. */
  message(m) {
    if (this.#stopped || !m || typeof m !== "object") return;
    if (m.type === "list_item" || m.type === "pending") this.#held(m.approval, m.approval?.self_approvable);
    else if (m.type === "held_for_approver") this.#held(m.approval, m.approval?.self_approvable === true ? "not_self_row" : m.approval?.self_approvable);
    else if (m.type === "settled") this.#settled(m);
  }

  /** Takes the question down, if one is up, and asks nothing more. */
  stop() {
    this.#stopped = true;
    this.#queue = [];
    if (this.#current) this.#close();
  }

  #held(a, verdict) {
    if (!a || a.kind !== "turn" || a.session !== this.#session || typeof a.approval_id !== "string") return;
    const id = a.approval_id;
    if (this.#said.has(id) || this.#current?.approval.approval_id === id || this.#queue.some((q) => q.approval_id === id)) return;
    if (verdict !== true) {
      this.#said.add(id);
      this.#approvers.set(id, a.turn);
      this.#notify(`turn ${a.turn} held for an approver: ${shortReason(verdict)}`, { ...UNTIL_DECIDED, id });
      return;
    }
    this.#queue.push(a);
    this.#next();
  }

  #settled(m) {
    const id = m.approval_id;
    if (this.#approvers.has(id)) {
      const turn = this.#approvers.get(id);
      this.#approvers.delete(id);
      this.#unnotify(id);
      this.#notify(`turn ${turn} ${shown(m.decision)}${m.approver ? ` by ${shown(m.approver)}` : ""}`, PINNED);
      return;
    }
    this.#queue = this.#queue.filter((q) => q.approval_id !== id);
    if (this.#current?.approval.approval_id !== id || this.#ours.has(id)) return;
    const a = this.#current.approval;
    this.#close();
    this.#said.add(id);
    const by = m.approver ? ` by ${shown(m.approver)}` : "";
    this.#notify(`turn ${a.turn} was ${shown(m.decision)}${by} while GAS asked you`);
    this.#next();
  }

  #next() {
    if (this.#stopped || this.#current || this.#queue.length === 0) return;
    const approval = this.#queue.shift();
    const current = { approval, since: this.#now(), sending: false, screen: null, timer: null };
    this.#current = current;
    current.screen = this.#open({ onKeys: (bytes) => this.#keys(current, bytes), onResize: () => this.#draw(current) });
    current.timer = this.#setTimer(() => this.#leavePending(current, "no answer in time"), this.#timeoutMs);
    this.#draw(current);
  }

  #draw(current) {
    if (this.#current !== current) return;
    current.screen.write(`\x1b[0m\x1b[H\x1b[2J\x1b[?25h${promptLines(current.approval, this.#cols()).join("\r\n")}`);
  }

  #close() {
    const current = this.#current;
    if (!current) return;
    this.#current = null;
    if (current.timer !== null) this.#clearTimer(current.timer);
    current.screen.close();
  }

  #leavePending(current, why) {
    if (this.#current !== current || current.sending) return;
    const id = current.approval.approval_id;
    this.#close();
    this.#said.add(id);
    this.#notify(`turn ${current.approval.turn} still held (${why}); decide it with: gas ask approve ${id}, or gas ask deny ${id}`, PINNED);
    this.#next();
  }

  #keys(current, bytes) {
    if (this.#current !== current || current.sending) return;
    if (this.#now() - current.since < this.#guardMs) return;
    const keys = Buffer.from(bytes).toString("latin1").replace(/\x1b\[[IO]/g, "");
    if (keys === "\x1b" || keys.includes("\x03")) return this.#leavePending(current, "you left the question");
    if (keys === "y" || keys === "Y") return this.#send(current, "approve");
    if (keys === "n" || keys === "N" || keys === "\r" || keys === "\n") return this.#send(current, "deny");
  }

  async #send(current, op) {
    current.sending = true;
    const id = current.approval.approval_id;
    const turn = current.approval.turn;
    current.screen.write(op === "approve" ? "y\r\n" : "n\r\n");
    this.#ours.add(id);
    let reply;
    try {
      reply = await this.#decide({ op, approval_id: id, ...(op === "deny" ? { reason: "denied in the gas claude terminal" } : {}) });
    } catch (e) {
      reply = { type: "error", error: e?.message || String(e) };
    }
    this.#said.add(id);
    if (this.#current === current) this.#close();
    if (reply?.type === "error") {
      this.#ours.delete(id);
      this.#notify(`turn ${turn}: the approver did not take your answer (${shown(reply.error)}); decide it with: gas ask ${op} ${id}`, PINNED);
    } else {
      this.#notify(op === "approve" ? `turn ${turn} approved by you` : `turn ${turn} denied by you`);
    }
    this.#next();
  }
}
