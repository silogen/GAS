// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The hold for Claude Code's own file tools in the session VM
// (GAS_NATIVE_FILE_TOOLS=staged). A response streams through as it comes
// until its first tool call; from there to its end it is held, so a GAS call
// that comes before a native write can still be split from it. Each native
// call (Read, Edit, Write) is judged. A refused one reaches Claude Code as a
// call to the gateway's native_denied tool, which answers with an error
// naming why; in every later request the original call is put back, in
// Claude Code's own form, so the model sees its call refused and the prompt
// cache keeps its prefix. A response that releases a native write and also
// calls a GAS tool has each GAS call refused the same way: the model makes it
// again once the writes are committed. While a verdict is awaited the
// stream's own ping events keep it alive, and a verdict not in by the ceiling
// is a refusal. native_denied is never offered to the model.
//
// A native Bash call (tool_plane/native_bash.js) is never released: the
// harness may start no process. With `runBash`, GAS runs it at the hold, in
// the response's order, each after the one before it has finished and its
// changes reached the view, and Claude Code gets a call to the gateway's
// native_bash tool, which hands back that result; in every later request the
// Bash call is put back in its own form. A Bash call that comes after any
// other call but a Bash GAS ran is refused (split): run at the hold it would
// run before the call it follows. A Bash call is not held to the ceiling once
// it starts: its receipt exists by then, so it is never told it did not run.

import { createHash } from "node:crypto";

import { NATIVE_FILE_TOOLS, NATIVE_FILE_WRITES, NATIVE_BASH_TOOL } from "../../shared/ingress.js";

const NATIVE_TOOLS = new Set(NATIVE_FILE_TOOLS);
const NATIVE_WRITES = new Set(NATIVE_FILE_WRITES);
const commandSha256 = (command) => `sha256:${createHash("sha256").update(command, "utf8").digest("hex")}`;

const PING = 'event: ping\ndata: {"type": "ping"}\n\n';

/** Claude Code's own form of a call, as it sends it back in later requests:
 *  it fills in Edit's replace_all first. */
export function claudeForm({ id, name, input }) {
  const filled = name === "Edit" && input && !("replace_all" in input) ? { replace_all: false, ...input } : input;
  return { type: "tool_use", id, name, input: filled ?? {} };
}

/** Server-sent events from text as it arrives, each with its raw text. */
export class SseParser {
  #pending = "";

  push(text) {
    this.#pending += text;
    const events = [];
    for (;;) {
      const end = /\r?\n\r?\n/.exec(this.#pending);
      if (!end) break;
      const raw = this.#pending.slice(0, end.index + end[0].length);
      this.#pending = this.#pending.slice(end.index + end[0].length);
      events.push(parseEvent(raw));
    }
    return events;
  }

  end() {
    const rest = this.#pending;
    this.#pending = "";
    return rest.trim() ? [parseEvent(rest)] : [];
  }
}

function parseEvent(raw) {
  let event = null;
  const data = [];
  for (const line of raw.split(/\r?\n/)) {
    if (line.startsWith("event:")) event = line.slice(6).trim();
    else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
  }
  let json = null;
  try {
    json = data.length ? JSON.parse(data.join("\n")) : null;
  } catch {
    /* kept as raw text */
  }
  return { raw, event, json };
}

const serialize = (event, json) => `${event.event ? `event: ${event.event}\n` : ""}data: ${JSON.stringify(json)}\n\n`;

/** The tool calls in a response's events, by block index. */
function callsIn(events) {
  const calls = new Map();
  for (const e of events) {
    const j = e.json;
    if (j?.type === "content_block_start" && j.content_block?.type === "tool_use") {
      calls.set(j.index, { index: j.index, id: j.content_block.id, name: j.content_block.name, json: "" });
    } else if (j?.type === "content_block_delta" && j.delta?.type === "input_json_delta" && calls.has(j.index)) {
      calls.get(j.index).json += j.delta.partial_json ?? "";
    }
  }
  for (const call of calls.values()) {
    try {
      call.input = call.json ? JSON.parse(call.json) : {};
    } catch {
      call.input = null;
    }
  }
  return [...calls.values()];
}

/**
 * @param {{
 *   deniedTool: string,                  // the name Claude Code calls native_denied by
 *   isGasCall: (name: string) => boolean, // a call to one of the gateway's own tools
 *   judge: (call: { id: string, name: string, input: object }) => Promise<{ allow: boolean, reason?: string }>,
 *   expired?: (call: object) => string,   // why a verdict not in by the ceiling refuses
 *   splitReason?: string,                 // why a GAS call beside a native write is refused
 *   ceilingMs?: number,
 *   pingEveryMs?: number,
 *   bashTool?: string,                   // the name Claude Code calls native_bash by
 *   runBash?: (call: { id: string, name: string, input: object }) => Promise<{ allow: boolean, reason?: string, ran?: boolean, command_sha256?: string, command_id?: string|null }>,
 *   bashSplitReason?: string,            // why a Bash call after another call is refused
 *   bashDisplay?: (input: object) => object, // what Claude Code shows for a Bash GAS ran
 *   duplicateReason?: string,            // why each call is refused when two in a response share an id
 * }} options
 *   runBash runs the call down the run path, or refuses it before; allow
 *   means it went down that path, ran says whether its command executed.
 */
export function createNativeHold({
  deniedTool,
  isGasCall,
  judge,
  expired = () => "GAS held this call for a decision that did not come in time. Make the same call again later.",
  splitReason = "This call was not run: it came in the same response as file edits, which are committed first. Make the same call again.",
  ceilingMs = 120_000,
  pingEveryMs = 5_000,
  bashTool = null,
  runBash = null,
  bashSplitReason = "This Bash call was not run: another call came before it in the response. Make this exact Bash call again, unchanged, in your next response.",
  bashDisplay = (input) => input,
  duplicateReason = "This call was not run: another call in the same response had its id. Make the calls again.",
}) {
  /** Each refused call by its id, in Claude Code's own form. */
  const denied = new Map();
  /** Each Bash call GAS ran (or took down the run path) by its id, in Claude Code's own form. */
  const answered = new Map();
  const isBash = (c) => c.name === NATIVE_BASH_TOOL;

  async function verdict(call) {
    if (!call.input) return { allow: false, reason: `The ${call.name} call was cut off, so GAS did not run it. Make the call again.` };
    let timer;
    const ceiling = new Promise((resolve) => {
      timer = setTimeout(() => resolve({ allow: false, reason: expired(call), expired: true }), ceilingMs);
    });
    try {
      const decided = await Promise.race([
        Promise.resolve()
          .then(() => judge({ id: call.id, name: call.name, input: call.input }))
          .catch((e) => ({ allow: false, reason: `GAS could not judge this call (${e?.message || e}), so it was not run.` })),
        ceiling,
      ]);
      const path = typeof decided?.path === "string" ? { path: decided.path } : {};
      return decided?.allow ? { allow: true, ...path } : { allow: false, reason: decided?.reason || "GAS refused this call.", expired: Boolean(decided?.expired), ...path };
    } finally {
      clearTimeout(timer);
    }
  }

  async function bashVerdict(call) {
    if (!runBash || !bashTool) return { allow: false, reason: "GAS does not run Bash for this session." };
    if (!call.input) return { allow: false, reason: `The ${call.name} call was cut off, so GAS did not run it. Make the call again.` };
    const out = await Promise.resolve()
      .then(() => runBash({ id: call.id, name: call.name, input: call.input }))
      .catch((e) => ({ allow: false, reason: `GAS could not run this call (${e?.message || e}).` }));
    if (!out?.allow) return { allow: false, reason: out?.reason || "GAS refused this call." };
    return {
      allow: true,
      bash: true,
      ran: out.ran === true,
      ...(out.command_id ? { command_id: out.command_id } : {}),
    };
  }

  /** Verdicts for a response's calls: each native call judged, each Bash
   *  call run in order, and each GAS call refused when a native write is
   *  released beside it. */
  async function decide(calls, ping) {
    const native = calls.filter((c) => NATIVE_TOOLS.has(c.name));
    const bash = calls.filter(isBash);
    const verdicts = new Map();
    // Verdicts are by id: with two calls on one id (or one with none), one
    // verdict would stand for another call, so none is judged or run.
    const ids = calls.map((c) => c.id);
    if (ids.some((id, i) => !id || ids.indexOf(id) !== i)) {
      for (const c of calls) {
        if (NATIVE_TOOLS.has(c.name) || isBash(c) || isGasCall(c.name)) verdicts.set(c.id, { allow: false, reason: duplicateReason });
      }
    } else {
      const pinging = (native.length || bash.length) && ping ? setInterval(ping, pingEveryMs) : null;
      try {
        const decided = await Promise.all(native.map(async (c) => [c.id, await verdict(c)]));
        for (const [id, v] of decided) verdicts.set(id, v);
        const ordered = [...calls].sort((a, b) => a.index - b.index);
        for (const c of bash) {
          const before = ordered.filter((o) => o.index < c.index);
          const inOrder = before.every((o) => isBash(o) && verdicts.get(o.id)?.ran === true);
          verdicts.set(c.id, inOrder ? await bashVerdict(c) : { allow: false, reason: bashSplitReason, split: true });
        }
      } finally {
        if (pinging) clearInterval(pinging);
      }
    }
    const writes = native.some((c) => NATIVE_WRITES.has(c.name) && verdicts.get(c.id).allow);
    for (const c of calls) {
      if (!verdicts.has(c.id) && writes && isGasCall(c.name)) verdicts.set(c.id, { allow: false, reason: splitReason, split: true });
    }
    for (const c of calls) {
      const v = verdicts.get(c.id);
      if (v && !v.allow) denied.set(c.id, claudeForm({ id: c.id, name: c.name, input: c.input ?? {} }));
      if (v?.bash) answered.set(c.id, claudeForm({ id: c.id, name: c.name, input: c.input ?? {} }));
    }
    return verdicts;
  }

  const summary = (calls, verdicts) =>
    calls
      .filter((c) => verdicts.has(c.id))
      .map((c) => {
        const v = verdicts.get(c.id);
        const native = NATIVE_TOOLS.has(c.name);
        const file = native && typeof c.input?.file_path === "string" ? { file_path: c.input.file_path } : {};
        return {
          id: c.id,
          name: c.name,
          ...file,
          ...(native && c.input ? { input: c.input } : {}),
          ...(v.path ? { path: v.path } : {}),
          allow: v.allow,
          ...(v.allow ? {} : { reason: v.reason }),
          ...(v.split ? { split: true } : {}),
          ...(v.expired ? { expired: true } : {}),
          ...(v.bash ? { ran: v.ran } : {}),
          ...(isBash(c) && typeof c.input?.command === "string" ? { command_sha256: commandSha256(c.input.command) } : {}),
          ...(v.command_id ? { command_id: v.command_id } : {}),
        };
      });

  const deniedInput = (call, v) => ({ tool: call.name, reason: v.reason });
  /** The block Claude Code gets in place of a call: native_denied for a
   *  refusal, native_bash for a Bash GAS ran. Null to release it as it came. */
  const replacement = (call, v) => {
    if (!v) return null;
    if (!v.allow) return { name: deniedTool, input: deniedInput(call, v) };
    if (v.bash) return { name: bashTool, input: bashDisplay(call.input) };
    return null;
  };

  return {
    denied,
    answered,

    /** A request on its way upstream: native_denied and native_bash out of
     *  the tools the model is offered, and each call they stand for put back
     *  in Claude Code's own form. Changes `body` in place. */
    prepareRequest(body) {
      let removed = 0;
      let restored = 0;
      const hidden = new Set([deniedTool, bashTool].filter(Boolean));
      if (Array.isArray(body?.tools)) {
        const before = body.tools.length;
        body.tools = body.tools.filter((t) => !hidden.has(t?.name));
        removed = before - body.tools.length;
      }
      const original = (b) => {
        if (b?.type !== "tool_use") return null;
        if (b.name === deniedTool) return denied.get(b.id) ?? null;
        if (bashTool && b.name === bashTool) return answered.get(b.id) ?? null;
        return null;
      };
      for (const m of Array.isArray(body?.messages) ? body.messages : []) {
        if (m?.role !== "assistant" || !Array.isArray(m.content)) continue;
        m.content = m.content.map((b) => {
          const was = original(b);
          if (!was) return b;
          restored += 1;
          return structuredClone(was);
        });
      }
      return { changed: removed > 0 || restored > 0, removed, restored };
    },

    /** Streams a response through, holding it from its first tool call.
     *  `chunks` is the upstream body; `write` sends text to Claude Code.
     *  Returns what Claude Code got and each judged call. */
    async relaySse(chunks, write) {
      const parser = new SseParser();
      const decoder = new TextDecoder();
      let raw = "";
      const send = (text) => {
        raw += text;
        write(text);
      };
      let holding = false;
      const held = [];
      const take = (event) => {
        const j = event.json;
        if (!holding && j?.type === "content_block_start" && j.content_block?.type === "tool_use") holding = true;
        if (holding) held.push(event);
        else send(event.raw);
      };
      for await (const chunk of chunks) {
        for (const event of parser.push(typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true }))) take(event);
      }
      for (const event of parser.push(decoder.decode())) take(event);
      for (const event of parser.end()) take(event);
      if (!holding) return { raw, calls: [] };

      const calls = callsIn(held);
      const verdicts = await decide(calls, () => send(PING));
      const replaced = new Map(
        calls.map((c) => [c.index, { call: c, with: replacement(c, verdicts.get(c.id)) }]).filter(([, r]) => r.with),
      );
      for (const e of held) {
        const j = e.json;
        const r = j && replaced.get(j.index);
        if (!r) {
          send(e.raw);
        } else if (j.type === "content_block_start") {
          send(serialize(e, { ...j, content_block: { type: "tool_use", id: r.call.id, name: r.with.name, input: {} } }));
          const delta = { type: "content_block_delta", index: j.index, delta: { type: "input_json_delta", partial_json: JSON.stringify(r.with.input) } };
          send(serialize({ event: "content_block_delta" }, delta));
        } else if (j.type === "content_block_delta") {
          /* the replaced call's own input stays held */
        } else {
          send(e.raw);
        }
      }
      return { raw, calls: summary(calls, verdicts) };
    },

    /** The same for a whole (non-streamed) message. */
    async relayJson(message) {
      const blocks = Array.isArray(message?.content) ? message.content : [];
      const calls = blocks.map((b, index) => ({ b, index })).filter(({ b }) => b?.type === "tool_use").map(({ b, index }) => ({ index, id: b.id, name: b.name, input: b.input ?? {} }));
      if (!calls.length) return { message, calls: [] };
      const verdicts = await decide(calls, null);
      const content = blocks.map((b) => {
        const r = b?.type === "tool_use" ? replacement({ ...b, input: b.input ?? {} }, verdicts.get(b.id)) : null;
        return r ? { type: "tool_use", id: b.id, name: r.name, input: r.input } : b;
      });
      return { message: { ...message, content }, calls: summary(calls, verdicts) };
    },
  };
}
