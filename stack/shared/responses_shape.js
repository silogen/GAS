// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Where an OpenAI Responses API request keeps what the gateway governs
// (POST /v1/responses; gateway/inference_plane/wires.js), with the members
// of shared/ingress.js's MESSAGE_SHAPES:
//
//   tools    `tools`: plain ones (function, custom), and namespaces whose
//            `tools` hold plain ones (Codex puts each MCP server's tools in
//            one, mcp__<server>). Every other type is the provider's own
//            (web_search, file_search, code_interpreter, computer use,
//            image_generation, remote mcp, local_shell, ...). Each tool is
//            seen as an entry with its namespace, so the gateway's are kept
//            inside their namespace and a namespace left empty goes.
//   calls    `input` items: function_call and custom_tool_call (with their
//            namespace), and any other *_call item, which the provider or the
//            harness ran without a tool the gateway serves.
//   results  `input` items *_output with a call_id: `output` text, or the
//            text parts of an output list.

import { ingressDigest } from "./ingress.js";

const PLAIN = new Set(["function", "custom"]);
const CALLED = new Set(["function_call", "custom_tool_call"]);

/** A namespaced name as Codex joins it for its hooks: mcp__axis + run is
 *  mcp__axis__run. */
export function joinNamespace(namespace, name) {
  return namespace ? `${String(namespace).replace(/_+$/, "")}__${String(name ?? "").replace(/^_+/, "")}` : String(name ?? "");
}

function entries(body) {
  if (!Array.isArray(body?.tools)) return null;
  const out = [];
  for (const t of body.tools) {
    if (t?.type === "namespace" && Array.isArray(t.tools)) {
      for (const inner of t.tools) out.push({ tool: inner, namespace: String(t.name ?? "") });
    } else {
      out.push({ tool: t, namespace: null });
    }
  }
  return out;
}

function setEntries(body, kept) {
  const keep = new Set(kept.map((e) => e.tool));
  const out = [];
  for (const t of body.tools) {
    if (t?.type === "namespace" && Array.isArray(t.tools)) {
      const inner = t.tools.filter((x) => keep.has(x));
      if (inner.length) out.push(inner.length === t.tools.length ? t : { ...t, tools: inner });
    } else if (keep.has(t)) {
      out.push(t);
    }
  }
  body.tools = out;
}

const nameOf = (e) => String(e?.tool?.name ?? "");
const isPlain = (e) => e.namespace !== null || PLAIN.has(e?.tool?.type);

function textOf(output) {
  if (typeof output === "string") return output;
  if (!Array.isArray(output)) return "";
  return output
    .map((p) => (typeof p === "string" ? p : p && typeof p.text === "string" ? p.text : ""))
    .filter(Boolean)
    .join("\n");
}

function toolUses(body) {
  const out = [];
  for (const item of Array.isArray(body?.input) ? body.input : []) {
    const type = String(item?.type ?? "");
    if (CALLED.has(type)) {
      const namespace = item.namespace == null ? null : String(item.namespace);
      out.push({ id: item.call_id ?? item.id ?? null, name: String(item.name ?? ""), namespace, label: joinNamespace(namespace, item.name), provider: false });
    } else if (type.endsWith("_call")) {
      out.push({ id: item.call_id ?? item.id ?? null, name: String(item.name ?? type), namespace: null, label: String(item.name ?? type), provider: true });
    }
  }
  return out;
}

function toolResults(body) {
  const items = Array.isArray(body?.input) ? body.input : [];
  const names = new Map();
  for (const u of toolUses(body)) if (u.id) names.set(u.id, u.label);
  const out = [];
  items.forEach((item, i) => {
    const type = String(item?.type ?? "");
    if (!type.endsWith("_output") || item.call_id == null) return;
    const text = textOf(item.output);
    out.push({ ref: { item: i }, tool_use_id: item.call_id, tool: names.get(item.call_id) ?? null, text, digest: ingressDigest(text) });
  });
  return out;
}

/** Fields that leave part of the conversation with the provider, where the
 *  gateway cannot screen it: refused, not stripped, in the governed modes. */
export const HELD_UPSTREAM_FIELDS = Object.freeze(["previous_response_id", "conversation"]);

export const RESPONSES_SHAPE = Object.freeze({
  providerFields: Object.freeze(["background", "prompt"]),
  serverSideFields: Object.freeze(["background", "prompt"]),
  tools: entries,
  setTools: setEntries,
  toolName: nameOf,
  toolLabel: (e) => (e.namespace !== null ? joinNamespace(e.namespace, nameOf(e)) : String(e?.tool?.name ?? e?.tool?.type ?? "")),
  toolNamespace: (e) => e.namespace,
  toolType: (e) => (e.namespace !== null ? "namespace" : e?.tool?.type),
  isProviderTool: (e) => !isPlain(e),
  isServerTool: (e) => !isPlain(e),
  toolUses,
  toolResults,
  replaceResult: (body, ref, notice) => {
    body.input[ref.item] = { ...body.input[ref.item], output: notice };
  },
  heldUpstream: (body) => HELD_UPSTREAM_FIELDS.filter((f) => body && typeof body === "object" && body[f] != null),
});
