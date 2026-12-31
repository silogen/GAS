// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The architecture map arch_live draws, and where each ledger event goes on
// it. The map is the static layer: GAS's components, the paths between them
// and the source files behind each one. route() is the live layer: it turns
// one ledger row into the hops that row took across the map, its status and a
// short summary.
//
// route() reads the row and returns only what the page shows. It never returns
// the row itself, so nothing the page does not draw leaves the ledger.

const W = 170;
const H = 54;

/** Components. x/y are the centre in the page's 1320x760 view. */
export const NODES = [
  { id: "door", label: "Session door", sub: "who started the session", x: 110, y: 110, src: ["gateway/session_door.js", "scripts/session_door.mjs"], about: "Starts a session for the user the kernel names (SO_PEERCRED) and hands out the session's token." },
  { id: "harness", label: "Agent harness", sub: "Claude Code · gaia · MCP host", x: 110, y: 350, src: ["harness/releases.json", "shared/harness_launch.js", "gateway/mcp_stdio_bridge.js"], about: "The coding agent. Its own tools are off; it acts only through the gateway's run tool and calls models only through the gateway." },
  { id: "approver", label: "Approver", sub: "gas-approve", x: 110, y: 590, src: ["approver/server.js", "approver/gas-approve.mjs"], about: "A person approves what the catalog holds for one: a turn above what the classifier allows, a push, a pull request, packages." },
  { id: "gateway", label: "Unified gateway", sub: "one daemon · :13400", x: 320, y: 350, src: ["gateway/unified_server.js", "gateway/run_unified.sh"], about: "One daemon serving model calls over HTTP and the run tool over MCP-over-HTTP, sharing one ledger, lease and identity." },
  { id: "inference", label: "Inference plane", sub: "/v1/messages", x: 530, y: 200, src: ["gateway/inference_plane/server.js", "gateway/inference_plane/sqlite_events.js"], about: "Forwards each model call to Lemonade or the frontier and records llm.request." },
  { id: "toolplane", label: "Tool plane", sub: "MCP run", x: 530, y: 500, src: ["gateway/tool_plane/run_handler.js", "gateway/tool_plane/sqlite_events.js"], about: "The one way the agent touches the machine: each run call is admitted, sandboxed and recorded as axis.toolcall." },
  { id: "classify", label: "Turn classifier", sub: "envelope per turn", x: 760, y: 60, src: ["gateway/inference_plane/turn_classify.js"], about: "Classifies each new user turn into an envelope (ReadOnly, ExecuteLocal, WriteCapable); the broker mints that turn's lease." },
  { id: "ingress", label: "Ingress screen", sub: "tool results · taint", x: 760, y: 140, src: ["gateway/inference_plane/ingress_screen.js", "shared/ingress.js"], about: "Screens each tool result before it reaches the model; outside or flagged content taints the session." },
  { id: "router", label: "Semantic router", sub: "consult-only", x: 760, y: 230, src: ["gateway/inference_plane/router.js"], about: "Picks local or frontier per prompt. Fail-open: off, down or no frontier key keeps the call local." },
  { id: "lemonade", label: "Lemonade", sub: "local model · APU", x: 990, y: 170, src: ["lemonade/run_lemonade.sh"], about: "Serves the local model on :13305." },
  { id: "frontier", label: "Frontier model", sub: "Anthropic-compatible", x: 990, y: 280, src: [], about: "The paid model, reached only when the router escalates and a frontier key is set, or under LEMON_FORCE_FRONTIER." },
  { id: "device", label: "Device sampler", sub: "GPU · NPU · power", x: 1210, y: 170, src: ["gateway/device_daemon.js", "gateway/inference_plane/device_sampler.js", "gateway/inference_plane/gpu.js"], about: "Samples the APU; a local call's llm.request carries its GPU block." },
  { id: "admission", label: "Admission", sub: "AMD rules", x: 760, y: 420, src: ["gateway/tool_plane/admission.js", "shared/admission/amd_rules.js", "shared/admission/combined.js"], about: "Judges each call before the broker commits it. A refused call never reaches AXIS." },
  { id: "defenseclaw", label: "DefenseClaw", sub: "second policy engine", x: 990, y: 400, src: ["shared/admission/defenseclaw.js"], about: "Cisco DefenseClaw with the AMD rule pack; the stricter verdict of it and the AMD rules is enforced." },
  { id: "broker", label: "Broker", sub: "leases · receipts", x: 760, y: 520, src: ["gateway/tool_plane/broker.js", "broker/server.js", "shared/lease_authority.js"], about: "The only lease-authority writer: mints the work root and each turn's child lease, issues the run receipt AXIS redeems." },
  { id: "microvm", label: "Session microVM", sub: "Firecracker", x: 990, y: 520, src: ["gateway/tool_plane/session_sandbox.js", "isolation_sandbox/README.md"], about: "One microVM per session; AXIS enforces inside it." },
  { id: "axis", label: "AXIS sandbox", sub: "Landlock · seccomp · netns", x: 1210, y: 520, src: ["gateway/tool_plane/axis.js"], about: "Runs every call under the acting lease's policy. A denied syscall makes the command fail; it is contained, not refused." },
  { id: "outside", label: "Outside tools", sub: "MCP · web fetch · search", x: 530, y: 620, src: ["gateway/outside_mcp.js", "gateway/web_fetch.js", "gateway/web_search.js", "mcp_launcher/launcherd.mjs"], about: "Outside MCP servers and the web, reached only through the gateway; what goes out is checked, what comes back taints." },
  { id: "credproxy", label: "Credential proxy", sub: "GitHub App", x: 990, y: 640, src: ["scripts/credential_proxy_server.mjs", "gateway/pull_request.js"], about: "Holds the GitHub credential the agent never sees; pushes what was exported and opens approved pull requests." },
  { id: "ledger", label: "SQLite ledger", sub: "hash-chained events", x: 320, y: 700, src: ["shared/sqlite_sink.js", "TELEMETRY_CONTRACT.md"], about: "Every event both planes record, each row chained to the last by prev_hash." },
  { id: "witness", label: "Witness", sub: "signed checkpoints", x: 110, y: 700, src: ["witness/witnessd.mjs", "shared/ledger_checkpoint.js"], about: "Countersigns ledger checkpoints so a rewritten history shows." },
  { id: "splunk", label: "Splunk", sub: "searchable copy", x: 760, y: 700, src: ["splunk/ship_ledger.mjs"], about: "A copy of the ledger's committed events in Splunk." },
].map((n) => ({ ...n, w: W, h: H }));

/** Boxes drawn behind nodes. */
export const GROUPS = [
  { id: "daemon", label: "unified_server.js — one process", x: 235, y: 20, w: 620, h: 545 },
];

/** Paths, from the side that starts the exchange (a) to the side it asks (b);
 *  label says what a asks of b. kind "data" is a copy or a sample, drawn
 *  dashed; via bends the line around the boxes between its ends. An event can
 *  run either way along a path: against it is the answer. */
export const EDGES = [
  ["door", "gateway", "start session"],
  ["harness", "gateway", "model call · run"],
  ["gateway", "inference", "/v1/messages"],
  ["gateway", "toolplane", "MCP run"],
  ["inference", "classify", "classify turn"],
  ["inference", "ingress", "screen result"],
  ["inference", "router", "which tier?"],
  ["inference", "lemonade", "local model"],
  ["inference", "frontier", "escalate", "call", [[640, 300]]],
  ["classify", "broker", "mint turn lease", "call", [[875, 60], [875, 505]]],
  ["ingress", "defenseclaw", "scan"],
  ["toolplane", "admission", "admit?"],
  ["admission", "defenseclaw", "judge"],
  ["admission", "broker", "commit · receipt"],
  ["broker", "approver", "approve?"],
  ["broker", "microvm", "exec in VM"],
  ["broker", "axis", "exec on host"],
  ["microvm", "axis", "exec"],
  ["toolplane", "outside", "outside call"],
  ["broker", "credproxy", "push · open PR"],
  ["gateway", "ledger", "append", "data"],
  ["ledger", "witness", "checkpoint", "data"],
  ["ledger", "splunk", "ship copy", "data"],
  ["device", "lemonade", "sample GPU", "data"],
].map(([a, b, label, kind = "call", via = []]) => ({ a, b, label, kind, via }));

const EDGE_KEYS = new Set(EDGES.flatMap(({ a, b }) => [`${a}>${b}`, `${b}>${a}`]));

/** Whether a hop runs along a drawn edge, either way. */
export function isEdge(from, to) {
  return EDGE_KEYS.has(`${from}>${to}`);
}

export const STATUS = Object.freeze({
  ok: "ok",
  contained: "contained",
  failed: "failed",
  refused: "refused",
  held: "held",
  taint: "taint",
  info: "info",
});

const CMD_CHARS = 120;

function clip(s, n) {
  const t = String(s ?? "");
  return t.length > n ? `${t.slice(0, n - 1)}…` : t;
}

/** The command as the ledger redacted it, as one line. */
function commandLine(argv) {
  if (!Array.isArray(argv) || !argv.length) return null;
  const body = argv.length >= 3 && argv[0] === "bash" && argv[1] === "-c" ? argv.slice(2).join(" ") : argv.join(" ");
  return clip(body.replace(/\s+/g, " ").trim(), CMD_CHARS);
}

function isPush(argv) {
  const line = Array.isArray(argv) ? argv.join(" ") : "";
  return /\bgit\b[^|;&]*\bpush\b/.test(line);
}

function toolcall(e) {
  const hops = [["harness", "gateway"], ["gateway", "toolplane"], ["toolplane", "admission"]];
  const engine = e.admission?.engine ?? null;
  if (String(engine?.name ?? "").includes("defenseclaw")) hops.push(["admission", "defenseclaw"], ["defenseclaw", "admission"]);
  const admission = e.admission?.decision ?? null;
  const cmd = commandLine(e.command?.argv_redacted);
  const detail = {
    cmd,
    envelope: e.envelope ?? null,
    outcome: e.outcome ?? null,
    exit: e.result?.exit ?? null,
    ms: e.result?.duration_ms ?? null,
    engine: engine?.name ?? null,
    reason: engine?.reason ?? e.admission?.reason ?? e.block_reason ?? null,
    sandbox: e.sandbox?.backend ?? null,
  };
  if (admission === "refuse" || e.decision === "block") {
    return { status: STATUS.refused, hops, label: `refused: ${cmd ?? "run"}`, detail };
  }
  if (admission && admission !== "admit") {
    hops.push(["admission", "broker"], ["broker", "approver"]);
    return { status: STATUS.held, hops, label: `held for approval: ${cmd ?? "run"}`, detail };
  }
  hops.push(["admission", "broker"]);
  if (e.sandbox?.backend) hops.push(["broker", "microvm"], ["microvm", "axis"]);
  else hops.push(["broker", "axis"]);
  if (isPush(e.command?.argv_redacted)) hops.push(["broker", "credproxy"]);
  const status =
    e.outcome === "ok" ? STATUS.ok : e.outcome === "sandbox_error" || e.decision === "deny" ? STATUS.contained : STATUS.failed;
  return { status, hops, label: cmd ?? "run", detail };
}

function llmRequest(e) {
  const hops = [["harness", "gateway"], ["gateway", "inference"]];
  const r = e.routing ?? null;
  const tier = r?.tier ?? null;
  const detail = {
    tier,
    model: e.request?.model ?? null,
    in: e.result?.prompt_tokens ?? null,
    out: e.result?.completion_tokens ?? null,
    ms: e.result?.duration_ms ?? null,
    fallback: r?.fallback_reason ?? null,
    router: r?.enabled ? (r.reachable ? "answered" : "unreachable") : null,
    gpu_w: e.gpu?.power_avg_w ?? null,
    gpu_j: e.gpu?.energy_joules ?? null,
    refusal: e.request?.refusal ?? null,
  };
  if (e.decision === "refused" || e.decision === "block") {
    return { status: STATUS.refused, hops, label: `model call refused${detail.refusal ? `: ${detail.refusal}` : ""}`, detail };
  }
  if (r?.enabled) hops.push(["inference", "router"], ["router", "inference"]);
  if (tier === "frontier" || tier === "responses") hops.push(["inference", "frontier"]);
  else hops.push(["inference", "lemonade"]);
  if (e.gpu) hops.push(["lemonade", "device"]);
  const tokens = detail.in != null || detail.out != null ? ` ${detail.in ?? "?"}→${detail.out ?? "?"} tok` : "";
  const status = e.decision === "allow" ? STATUS.ok : STATUS.failed;
  return { status, hops, label: `${tier ?? "local"} · ${clip(detail.model ?? "model", 40)}${tokens}`, detail };
}

function approval(e) {
  const a = e.approval ?? {};
  const decided = e.event.endsWith(".decided");
  const approved = (a.decision ?? e.decision) === "approved";
  const what = a.kind ?? e.category ?? e.envelope ?? "";
  if (decided) {
    return {
      status: approved ? STATUS.ok : STATUS.refused,
      hops: [["approver", "broker"]],
      label: `approval ${approved ? "granted" : "denied"}${what ? `: ${what}` : ""}`,
      detail: { approver: a.approver ?? e.approver ?? null },
    };
  }
  if (e.event.endsWith(".pending")) {
    return { status: STATUS.held, hops: [["broker", "approver"]], label: `waiting for approver${what ? `: ${what}` : ""}`, detail: {} };
  }
  return { status: STATUS.info, hops: [["approver", "broker"]], label: e.event.slice("axis.".length), detail: {} };
}

/** [prefix, handler] in order; the first match wins. */
const RULES = [
  ["axis.toolcall.intent", () => ({ status: STATUS.info, hops: [["toolplane", "admission"], ["admission", "broker"]], label: "broker committed a call" })],
  ["axis.toolcall", toolcall],
  ["llm.request", llmRequest],
  ["llm.turn_classified", (e) => ({
    status: STATUS.info,
    hops: [["gateway", "inference"], ["inference", "classify"], ["classify", "broker"]],
    label: `turn ${e.turn ?? "?"} → ${e.envelope ?? "?"}${e.approval && e.approval !== "allow" ? ` (${e.approval})` : ""}`,
    detail: { envelope: e.envelope ?? null, category: e.category ?? null },
  })],
  ["llm.ingress", (e) => {
    const i = e.ingress ?? {};
    const withheld = Boolean(i.withheld);
    const taint = Array.isArray(i.taint) ? i.taint : [];
    const hops = [["gateway", "inference"], ["inference", "ingress"]];
    if (i.consult) hops.push(["ingress", "defenseclaw"]);
    return {
      status: withheld || taint.length ? STATUS.taint : STATUS.info,
      hops,
      label: `${withheld ? "withheld" : taint.length ? `tainted (${taint.join(", ")})` : "screened"}: ${i.tool ?? "tool result"}`,
      detail: { tool: i.tool ?? null, source: i.source_class ?? null },
    };
  }],
  ["axis.taint", () => ({ status: STATUS.taint, hops: [["inference", "ingress"]], label: "session tainted" })],
  ["axis.approval", approval],
  ["axis.outside", (e) => ({ status: STATUS.info, hops: [["gateway", "toolplane"], ["toolplane", "outside"]], label: e.event.slice("axis.".length) })],
  ["axis.fetch", (e) => ({ status: STATUS.info, hops: [["gateway", "toolplane"], ["toolplane", "outside"]], label: `web fetch${e.fetch?.host ? `: ${e.fetch.host}` : ""}` })],
  ["axis.search", () => ({ status: STATUS.info, hops: [["gateway", "toolplane"], ["toolplane", "outside"]], label: "web search" })],
  ["axis.registry_call", () => ({ status: STATUS.info, hops: [["gateway", "toolplane"], ["toolplane", "outside"]], label: "package registry" })],
  ["axis.pull_request", () => ({ status: STATUS.info, hops: [["toolplane", "admission"], ["admission", "broker"], ["broker", "credproxy"]], label: "pull request" })],
  ["axis.publish_grant", (e) => ({
    status: e.admission?.decision === "refuse" ? STATUS.refused : STATUS.ok,
    hops: [["broker", "credproxy"]],
    label: `publish grant${e.admission?.reason ? `: ${e.admission.reason}` : ""}`,
  })],
  ["axis.sandbox_release", () => ({ status: STATUS.info, hops: [["microvm", "broker"]], label: "sandbox released" })],
  ["axis.sandbox_sync_failed", () => ({ status: STATUS.failed, hops: [["microvm", "broker"]], label: "sandbox sync failed" })],
  ["axis.model_auth_denied", () => ({ status: STATUS.refused, hops: [["harness", "gateway"]], label: "model call without the session token" })],
  ["axis.session_door", () => ({ status: STATUS.info, hops: [["door", "gateway"]], label: "session door" })],
  ["axis.session_start", () => ({ status: STATUS.info, hops: [["door", "gateway"], ["gateway", "toolplane"]], label: "tool plane session started" })],
  ["axis.session_end", () => ({ status: STATUS.info, hops: [["gateway", "toolplane"]], label: "tool plane session ended" })],
  ["llm.session_start", () => ({ status: STATUS.info, hops: [["gateway", "inference"]], label: "inference session started" })],
  ["llm.session_end", () => ({ status: STATUS.info, hops: [["gateway", "inference"]], label: "inference session ended" })],
  ["axis.subagent", (e) => ({ status: e.event.endsWith("refused") ? STATUS.refused : STATUS.info, hops: [["harness", "gateway"], ["gateway", "toolplane"]], label: e.event.slice("axis.".length) })],
  ["axis.receipt", () => ({ status: STATUS.info, hops: [["broker", "axis"]], label: "run receipt redeemed" })],
  ["axis.turn", (e) => ({ status: STATUS.info, hops: [["classify", "broker"]], label: e.event.slice("axis.".length) })],
  ["axis.lineage", (e) => ({ status: STATUS.refused, hops: [["gateway", "toolplane"], ["toolplane", "admission"], ["admission", "broker"]], label: e.event.slice("axis.".length) })],
  ["axis.authority", (e) => ({ status: STATUS.info, hops: [["broker", "admission"]], label: e.event.slice("axis.".length) })],
  ["axis.policy", (e) => ({ status: STATUS.info, hops: [["broker", "axis"]], label: e.event.slice("axis.".length) })],
  ["broker.", (e) => ({ status: STATUS.info, hops: [["broker", "admission"]], label: e.event })],
  ["llm.", (e) => ({ status: STATUS.info, hops: [["gateway", "inference"]], label: e.event })],
  ["axis.", (e) => ({ status: STATUS.info, hops: [["gateway", "toolplane"]], label: e.event })],
];

/** Which rule an event name falls to, or null when only the default takes it. */
export function ruleFor(name) {
  const n = String(name ?? "");
  return RULES.find(([prefix]) => n.startsWith(prefix))?.[0] ?? null;
}

/**
 * One ledger row as the page draws it.
 * @param {object} e   the parsed `data` of an events row
 * @param {number} id  its row id
 */
export function route(e, id = null) {
  const name = String(e?.event ?? "unknown");
  const rule = RULES.find(([prefix]) => name === prefix || name.startsWith(prefix));
  const r = rule ? rule[1]({ ...e, event: name }) : { status: STATUS.info, hops: [["gateway", "ledger"]], label: name };
  return {
    id,
    time: typeof e?.time === "number" ? e.time : null,
    event: name,
    session: e?.identity?.session ?? null,
    trace: e?.trace_id ?? null,
    turn: e?.attributes?.["axis.turn"] ?? e?.turn ?? null,
    lease: e?.lease_id ?? null,
    status: r.status,
    hops: r.hops,
    label: clip(r.label, 160),
    detail: r.detail ?? {},
  };
}

/** A routed event without the command line, for a file that leaves the desk. */
export function withoutCommand(r) {
  if (!r.detail?.cmd) return r;
  const detail = { ...r.detail, cmd: null };
  const label = r.event === "axis.toolcall" ? r.label.replace(r.detail.cmd, "run") : r.label;
  return { ...r, detail, label };
}

/** The map as the page loads it. */
export function mapDocument() {
  return { nodes: NODES, edges: EDGES, groups: GROUPS, status: Object.values(STATUS) };
}
