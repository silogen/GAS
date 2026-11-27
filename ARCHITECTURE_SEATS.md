<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Seats: session, harness, gateway, broker, ledger, AXIS, appliers, hops

**One execution path:**

```
Harness → Gateway → Broker → receipt → LocalExec → AXIS
```

The ledger is **what the broker writes** in order to issue the receipt:

```
Harness → Gateway → Broker
                      │  commit STATE + EVENTS intent (+ authority-chain on mint/hop/renew/revoke)
                      ▼
                   LEDGER (AUDIT_DB)
                      │
                      ▼
                   receipt  →  LocalExec → AXIS  →  EVENTS outcome (same command_id)
```

No ledger commit → no receipt → no syscall.

 AXIS never talks to SQLite (ledger). Splunk is a later copy of `events`.

Desk runs **one Node daemon**; gateway and broker are **roles in that process**, not two machines. Rack would shard the same broker binary; that is not this Halo product.

**Work identity is lineage, not session.** Session / harness / host / model do not redefine the work-root lease (`L101`). Possession of the id is not a grant.

---

## Host vs guest (two execution placements)

The words **host** and **guest** are about *where the admitted command’s process runs*. They are not about who mints authority.


| Placement                    | When                                      | Where the command runs                                                                                                                                      | Where gateway / broker / ledger stay                                                                                 |
| ---------------------------- | ----------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| **Session microVM** (product)| `SANDBOX_SOCKET` set                      | Firecracker **guest**: one VM per agent session; each lease has `/work/session/<lease_id>/`. AXIS enforcing **inside** the guest. No NIC. Rootfs read-only. | Host. Gateway cannot see guest bytes until helper `sync_back` copies that lease onto `<AUDIT_DB>.state/<lease_id>/`. |
| **Host AXIS** (fallback)     | `SANDBOX_SOCKET` unset / `HARNESS_IN_VM=0`| Same machine, child of the gateway: `axis run --policy <p> -- bash -c "<cmd>"` (Landlock + seccomp + netns). Not a VM.                                      | Host. Same process as AXIS prefix.                                                                                   |


`SANDBOX_PROFILE=high_assurance` is the product default with `HARNESS_IN_VM=1`. It refuses anything weaker than a microVM that reports AXIS enforcing, and refuses host AXIS fallback. Older Halo e2e pins `HARNESS_IN_VM=0`.

**Always on the host (never in the guest):** unified gateway, broker writer, SQLite ledger, wallet file, catalog, git credential proxy, file/SQL/mail appliers, Splunk shipper, optional Claude hook. Secrets (PAT, DSN, SMTP) are not injected into the guest; git publish freeze-copies from the **synced host tree**, then pushes from the gateway-owned publish repo.

**Harness seat.** Product default is `HARNESS_IN_VM=1`: the harness is uid **10000** in the **session** Firecracker guest (same VM as AXIS uid **10001**). It is not a second VM and not the gateway. Completions leave through vsock 10241; admitted exec uses vsock 10240 after intent + receipt. Guest-proxy is a wire, not the gateway. Per-lease channels are host unix sockets `lease.{id}.sock`; the session `http.sock` ignores guest `authority`. Older Halo e2e pins `HARNESS_IN_VM=0` (host Claude).

**Always untrusted relative to authority:** the model, the harness, and the command (host AXIS child or guest tool). They issue `mcp__run`. They do not mint leases or write STATE.

---

## Agent session

**Role.** Correlation context for one connector process / one logical agent run. It answers *which conversation / seq of tool calls is this*, not *which work cone is this*.

**What it is.** `SessionIdentity` (`gateway/tool_plane/identity.js`): `identity.session` from `AXIS_SESSION` or a minted `cc-<uuid>`, plus `user` / `tenant` / `device_id`, monotonic `seq`, and a per-process nonce so apply-once `command_id`s do not collide across processes that share a session. Lifecycle events: `axis.session_start` once → `axis.toolcall` N times → `axis.session_end` once. Inference uses the **same** `identity.session` so `llm.request` and `axis.toolcall` join.

**What it is not.** Not the lineage root. Not a lease. Not a grant. Freeze: session is supporting context; durable asset is the work-root lease. Wallet may *remember* a work-root for `(user, tenant, workspace)` so a new session can resume the same cone; that pointer is not authority.

**Host / guest.** Session object lives in the **host** gateway process. With a microVM there is still one sandbox **per session** (warm VM); leases are directories inside it. Other sessions’ leases never enter that VM.

---

## Harness

**Role.** The approved body that *issues* `mcp__run` (Claude Code on this product). It is the agent runtime the human launched.

**What it is.** Claude Code with host tools **off** (`Bash` / `Read` / `Write` / `Edit` disallowed). The only side-effect path is MCP tool `run` (`mcp__axis__run`) against the gateway. Completions go to the same daemon (`ANTHROPIC_BASE_URL`). Optional PreToolUse hook (`CLAUDE_HOOK=log`) only logs; it does not gate.

**What it is not.** Not a minter. Not the ledger. Not AXIS. Freeze pins `harness_id` on the **handle** (one accepted run), never on `L101`. Swap Claude → Codex is a new handle, not a new work-root (G6). User-writable hook config is not a trust boundary.

**Host / guest.** Product harness is uid **10000** in the session guest. It must not share the tool uid **10001**. `HARNESS_IN_VM=0` keeps a host Claude for older Halo jobs. If host tools were left on, an “allowed” tool would run as the **host user** with no receipt and no AXIS — that is not this product.

---

## Gateway

**Role.** The deskside door: two planes, one HTTP port (default `:13400`). Presents identity + `command_id` to the broker; runs LocalExec **after** receipt; writes **events** through the ledger sink; holds the wallet **pointer**.

**What it is.** `gateway/unified_server.js`:

- **Inference plane** — transparent proxy to local Lemonade (and optional consult-only router / frontier). Emits `llm.`*. Classifies the user turn and (in-process) asks the broker to mint that turn’s **child lease** before the tool path needs it.
- **Tool plane** — MCP-over-HTTP `/mcp`, hardened (loopback, bearer, Origin). `handleRun` is the `run` pipeline. AXIS argv / session-sandbox client live here.

Freeze Figure 2: gateway owns `session_id` and wallet cache; **never mints lineage or handles; never writes authority**. On the desk the broker **module** is imported into this same process — the role split is still: only `broker.js` commits STATE / authority-chain / grant rows.

**What it is not.** Not the syscall floor. Not Splunk. Not the catalog owner of dest-root / DSN / SMTP. Standing secrets are not supposed to sit in this Node env (credential proxy / appliers).

**Host / guest.** Gateway is **host**. It does not enter the guest. Publish export: `syncLease` then hash from the host tree. No `SANDBOX_SOCKET` / no sync → export refused (no host-dir fallback).

---

## Broker

**Role.** Sole **authority writer**. Commits STATE + authority-chain extend + EVENTS **intent**, then returns a **receipt**. `handleRun` must not call AXIS without it (`AUDIT_REQUIRED` default).

**What it is.** `gateway/tool_plane/broker.js` against `shared/sqlite_sink.js`:

- `commitLineageStart` — mint work-root (wallet-remembered); caller does not mint the root. Missing presented id is `unknown_lease`, never upsert.
- `commitRunAdmit` — admit this `run` (handle + intent event). `expected_epoch` is last granted, not a GET echo. Gateway-chosen `AXIS_HANDLE_ID` is ignored.
- Per-turn child — envelope (ReadOnly / ExecuteLocal / WriteCapable) → digest-pinned AXIS policy. WriteCapable runs under ExecuteLocal's policy and limits; what it adds is the approval and the effect grants below.
- Catalog children — labels from catalog/Jev; `commitCatalogChildren` is the only mint of those cones.
- Effect grants — `publish_grants` rows. Broker stamps `effect_type` / verifiability / reversibility from the **descriptor**, not the caller. Broker does not learn git, SQL, or SMTP.

Admission (`admit` / `refuse` / `require_approval`) is **ours**. AMD rules engine (`ADMISSION_ENGINE=amd`) may advise before commit; DefenseClaw is **not** a connector engine. Consult (D4 replay now, S2 later) may veto; `allow` is not a mint.

**What it is not.** Not AXIS. Not the applier. Not the git proxy. Receipt is the commit ack returned to the connector — freeze: receipt is **outside** the ledger.

**Host / guest.** Broker writer is **host** (same daemon). It never runs in the guest.

---

## Ledger

**Role.** The broker’s persisted product: one SQLite file (`AUDIT_DB`). Source of truth for **what is authorized now** and **what we recorded as execution**, not for every scanner opinion.

**Inside (this tree):**


| Structure                            | What                                                               | Chain                              |
| ------------------------------------ | ------------------------------------------------------------------ | ---------------------------------- |
| `leases`                             | STATE snapshot. Work cones. `campaign_id` = root, derived at mint. | No (rows update)                   |
| `handles`                            | One accepted `run`. `harness_id` here.                             | No                                 |
| `authority_history`                  | How authority got here (mint / hop / renew / revoke / …).          | Own `prev_hash`                    |
| `events`                             | What was logged: `axis.*`, `llm.*`. `prev_hash` on `data`.         | Yes. Pointer, **not** a signature. |
| `lease_commands`                     | Apply-once mint/submit.                                            | No                                 |
| `envelopes`                          | M1 declared share.                                                 | No                                 |
| `publish_exports` / `publish_grants` | Freeze intent + EffectGrant. Apply receipt ≠ run receipt.          | Grant row is STATE-ish             |
| `device_samples`                     | Sampler ticks. Own chain. Not events.                              | Own                                |


**Outside the ledger:** receipt, wallet file, session objects, workspace bytes, Splunk copy, Claude hook stream (`claude_code.pretooluse` → `axis_cc_hook`, `canonical: false`), raw Cisco / DefenseClaw payloads.

**Events vs authority.** Toolcalls never enter the authority chain. `axis.toolcall.decision` is `allow`  `block` (never `deny`). Contained syscall: `allow` + `sandbox_error` / `command_error`. Admission stop: `block` + `outcome=not_run` + `block_reason`. (`stack/README.md` still says `decision=deny` in places; the contract forbids it.)

**Host / guest.** File on the **host**. Guest does not write it.

---

## AXIS (and LocalExec)

**Role.** Syscall / workspace **floor** after receipt. Contains what the command can touch. Does not mint. Does not write `admission.decision`.

**LocalExec (freeze name).** The runtime binding that actually starts the process: `runInSandbox` (host AXIS) or the isolation-sandbox client (`SANDBOX_SOCKET`). `session_sandbox.js` only chooses **where** it runs, never **whether** or **which policy**. Policy comes from the acting lease’s envelope.

**Host AXIS.** `axis.js`: argv prefix, env allowlist (no `GITHUB_`* / `GH_TOKEN` / `FRONTIER_`* by default). Isolation is Landlock + seccomp + netns on the **host kernel**. A denied syscall → non-zero exit → recorded as contained, not as “Cisco blocked.”

**Guest AXIS.** Runner inside the VM: `setpriv` → `axis run --policy <lease's text>` → tool, cwd = that lease’s dir. Helper on host (uid via `SO_PEERCRED`) boots/forwards/reaps; it does not evaluate leases. Fail closed if the VM cannot start or is not enforcing (`outcome=sandbox_error`).

**What it is not.** Not the broker. Not a git proxy. Not DefenseClaw. Not Splunk. OpenShell / other sandboxes would be the same *class* of seat if ever bound; they still would not mint `lease_id`.

---

## Applier (operator process; not AXIS)

**Role.** Holds the **standing dest** the gateway must not hold: dest-root, SQL statements/DSN, SMTP. Speaks a unix socket. Apply presents a **ticket** + grant dest (slot, not secret). Same-uid extra process is **not** Q3 isolation (`effect_grant.js`); it is a split so the Node gateway does not open the dest.


| Applier                  | Socket(s)                                    | What apply does                                                                   | Catalog pins                                                 |
| ------------------------ | -------------------------------------------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| **Git credential proxy** | Ticket sock + TCP loopback `/tls/github.com` | Swap ticket → PAT on the git HTTP hop. Secret is not an API return.               | dest repo/remote/ref on the grant; handle is `cred://…` name |
| **File applier**         | `GATEWAY_FILE_APPLIER_SOCK`                  | `openat2` write under catalog dest-root. Dest CAS = content hash. The C helper is compiled only from source matching `FILE_APPLIER_SRC_SHA256`, and a helper whose digest moved since start is not run (`applier_changed`). | `slot → dest_root`; path relative                            |
| **SQL applier**          | `GATEWAY_SQL_APPLIER_SOCK`                   | Run catalog-owned statement. Precondition observed by applier.                    | `slot →` statement / resource                                |
| **Mail applier**         | `applier.sock` + `confirm.sock`              | Apply **holds** only. Confirm/send on the second sock the gateway never receives. | `slot → { from, to }` one recipient                          |


Git is adapter **one** and is wired in `handleRun` (publish grant → freeze copy → `pushGrantedSha` via proxy). File / SQL / mail adapters exist in this tree (PRs 30 / 31 / 32); they are **not** called from `handleRun` today. Broker still must not learn SMTP/DSN/dest_root. Mail is not through the git proxy.

**Host / guest.** Appliers are **host** operator processes. They do not run in the guest. Confirm for mail is operator, not the agent.

---

## Pipeline (one `run`)

1. Harness calls `mcp__axis__run` with a command (host tools off).
2. Gateway identity / seq / optional AMD admission engine.
3. Broker `commitLineageStart` if needed; `commitRunAdmit` → receipt + EVENTS intent. No receipt → stop (`audit_unavailable` / refuse / …). AXIS never ran.
4. LocalExec: host AXIS **or** guest AXIS, policy of the acting lease, cwd = that lease workspace.
5. EVENTS outcome `axis.toolcall` (same `command_id`). Decision/outcome/block_reason as the contract.
6. Optional Splunk copy of `events` later. Hook stream, if on, is a **parallel** observe log joined by `harness.tool_use_id`.

Inference: classify turn → mint child lease (in-process seam) → Lemonade / frontier → `llm.request` on the same ledger.

---

## Later hops (credentialed effects)

Same object: **EffectGrant**. Broker mints; adapter freeze → manifest; dest from **catalog**, not argv; apply is the only place a sealed credential handle is presented. Verifiability drives approval, not adapter name.

### Git (`git.push`) — live in `handleRun`

**Role.** Publish a **specific commit** built from a broker-authorized manifest from **one writer lease**. Not “push the workspace.”

**Flow.** Named export → `syncLease` (guest → host tree) → gateway freeze-copies into a gateway-owned repo and hashes **those** bytes → broker stamps manifest + dest SHA (precondition = reviewed tip) → push only `<granted_sha>:refs/heads/<ref>` through the credential proxy. Argv dest refused. `AXIS_APPROVER` is not grant approval. Dest CAS: if remote moved, `stale`; if dest unchanged and remote refused the object, `rejected`.

**Host / guest.** Writes that become the export happen in AXIS (host or guest). Freeze, commit, PAT unwrap, push: **host** gateway + git proxy. Guest has no PAT.

### File (`file.write`) — adapter + applier; not MCP-wired yet

**Role.** Write frozen bytes to a catalog dest-root. Dest `{ slot, path }`. `dest_root` never a grant field. Collision is dest CAS (from-hash → to-hash). Nested dest_roots refused. `fileSlotOnLease` at mint.

**Host / guest.** Bytes originate from governed work (AXIS). Apply is **host** file applier (`openat2`). Gateway does not open the dest-root.

### SQL (`sql.update`) — adapter + applier; not MCP-wired yet

**Role.** Run a **catalog-owned** statement with caller params as freeze. Dest `{ slot, resource }`. This process does not open the dest database. Collision is dest CAS / `last_lease_id` applier-filled. Caller SQL text is `sql_not_allowed`.

**Host / guest.** Apply is **host** SQL applier. Not through git proxy. Not AXIS.

### Mail (`mail.send`) — adapter + applier; not MCP-wired yet (PR #32)

**Role.** Hold a message whose **audience** is catalog-pinned (`slot → { from, to }`). Dest `{ slot }` only. Subject/body are caller-controlled (hashed at mint). Apply reserves `held/`; consume stamps `held`, never `applied`. Send is operator confirm on `confirm.sock`. No dest CAS: two grants are two messages. Attribution-class (irreversible).

**Host / guest.** Hold/SMTP on **host** mail applier. Gateway never receives confirm. Fake SMTP in tests proves grant + hold + one To, not credential isolation.

---

## Who writes what (do not flatten)


| Seat                | May                                                                                       | May not                                              |
| ------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| Harness             | Issue `mcp__run`                                                                          | Mint, write STATE, run host tools                    |
| Gateway             | Present identity, LocalExec after receipt, event sink, wallet pointer, freeze-copy export | Mint lineage/handles, hold PAT/DSN/SMTP, enter guest |
| Broker              | Write STATE, authority chain, grants, `admission.decision`                                | Run AXIS, apply dest, learn git/SQL/SMTP             |
| Ledger              | Persist authority + events                                                                | Be Splunk, be the hook index, hold Cisco JSON        |
| AXIS / guest        | Contain the command                                                                       | Admit, mint, publish credentials                     |
| Applier / git proxy | Apply dest with ticket                                                                    | Mint grant, write `axis.toolcall.decision`           |
| DefenseClaw hook    | Observe request (log)                                                                     | Gate this stack, write ledger, equal `admit`         |
| Splunk              | Witness copy of `events`                                                                  | Current epoch, resume, replace `AUDIT_DB`            |


---

## Honest gaps (so this file does not overclaim)

- Desk broker is a **library in the gateway process**, not a separate `orchestratord` binary.
- Product default is session microVM + harness in VM (`HARNESS_IN_VM=1`, `SANDBOX_SOCKET` required). Host AXIS remains the `HARNESS_IN_VM=0` path (older Halo e2e, SWE `claude_job.sh`).
- File / SQL / mail hops are implemented as adapters + appliers; **git publish is the hop** `handleRun` **actually runs**.
- Hook DefenseClaw is observe-only and optional; live `inspect/tool` on `handleRun` is S2, not shipped.
- `prev_hash` is not a signature. Signed ledger / L4 hardware quote is later.
- Same-uid applier or git proxy is not isolation.

