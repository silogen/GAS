<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Hard-wire: launcher is the product

All-off is an allowlist. Hard-wire is a missing route. The product is the
launcher, not the `claude` binary.

**These stages are a migration path, not layers.** Stage 3 strictly
supersedes Stage 1 (the seal is storage; the NIC is gone). Stage 3 subsumes
Stage 2's confinement half (same-kernel bwrap at desk uid) and keeps Stage
2's possession half (`SCM_RIGHTS` minted fd) — that is what makes the vsock
channel a credential rather than a wire. After Stage 3 ships, Stage 1 buys
nothing unless `SANDBOX_SOCKET` is unset (the fallback path). Do not present
1/2/3 as defence-in-depth.

**Product default is Stage 3.** `HARNESS_IN_VM=1` is the product default
(`high_assurance` + unix `GATEWAY_CHANNEL`). `run_unified.sh` and
`axis_product_launch_prep` export it unless `HARNESS_IN_VM=0`. The gateway
then refuses to start without `SANDBOX_SOCKET` and `HARNESS_ARGV`
(`axis_guest_claude_argv`, from the tree `install_microvm.sh` packs); it never
falls back to a probe or to the host. Older Halo e2e (`halo_claude_e2e.sh`,
unified, session_microvm, revoke, sibling, ingress, live-B) and the launchers
with no harness (`smoke.sh`, example traces) pin `HARNESS_IN_VM=0` so they
stay on the host-harness path. Native Windows keeps the harness on the host
([#58](https://github.com/silogen/GAS/pull/58)).

**Invariant.** Lease/grant authorizes. Receipt is the admit ack before exec.
Ledger records after. A hostile harness may compute inside its box. It cannot
cause a host or external effect — other than session completions, which are
explicitly out of scope — unless the gateway can show (1) a live lease/grant,
(2) a pre-exec receipt, and (3) possession of a channel the host minted.

Host vs guest seats: [`ARCHITECTURE_SEATS.md`](../ARCHITECTURE_SEATS.md).
This file is the staged engineering plan.

Do not give the guest a limited allowlist. With one vsock destination there
is nothing to allow, and QUIC and ECH are moot.

**Method.** Assume-compromise: inject the hostile call programmatically; do
not prompt Claude into misbehaving. Every deny has a paired invalid-negative.
`scripts/halo_harness_ab.sh` runs the same injected attacks
(`axis-channel harness-probe attack`) from the harness's own process with the harness
on the host and in the session VM: the host arm is the invalid-negative of
the VM arm. A third arm runs them on the host under the Stage 2 wrap's rules
(below).

## Stage 1 — sealed launch (misconfiguration class, not a containment stage)

Closes the accidental skip (planted `~/.claude/settings.json`, sloppy
launch) — the WSL2 case. A compromised harness sets its own env, re-execs,
opens its own socket. Stage 1 does not claim to stop that.

`scripts/tool_gating.env.sh` `axis_product_launch_prep`:

- `CLAUDE_CONFIG_DIR` is a fresh directory (never `~/.claude`).
- `--bare` (or the hook-safe equivalent) plus the allow/deny tool lists.
  The deny list names each tool and every legacy name Claude Code maps to
  it. Since 2.1.295 Claude Code holds a legacy name to both lists as it
  holds the tool's own name; 2.1.121 ran `KillShell`, `AgentOutputTool`,
  `BashOutputTool` and `Brief` past both. The gateway's
  `GAS_UNGOVERNED_TOOLS=refuse` stops a session that calls a tool it was
  not offered, by any name.
- What every launch sets in Claude Code's environment, in `--settings` for
  the harness in the session VM: `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`,
  so a request is what LLM gateways take (under stream-json 2.1.317
  otherwise asks for a thinking display the Azure-hosted frontier refuses),
  and `ENABLE_TOOL_SEARCH=false`, so what the launch offers is listed up
  front, not behind `ToolSearch`.
- The model the launch names (`MODEL`, else `ANTHROPIC_MODEL`), which the
  harness in the session VM is told with `--model` and the `ANTHROPIC_*`
  model variables in `--settings`, as `claude_job.sh` tells it on the host.
  Claude Code shapes a request for the model it is told, and the gateway
  only renames it: 2.1.317 left on its default puts its reminders in a
  `system` role the Azure-hosted Sonnet 4.6 refuses.
- Interactive `claude` without this prep is out of product.

Probe: `scripts/probe_launcher_settings.sh`.

- Planted `HOME/.claude/settings.json` must not win.
- **Invalid-negative:** sealed config pointed at a reachable wrong endpoint
  must **fail** the probe (otherwise we cannot see traffic).
- Record "harness dials out directly" as an expected fail so a green Stage 1
  is not read as containment.

## Stage 2 — wrap confines; possession attributes (same-uid peer)

`AXIS_WRAP_AGENT=1` plus `AXIS_WRAP_REQUIRED=1`: wrap-absent **fails the
launch**. Host policy is gateway-only. Wrap without a minted channel **fails**.
Landlock + `no_new_privs` close the "agent disables its own sandbox" case
**if** the parent applied the wrap pre-exec.

**The wrap needs root to start.** Its gateway-only network is AXIS proxy
mode: `CAP_NET_ADMIN` on a root-owned `axis` with `ip` and `iptables`, or the
setuid `axis-netns-helper`, which refuses policies that use `{tmpdir}`, as
`axis-policy-agent-host.yaml` does. As the desk user on Halo, `axis run` with
that policy exits before the harness starts (`unprivileged user namespace
proxy setup is not implemented yet`).

**Possession is not the credential on the default listener.**
`GATEWAY_CHANNEL=1` binds unix HTTP only (no TCP `:13400`). `axis-channel
serve` mints a connected fd (`SCM_RIGHTS`) after cookie + wrap pid/starttime
descendant check. `libaxis_channel.so` (`LD_PRELOAD`) turns `connect()` to
`127.0.0.1:13400` into that fd. Without that flag the gateway still listens
on TCP `:13400` with a bearer — a copied secret; a same-uid process scrapes
it and connects. Until that listener is gone on the path you claim, Stage 2
confines but does not attribute.

**Why Stage 3 exists (not an incremental improvement).** At Stage 2 the
harness is a same-uid peer of the mint: gateway, broker, ledger, wallet all
sit at the desk uid. Filesystem denies help; they are not a trust boundary
against ptrace or a socket the policy forgot.

`halo_harness_ab.sh` arm C runs the injected attacks under this policy's
filesystem and process rules, with IP sockets blocked outright and the
gateway reached only through the minted channel. On Halo it was refused
another lease's file, the ledger, the wallet, the gateway's environ and every
dial, as in the session VM, but each by a rule the shared kernel enforces for
the uid that owns them. In the VM the ledger, the wallet, the gateway and the
host's network are not there, and the other lease's folder belongs to another
uid. A `/mcp` call claiming Testing still ran under L103: the session socket
ignores the claim only with `HARNESS_IN_VM=1`.

**Shipped (`GATEWAY_CHANNEL=1` with the product default):** unix HTTP, minted fd, bearer
tertiary (`/mcp` still checks it on a socket that only exists because of the
mint). `SO_PEERCRED` is not the channel. Tests: `cargo test -p axis-channel`.

## Stage 3 — harness in the session VM (routes, not lease granularity)

Removing the NIC removes a route; that is the control that survives a hostile
harness. `CLAUDE_CONFIG_DIR` is storage. Rewriting it in a no-NIC guest buys
no second route. CLAUDE_CONFIG_DIR is not Stage 3 enforcement.

**Current state.** `HARNESS_IN_VM=1` is the product default: gateway unix
HTTP (`GATEWAY_CHANNEL=1`) → helper `harness_http_unix` → `warm()` →
`startHarness` **in the guest**. Older Halo e2e pin `HARNESS_IN_VM=0` and
must not contain `GATEWAY_CHANNEL=1` or `AXIS_WRAP_REQUIRED=1`.
`wrap_agent_axis.sh` is not the Stage 3 launch.

No NIC. Completions and effects leave through guest-proxy `:13400` → vsock
**10241** (guest-initiated; no CID, no CONNECT; `bind_private` on the socket
path is the authentication) → helper splice → host gateway. Admitted exec
uses vsock **10240** (host-initiated after intent + receipt) in the **same**
VM. Broker, ledger, and credentials stay on the host.

**Completions are messages only.** That route reaches the gateway's inference
plane, so with `HARNESS_IN_VM=1` the session socket forwards message requests
(and `count_tokens`), answers a check of its root itself, and refuses the
rest, recorded as `llm.request` `decision=block`: Lemonade's admin API (pull,
delete, load, unload, install) would act on the host for the harness. Before a message goes upstream,
`mcp_servers`, `container`, `web_search_options` and server tools are taken
out (`request.server_side_removed`): they would have the provider connect,
run code, search or fetch for the harness, with the gateway's key.
`scripts/halo_harness_completions.sh` measures both from the guest.

**Two uids, not a readable workspace.** Harness uid 10000. Tool uid stays
10001. Runner `stop_tools` still kills 10001 only. Guest-proxy stays
root. Lease directories stay 10001:0700 — do not `chown` `/work/session`
for the harness. `sandbox-attach` keeps that DAC. Harness home / the binary
tree live on **`/home/harness`** (tmpfs) and **`/harness`** (read-only `vdd`).

**The harness's profile.** The runner starts uid 10000 under Landlock and
seccomp of its own (`sandbox-runner/src/harness_profile.rs`), not AXIS. It
executes only `/harness`, the loader and `axis-channel`; writes only
`/home/harness` and `/tmp`, both `noexec`; connects over TCP only to
guest-proxy's port; cannot ptrace, read another process's memory, use bpf,
perf, keyrings, mounts, namespaces, io_uring or vsock; and starts no process,
so nothing of it outlives a turn. Without Landlock ABI 6 and seccomp filters
the runner starts no harness.

**Leftovers (narrowed).** Sibling AXIS commands cannot name the leftover
path (M1 + lease cwd). uid 10000 cannot `open()` those files (DAC). M1 does
not stop a uid-10000 harness: it stops AXIS-wrapped siblings. Demo punchline
needs that qualifier. Not claimed: guest root / a compromised guest kernel
cannot see guest copies. Phase C must not pass on M1 alone.

**Read-only harness drive.** Owner: `isolation_sandbox` helper (same seat as
workspace/token drives). It packs the tree once per helper start into
`<state_dir>/sbx-harness/harness.ext4`; every VMM jail gets that one image
`--ro-bind`, like the rootfs. Firecracker `harness.ext4` is `is_read_only: true`;
the guest mounts `/dev/vdd` `ro` at `/harness`. Claude is not baked into
rootfs. Rebuild the rootfs to pick up uid 10000, `/harness`, and
`axis-channel` (`messages-probe`, `connect-probe`, `guest-proxy`). If that
tree mounts writable, the job is not green — this tree does not substitute a
harness digest-absence footnote.

**Read-only skills drive.** Same owner and shape, for GAS's skill set. With
`skills_source` and `skills_digest`, the helper copies the set into
`<state_dir>/sbx-skills/` (folders and regular files only, within the
launcher's limits), hashes the copy, and packs it only if it is the pin:
never the source, into one `skills.ext4`, `--ro-bind` into every jail,
`is_read_only: true`, mounted `ro,nosuid,nodev` at `/skills` from
`/dev/vde`, and only when that drive has the `skills` label (with the native
view and no set, `vde` is the view). The handle and `describe` report the set
(`image.skills_digest`), or why a configured one was refused
(`image.skills_refused`, and then there is no skills drive).
`/skills` is outside every lease directory: a call reads it only where its
policy grants it, and nothing a call writes reaches it (EROFS, from the VMM
down). Without `skills_source` there is no skills drive.

`bind_private` (host, 0700 sandbox dir, bwrap VMM as desk uid — not
Firecracker jailer): parent opened `O_DIRECTORY|O_NOFOLLOW`, ownership/mode
verified, **bind-to-temp-then-rename**. Applied to **vsock.sock_10241** as
well as 10240. Tests: parent not 0700 → refuse; parent not our uid →
refuse; parent is a symlink → refuse; existing dest replaced by rename (no
unlink-then-bind missing-path window).

Guest `axis-channel guest-proxy` listens on `127.0.0.1:13400` and dials
vsock CID 2 port `HARNESS_VSOCK_PORT` (10241). Helper `harness_forward`
splices to the gateway unix HTTP socket when `harness_http_unix` is set. No
HTTP parse. The helper terminating vsock is host-side governance TCB: it
parses hostile bytes from inside the boundary. The byte-for-byte splice moved the
parse to the gateway HTTP stack; it did not remove it. Splice tests send
malformed bytes, an empty close, and a flood cap (`MAX_HARNESS_BYTES`). Standing fuzz
(`standing_fuzz_random_payloads_copy_exactly_upto_max`, both directions)
is owned by `isolation_sandbox`. The relay runs in the helper's process, so a
guest cannot use it to take the helper's descriptors: it holds at most
`MAX_RELAY_CONNECTIONS` connections per sandbox at once and closes any
connection over that at once, keeping those it has, with at most one warning
per 10 s that counts them. A failed accept is logged and retried after 100 ms;
it never ends the relay. Destroying, reaping or failing to start the sandbox
closes its relay's listener and every connection it still relays.

**Proven vs not (Phase A, Halo).** `halo_claude_harness_vm_e2e.sh` with
`HARNESS_ARGV=messages-probe` (tree unset) proves the *wire*: guest
`llm.request`, no-NIC invalid-negative (host github.com:443 and :13305
succeed; guest ENETUNREACH), leftover DAC_EACCES + M1, unauthenticated
`/mcp` 401, planted BASE_URL pin, completions after leftover, `/harness`
EROFS for uid 10000, leak check 1→0 fail-closed, Claude `unshare -rn` did
not block start. messages-probe is not Claude.

**Proven (CLAUDE_HARNESS_TREE, Halo, 2026-10-22).** Same script with
`HARNESS_ARGV=/harness/bin/claude` (2.1.121 native ELF on the RO drive):
guest `llm.request` and a firecracker `axis.toolcall` before injected run
(`REQUIRE_TOOLCALL=1`). Packer copies nvm
`bin/claude.exe` (ELF; no `cli.js` since 2.1.113) plus Node next to it;
`harness_size_mib` from `du`. Guest Claude gets
`ANTHROPIC_API_KEY=sk-ant-guest-proxy` so `-p` will send `/v1/messages`;
that string is not frontier authority (the host gateway stamps
`FRONTIER_AUTH` on escalate). Under model auth (`GATEWAY_MODEL_AUTH=token`,
production) the key is the session's token instead, which the gateway takes
off before the call goes upstream. Do not copy the host key into the VM. A
failed pack must not leave `CLAUDE_HARNESS_TREE` empty and still run:
that is messages-probe again. Older Halo e2e still pin host harness
(`HARNESS_IN_VM=0`).

**Proven vs not (Phase B first assertion, Halo).** `mcp_unix_probe.mjs
--refuse` → `NO_RECEIPT_NO_AXIS` (no receipt → AXIS never starts). Invalid-negative: the
identical `echo RECEIPT_OK` over unix `/mcp` recorded a further intent and
firecracker toolcall (`stdout_sha256` of `RECEIPT_OK\n`). Injected
`run`, not a model prompt. With `CLAUDE_HARNESS_TREE` the Claude toolcall
already sits at 1; the injected run is 1→2.

**Leak check.** Counting live sandboxes after gateway exit fails the job on
non-zero `list` exit or unparseable output (`count_live_sandboxes.py`).
`|| echo 0` turns "could not tell" into "zero live" — CVE-2025-66479
shape. Invalid-negative: while the session is still up the same parser
must report ≥1.

**Claude no-NIC dry-run.** `unshare -n` needs CAP_SYS_ADMIN. Halo uses
`unshare -rn` (rootless user+net). Skip only when `claude` is absent. A
present Claude with no namespace is a fail: startup telemetry/updater/MCP
ENETUNREACH is then unmeasured.

**Proven vs not (Phase C, Halo, inject not prompt).** `revoke(Testing)`:
next admit refused (`lease_revoked`, firecracker count held); in-flight
AXIS finished (`duration_ms=6022`); Investigation continued; Testing leftover
stayed on the host (pre-revoke write + in-flight append); completions stayed
up (`llm.request` 2→3 with the tree, 1→2 on messages-probe). DAC + M1 held
on that revoked lease's file — not planted L-A; Phase C must not pass on M1
alone. Three of those look like demo failures; asserting them is what makes
them design. Session-granularity claim of Testing on the session `http.sock`
(`authority=1`, forged `lease_id` on the body stripped) is closed by Phase D
per-lease channels: that ordinal must not bind Testing's child (L103).

**Proven (Phase D, Halo, 2026-10-22).** Session `http.sock` `--authority 1`
`--claim-lease L103` bound Investigation (`SESSION_STEAL bound L102`).
`lease.L102.sock` ignored a guest Testing ordinal. Testing leftover writes
went through `lease.L103.sock`. Phase C four-way still held (`duration_ms=6023`,
`llm.request` 2→3). Local `npm test` 658/658 (F20 A2 writer ACTIVE; guest
cannot raise assurance). `standing_fuzz` 2 passed. Since every user turn is
classified, L102 and L103 are minted under the guest's first turn, and
`halo_claude_harness_vm_e2e.sh` expects that call on the turn's own lease
(`SESSION_STEAL bound the turn lease`).

**Authority granularity (Phase D).** A no-parse splice still cannot tag
per-lease, so the host listens `lease.{id}.sock` bound to that minted child.
`HARNESS_IN_VM` session `http.sock` ignores guest `authority`: the call acts
on the turn's own lease. `--claim-lease` on the body stays guest-controlled
and is stripped. Cost of leaving this open was session-granularity authority
on the harness channel.

### Stage 3 — Phase D (closed except Windows)

- **Per-lease channels.** Host binds `lease.{id}.sock` after catalog mint.
  Testing injects use `--channel-lease L103`. Session `http.sock` plus a
  guest Testing ordinal must not write Testing leftover.
- **high_assurance AXIS.** backend/assurance are host-attributed. Guest
  Hello cannot raise oci/container to high (`guest cannot raise assurance`).
  Guest `canary_blocked=false` still fail-closed (honest non-enforcing).
- **Writer-lease on publish** (F20 A2). Freeze captured the writer's bytes;
  publish still re-checks that the writer lease is ACTIVE. Since #54 that is
  the lease authority's check (`writer_lease_revoked`), not a second one in
  `run_handler.js`.
- **`harness_forward` fuzz** shipped as standing splice tests (owner:
  `isolation_sandbox`).
- **Windows** stays research.
- Harness identity / digest is **not** an unowned follow-up: the RO drive
  shipped, so this tree does not use a digest-absence footnote as a substitute.

## Windows

Research: pin the pid **and** close hvsocket, interop, `/mnt/c`. Those survive
`networkingMode=none`. ADMX is Store WSL only; `AllowInboxWSL=Disabled` is a
prerequisite. Not “find the right WSL flag.”

## Pass / fail

Assume agent and harness hostile. For every effect at the host boundary, can
the gateway show a live lease/grant, a pre-exec receipt, and possession of a
channel the host minted — with session completions explicitly out of scope?
If an effect exists without those three, still cooperating CLI.
