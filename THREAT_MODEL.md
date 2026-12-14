<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Threat model: why GAS isolates every tool call, not only every session

GAS puts two isolation boundaries around an agent:

- **Session isolation.** One sandbox per agent session, booted on the first
  admitted `run` and kept warm. The default backend is a Firecracker microVM
  with no network interface and no host mount
  ([`stack/isolation_sandbox/`](./stack/isolation_sandbox/README.md)).
- **Tool-call isolation and authorization.** GAS admits each
  `mcp__axis__run` call under a lease and maps that lease to a digest-pinned
  policy. The admitted call then runs in a fresh AXIS sandbox (Landlock,
  seccomp, network namespace), whose processes end when the call ends
  ([`stack/gateway/tool_plane/axis.js`](./stack/gateway/tool_plane/axis.js),
  [`session_sandbox.js`](./stack/gateway/tool_plane/session_sandbox.js)).

A common objection is that the second boundary adds nothing: all calls in a
session belong to the same agent, so if the agent is compromised every call is
compromised. This document states the threat model that answers that
objection, what tool-call isolation protects, and what it does not.

## The core argument

The objection treats the session as one principal with one level of trust.
An agent is not that. What it does next depends on its context window, and the
context window changes with every tool output. Call 3 can read an
attacker-written issue, a web page, a test file or an MCP response. Calls 1 and
2 ran before that content arrived; call 4 runs after. One session therefore
passes through several trust states, and the attacker enters partway through,
not at session start.

The two isolation boundaries, plus the GAS control plane, protect different
things:

- Session isolation protects the host and other sessions from this session.
- AXIS tool-call isolation bounds the files, network, syscalls, inherited
  state and lifetime of code in one admitted call.
- GAS leases, approvals, host-side effects, taint and receipts keep one call
  from silently acquiring later authority and preserve attribution across
  calls. AXIS does not provide those governance controls.

## Assets

- Credentials the session can use, such as the git push credential and
  provider keys. They are held host-side: a push presents a sealed credential
  handle that only the credential proxy unseals
  ([`stack/shared/credential_proxy.js`](./stack/shared/credential_proxy.js)).
- Private data the agent read earlier in the session.
- The lease workspaces and the source code in them.
- Later privileged steps, such as an approved `WriteCapable` push.
- The integrity of the ledger: one receipt and one recorded outcome per call.
- The host, and other sessions on the same machine.

## Adversaries

In scope:

- **Data attacker.** Controls content the agent reads: an issue, a document, a
  web page, a test's output, an MCP response. This is indirect prompt
  injection. The attacker cannot run code directly but can steer which
  commands the agent issues.
- **Code attacker.** Controls code that a tool call executes: an `npm` or
  `pip` install script, the repository's own tests, a poisoned dependency, or
  a malicious MCP server.
- **Non-malicious failure.** A confused or misaligned model issues a
  destructive command with no attacker involved.

Out of scope:

- A compromised host kernel, Firecracker VMM or hypervisor.
- A compromised gateway, broker or policy signing material.
- A malicious operator or a malicious session owner.
- Microarchitectural side channels.

Assumptions:

- Model-level defenses can be bypassed. DefenseClaw is the default policy
  authority and its verdicts are enforced, and with `GAS_INGRESS=on` it also
  screens every tool result. Both reduce risk, but detectors and guards cannot
  be the only line of defense (Nasr et al., below). Any call may be the first
  compromised one, and the design must bound what that call can do.
- AXIS enforces the policy it is given or refuses to start. The session
  sandbox probes this with a canary file before accepting work and reports
  `not_enforcing` otherwise.

## Control ownership

The controls below are a composition. They must not all be attributed to AXIS:

- **AXIS mechanisms:** per-call filesystem, syscall, process, inherited-state
  and network confinement; process-tree teardown; policy realization that
  fails before payload execution; and AXIS policy-decision audit events.
- **GAS–AXIS composition:** GAS chooses and digest-pins the AXIS policy from
  the admitted lease, supplies the call-specific workspace and limits, invokes
  AXIS, and combines the sandbox outcome with the call's ledger record. AXIS
  enforces the resulting policy but does not decide which lease or authority
  the call should have.
- **GAS-only controls:** the session microVM, envelopes and leases, plan and
  effect approval, DefenseClaw admission and ingress screening, work taint,
  receipts and selective revocation, host egress and registry hops, credential
  handles, project sync filtering, service mediation and outside-MCP account
  provisioning.

An AXIS test can establish only the first category unless a GAS integration
test also exercises the composition. In particular, AXIS containment results
are not evidence that approvals, taint, receipts, sync filtering or host-side
egress policy work.

## Threats and controls

Each row is an attack that a session-only boundary does not stop, and the
control in the composed GAS system that addresses it.

| Threat | With session isolation only | Control in GAS |
|---|---|---|
| Persistence across calls | A call that runs untrusted code (for example `pytest` on repository code) leaves a background process, an `LD_PRELOAD`, or a shadowed `git` on `PATH`, and it waits for a later call that has more authority. | `axis run` destroys its sandbox when the command exits. The runner kills every tool-uid process after each call, including `cmd &` and `setsid`. `LD_*`, `GCONV_PATH` and `BASH_ENV` never reach a tool. |
| A harness that acts outside its tools | The harness runs in the session VM with its own tools off, but the guest kernel does not hold it to that: as uid 10000 it can write a program to its home or `/tmp` and run it, directly, through the loader or from a memfd; ptrace its own processes and read their memory; use user namespaces and mount inside them, io_uring, perf, keyrings and vsock; and leave a process that outlives the turn, holding the session's MCP token. A person at the harness's terminal can do as much through Claude Code's bash mode: a command typed after `!` is run by Claude Code itself, without the model, outside the gateway, and the launch's `--disallowedTools Bash` does not stop it. | The runner starts every uid-10000 process under a guest-kernel profile ([`harness_profile.rs`](./stack/isolation_sandbox/crates/sandbox-runner/src/harness_profile.rs)). Landlock lets it execute only the harness tree, the ELF loader and `axis-channel`, and write only its home and `/tmp` (and, under `GAS_NATIVE_FILE_TOOLS=staged`, its view at `/work/project`), which are mounted `noexec`, so nothing it writes runs or is mapped executable. It may connect over TCP only to guest-proxy's port and bind nothing, and its signals and abstract sockets reach only its own processes. seccomp refuses ptrace, `process_vm_readv` and `process_vm_writev`, bpf, `perf_event_open`, keyrings, mounts, new namespaces, io_uring, userfaultfd, kexec and modules, every socket but unix and, over IP, a TCP stream (Landlock's network rules are TCP's, so a UDP, raw or SCTP socket would bind and send past them), any memfd not sealed non-executable, and every new process: it gets threads only, so nothing it starts can outlive a turn. The runner's exec of the harness is the only exec it lets through (by seccomp user notification); every later one fails, so the loader, which maps any readable program it is handed, runs none. Where the kernel has no Landlock ABI 6 or no seccomp filters, no harness starts. A harness on a terminal runs under the same profile, so a command typed after `!` starts nothing. |
| Control sequences from the harness to the developer's terminal | A harness on a terminal writes bytes the developer's terminal emulator obeys, on the host: it can write the clipboard (OSC 52), show a link whose target is not its text (OSC 8), set the window title and have it typed back, answer queries into whatever reads the terminal next, or draw a fake "detached" screen and prompt. | The sandbox helper passes the pty's output through an allow-list in the shape of the VT500-series parser ([`term_filter.rs`](./stack/isolation_sandbox/crates/sandbox-helper/src/term_filter.rs)): text and what a TUI draws with pass; every OSC, DCS, APC, PM and SOS string, every query, C1 controls and any sequence with a number over 9999 are dropped whole. While attached, the client owns the window title, which the harness cannot set. Only the sandbox's owner attaches, by kernel uid, one client at a time, and only the runner's hello opens the terminal's port. |
| Privilege accumulation | The session boundary must allow the union of what every call needs, so an untrusted test run gets the same network and credentials as the push. | Each call runs under its lease's envelope (`ReadOnly`, `ExecuteLocal`, `WriteCapable`), mapped to a digest-pinned AXIS policy and resource limits. `WriteCapable` runs in the sandbox as `ExecuteLocal` does: what it adds is an approval and the effect grants its catalog row names (a push, a file, SQL, mail), applied outside the sandbox. Unknown envelopes resolve to `ReadOnly`. `WriteCapable` without an approver is downgraded. |
| Exfiltration of data read earlier | A secret read in call N is sent out by call M because the session shares one network policy. | Every envelope policy keeps the sandbox's network blocked. A lease's egress claim is carried out on the host by the gateway's egress hop (the parsed git push), which checks audience, envelope, destination and approver. The unified gateway gives a tainted session no egress at all, but for the registry hop's fetch of the work's pinned lockfile, taken as a whole, which carries nothing the model chose (`GAS_REGISTRY_HOP=on`), and a search query the approver approves, one query at a time; the split setup (standalone inference proxy, stdio connector) has no cap: it records and withholds flagged results, narrows nothing, and refuses to start a launch that would need the cap (project memory nobody named). Same input, two outcomes, by design: where there is a cap the session is tainted and goes on; where there is none, refusing is the only way to fail closed. |
| Laundering through a later session | A session that read outside content writes files and ends, and a session resumed on the same work, or a sub-agent, reads them as workspace content with nothing to say where they came from; or a resume continues its conversation, whose transcript holds the content. | A taint carries to later sessions on the work, its root lease, where the content can reach them (`GAS_WORK_TAINT`, [`stack/shared/work_taint.js`](./stack/shared/work_taint.js)): through the files once the tainted session ran a call that could change them, and through the conversation to a session that continues it; what cannot be told carries. A session that binds a work so tainted starts tainted, before its first turn, and the approver sees which sessions the taint came from and how. An approver's clear lifts only the sessions it was shown, and a later tainting row in one of them taints the work again. While files changed under a taint not cleared, the project door's pull to the developer's checkout is refused. A ledger that cannot give the work's taint taints the session; the stdio connector, which has no cap, refuses to run on a tainted work. |
| Advisory guard decisions | A guard approves call N, but whatever the approved command spawns outlives the decision and acts during later calls. | DefenseClaw's verdict, the receipt and AXIS enforcement are all per call: no receipt means AXIS is never called, and nothing the call starts survives it. A per-call decision is therefore binding. |
| Lost attribution | Effects of a lingering process cannot be tied to the call that started it, so revocation must be all or nothing. | Every effect maps to exactly one receipt and one ledger outcome, which is what makes selective revocation possible ([`CAPABILITY_DEMO.md`](./CAPABILITY_DEMO.md)). |
| Escape from the session sandbox | One boundary between the tool and the guest kernel, so a kernel bug or misconfiguration is enough. | Per-call seccomp and Landlock shrink the kernel surface inside the microVM, so an escape needs to defeat two layers. With the `container` backend or host AXIS, per-call AXIS is the main boundary. |
| A plan that grants itself authority | A harness's plan mode is a behaviour the model is asked to follow: its approval is a prompt the harness answers, or skips when nobody is there, and nothing ties what was approved to what then runs. | The model proposes; GAS authorizes (`GAS_PLANNING`, `gateway/planning.js`). A plan, from the gateway's `submit_plan` or a harness's own plan approval through the gateway's permission tool, becomes authority only when GAS's approver, its own uid, approves it. The approver checks the plan's digest against the text it shows, refuses a plan it cannot show whole, and approves a plan only by the digest it gives with the whole text (`gas-approve show`), never from its clipped list. The approval mints the turn's execution lease, bound to the plan's digest, with the envelope the plan needs and only the catalog row and egress the user's request matched, and every call under it cites the plan. Denied, expired, unanswered or stale (the turn or its lease changed, or more content tainted the session after the approver saw it), nothing changes, and a request DefenseClaw vetoed cannot be planned past. With `GAS_PLAN_FIRST=on` every turn plans ReadOnly. A harness's own plan mode is only a front end: any MCP harness plans with `submit_plan` and `ask_user` alone, and gets the same approval, digest and lease. Claude Code's front end hands its prompts to the gateway's permission tool, which answers only plan approval and questions, and denies every other prompt. An approval grants a lease in GAS and nothing in the harness: the permission tool passes back only the plan, never the permissions a plan prompt asks for (Claude Code's `allowedPrompts`), which the approver never sees. Through the stdio connector, which has no approver, planning does not start. |
| Workspace poisoning of the host | A tool writes `.git` hooks, `.envrc`, or agent or editor configs that run on the host later. | Sync-back writes only regular files and directories into a fresh tree, and refuses `.git` internals other than objects and refs, `.envrc`, `.mise.toml`, `.claude/`, `.cursor/`, `.mcp.json`, editor configs (`.vscode/`, `.idea/`, `*.code-workspace`, `*.run.xml`), virtual environments (`.venv`, `.venv-*`), Python bytecode (`__pycache__`, `*.pyc`, `*.pyo`, which host Python can run instead of the source) and similar files at any depth. The agent's edits that land in a developer's checkout (`--project` at the session door) pass the same filter, written by the door's client as the developer, never by the gateway's account ([`stack/gateway/project_client.js`](./stack/gateway/project_client.js)). Each name is also judged as the checkout's filesystem may resolve it (git's `verify_path` rules: case, trailing dots and spaces, NTFS streams, 8.3 short names and devices, HFS+ ignored code points), and no write goes through a directory whose device and inode are `.git`'s, the directory a `.git` file names, or the one `core.hooksPath` names. Paths under the hooks path, a hook manager's files (`.husky/`, lefthook, `.pre-commit-config.yaml`) and git config files the checkout's config includes from inside it are conflicts, never written. A file the developer changed since the last pull, or while it runs, is kept: each is checked again just before it is renamed or removed. That check and the rename are not atomic; an edit in between is overwritten. |
| Package installs | An install fetches whatever a name or a URL points to, with the session's network, and its scripts run with it; the packages land in the workspace, where a host tool that picks them up runs them. | `install_packages` (`GAS_REGISTRY_HOP=on`) fetches on the host, only from the registry a catalog row names and by name and version or the work's pinned lockfile, never a URL. Each file is checked against its sha256, and its metadata against what was resolved, in quarantine. Names the catalog does not list, source-only packages and `.pth` files go to the approver. pip runs from the catalog's pinned wheel, in the sandbox with no network, into a virtual environment that never syncs back. A tainted session gets only the pinned lockfile, taken as a whole. For npm, the work's pinned `package-lock.json`, or packages by name that the sandbox's npm resolves offline from metadata the host fetched, the host keeping only its choice of versions, each reached from the request and inside the range that asks for it: each tarball checked against its sha512 (by name, the one the index publishes), `npm ci` offline with no install script and no shell for one, run by the Node the catalog pins by hash; names the catalog does not list go to the approver, by name only in an untainted session; a package's install script runs only if the catalog or the approver allows it, never in a tainted session. A prebuilt binary such a script would download comes only from the catalog's `prebuilt` list, pinned by sha256 and fetched on the host for that package, version and platform: the catalog's author vouches for native code the sandbox then runs, as they do for the Node it pins. A hash proves which bytes they are, not that they are allowed. |
| A malicious outside MCP server | Without the outside-server boundary, a stdio server launched beside the gateway as its user could read the ledger, keys and workspace, connect anywhere, and leave processes behind when the gateway stops. | The launcher runs each stdio server as its own account, under its own AXIS policy: read-only its install, its runtime and the system directories, writable only its own state folder, nothing of the workspace, the home or GAS's ledger, keys, catalog and sockets. It has no network unless its entry names hosts, and then only those, through AXIS's proxy, with each decision recorded. It gets only the environment its entry lists, and its own cgroup with limits, which the launcher kills when the gateway stops or loses it. Production refuses a stdio entry that cannot be contained ([`stack/shared/outside_containment.js`](./stack/shared/outside_containment.js), [`stack/mcp_launcher/`](./stack/mcp_launcher/launcherd.mjs)). |
| A fetch as a way out or in: a URL that carries data out, or a page that carries instructions | No route: the session sandbox has no network. | Where a catalog row names sites, WebFetch GETs a text page on the host ([`stack/gateway/web_fetch.js`](./stack/gateway/web_fetch.js)): no credentials or cookies, each redirect checked again, the URL judged as data leaving, the page screened and tainting unless its prefix is trusted. A tainted session fetches only trusted prefixes, and nothing where its row has other egress. A URL that isn't HTTPS, an IP, a credential (escaped or not), a path that hides a separator in an escape, a file, or a response that isn't text is refused in code. Two limits remain: a tainted session may still send data in the URL to a trusted prefix, which relies on an attacker not seeing those sites' logs; and by default nothing detects a customer name in a URL ([`stack/PLANNED_ROUTES.md`](./stack/PLANNED_ROUTES.md#as-built)). |
| A server left running: a process that persists across calls, a way out through what it serves, or a page that acts in the person's browser | No route: the runner kills every tool-uid process after each call, so no dev server stays up, and nothing outside the sandbox reaches one. | `open_service` (`GAS_SERVICE_PORTS=on`, [`stack/gateway/service_tool.js`](./stack/gateway/service_tool.js)) starts it, never a tool: under the turn's lease, which must hold the catalog's `services` route, with the lease's verified policy, an approver's approval of its command and env, and the broker's receipt for their digest, which the helper redeems. It runs as a uid of its own (never the tool's or the harness's), with no network, listening on a unix socket in a directory tools cannot read. Only its session's owner reaches it: the gateway's port on 127.0.0.1, one per service, takes only requests with the service's token, which the session door gives the uid that started the session and the model never sees, and only as plain request and response with size limits, no upgrade. GAS's cookie is taken out before a request reaches the server. Every answer carries a `Content-Security-Policy` that keeps what the page sends to that port, and a navigation and WebRTC are what it leaves open (the limit "What a service's pages do in the browser"). The gateway counts requests, bytes and status classes (`axis.service_open`, `axis.service_traffic`, `axis.service_close`), never paths or bodies. It stops when its lease is no longer live at the epoch it opened under or leaves the sandbox, on a taint, an idle limit, `close_service` or the gateway's end, and nothing starts it again. |
| A search as a way out or in: a query that discloses what it names, the main risk, since nothing recalls it once sent; or results that carry instructions | The model provider's own search runs on its side: the query leaves unchecked, and the results reach the model inside the provider's call, where no screen sees them. A search server added under `GAS_MCP_SERVERS` gets only the data rules on its queries. | The provider's own search stays off the model path. Where a catalog row names a search provider, WebSearch sends each query from the host with the gateway's key, after the checks: no URL and no credential of a shape GAS knows in it, capped in length and per session, DefenseClaw's data rules, and the approver when the row says so or the session is tainted, one query at a time. The query is recorded, redacted, before it leaves. The provider must answer from its own index with results, not with an answer its model wrote. Only titles, snippets and links come back; they are screened and always taint, and WebSearch never fetches a page ([`stack/gateway/web_search.js`](./stack/gateway/web_search.js)). |

## Evidence boundary

The AXIS-native adversarial inventory (`AXRT-FS-*`, `AXRT-NET-*`,
`AXRT-HOST-*`, `AXRT-LIFE-*`, `AXRT-STATE-*` and `AXRT-FAIL-*`, defined in
AXIS's `docs/axis-native-adversarial-tests.md`) supplies bounded evidence for
the AXIS-mechanism category above. It covers forbidden and benign filesystem
effects, host network and IPC, same-UID host-process interaction, descendant
cleanup, inherited provider secrets and descriptors, pre-spawn refusal, and
structured proxy decisions.

Those cases do not by themselves test the GAS threat model. A GAS evaluation
must separately exercise lease-to-policy mapping and digest binding, approval
and host-effect mediation, receipt completeness, taint propagation and clear,
credential-handle use, outside-MCP launcher composition, and project sync
filtering. AXIS outcomes and GAS integration outcomes must be reported in
separate columns; neither a successful AXIS probe nor a latency result may be
presented as proof of a GAS-only control.

The causal claim that per-tool-call isolation is necessary for coding agents
requires a matched GAS ablation: run the same cross-call attacks with
session-only isolation and with the full GAS+AXIS per-call boundary, holding
the model, task, policy authority and workload constant. AXIS mechanism tests
show that the boundary enforces its policy; they do not substitute for that
ablation. Security outcomes from the ablation and matched AXIS/Sandlock
performance results are separate evaluations and must not be pooled.

## What tool-call isolation does not cover

- **Steering the next call.** An injected instruction in call N's output can
  still influence which command the agent asks for in call N+1. Per-call
  isolation bounds what that command can do; it does not stop the request.
  With `GAS_INGRESS=on`, a flagged or outside result taints the session, and
  the unified gateway narrows a tainted session to `ExecuteLocal` with no
  egress; project memory (`GAS_PROJECT_MEMORY=on`) that the operator did not
  name by `GAS_PROJECT_MEMORY_REF`, a full commit id that no ref can move,
  taints it from its start, and through the
  stdio connector, which has no cap, it is refused. But workspace
  content is trusted by where it comes from: an instruction reworded past
  DefenseClaw's rules in a repo file or a dependency reaches the model
  untainted. The memory loader reads the pinned commit, so a file written
  after the pin never becomes memory for that work; the ways such a file
  still reaches the model are `run` output and sync-back, which carries
  `CLAUDE.md` and git objects back with a work. With `GAS_PLAN_FIRST=on` a
  turn acts beyond reading only under a plan a person approved, but the plan
  is written by the same model the content may be steering, and the person
  approves what it says. Information-flow control and plan-then-execute
  designs that keep untrusted content away from the planner (CaMeL, FIDES, the
  design-patterns paper below) address this layer more fully.
- **Whether a call follows its plan.** An approved plan bounds the turn's
  lease, not each call: the calls under it are judged one by one against the
  lease (envelope, pinned policy, egress, DefenseClaw), not against the plan's
  steps, so a command the plan never mentioned runs if the lease allows it.
  Checking each call against the approved plan is not done here.
- **Outside MCP server behavior.** On Linux, production requires every stdio
  entry in `GAS_MCP_SERVERS` to be contained. The privileged launcher starts
  it as a dedicated account under a pinned AXIS policy and cgroup; a server
  that cannot be contained is refused. This is a separate outside-server
  boundary, not the per-tool-call sandbox. It still shares the host kernel:
  with named hosts, AXIS's supervisor and proxy run as root beside it, and
  AXIS does not stop `connect()` to every generally accessible Unix socket.
  The dedicated account and launcher masks keep it off GAS's, the user's, the
  system-bus and container sockets, but another socket intentionally available
  to every account remains reachable. An HTTP MCP server's own code runs
  outside GAS; argument data rules and tainted-session restrictions govern
  what GAS sends it. On native Windows a stdio server can run only with
  `"contain": false` outside the production profile; production refuses it.
- **What a search query says.** GAS refuses keys of the shapes it knows, and
  DefenseClaw's data rules catch more secrets and personal data, but neither
  catches a query in plain words that describes the user's work: an internal
  codename beside an error string reaches the provider once sent. Only the approver, where the row or the taint holds the
  query, and the provider's terms on what it keeps, stand there; every query
  is in the ledger, redacted.
- **State inside a lease.** Files a call writes to its lease directory are
  visible to the next call of the same lease by design. Separation between
  leases comes from per-lease directories, inbox delivery that a lease cannot
  forge, and selective revocation, not from per-call isolation.
- **Taint across sessions.** Taint lasts the work, not further: what a
  tainted session wrote and that leaves the work, a push the approver
  allowed, a file copied into another work's checkout, carries no taint
  there; the project door's pull is refused until it is cleared. The taint
  is coarse: once a session could have changed the work's files under it,
  every later session on the work starts tainted until an approver clears it,
  even one that never reads what was written. The gateway counts a call
  that could change files, not a change it saw, and only calls it runs: an
  remote HTTP MCP server, an explicitly uncontained outside-production stdio
  server, and a process started before the taint are not counted. Whether a session
  continues a conversation is the launcher's word
  (`GAS_HARNESS_CONVERSATION_ID`); a session with none named is taken as
  continuing any. `GAS_WORK_TAINT=off` turns it off, outside production.
  The approver who clears it is shown what changed, and DefenseClaw's advice
  on it; the advice reads only what the changes add, up to its scan limit,
  and not binary files, and the diff the approver reads is clipped where it
  would not fit one request. The approver clears on the digest of every
  change, not only what was shown, and the clear is the approver's call.
  The registry hop in [Planned routes](#planned-routes-not-built) checks where a package comes from, not
  what its text says, so it does not change what "Steering the next call"
  says about dependencies.
- **What a service's pages do in the browser.** A service runs the work's
  code, which the model may have written, and its pages run in the owner's
  browser. Its port is an origin of its own, but browsers keep cookies by
  host, not port: a page of one service can send requests, with that
  browser's cookies for 127.0.0.1, to another service of the session or to
  any other port on 127.0.0.1, though it cannot read their answers unless
  they allow it. GAS's own HTTP endpoints take a bearer token, not a cookie.
  The model can also put what it read into the pages it serves, and the
  approver approved the command, not the pages. The browser has the network
  the sandbox lacks, so a service is a route out, which is why it needs the
  catalog's `services` egress and an untainted session. Every answer from
  the port carries a `Content-Security-Policy` that sends fetches,
  websockets, images, fonts, frames, form posts and a `<base>` only to that
  port, with no report endpoint; the service's own policies and reporting
  headers (`Report-To`, `Reporting-Endpoints`, `NEL`) and `Link` are
  dropped, DNS prefetch is off, nothing is sent as a Referer, and a service
  worker is refused. What a header cannot hold stays open: a top-level
  navigation (`location`, `window.open`, a link the owner follows, a meta
  refresh) can carry what the page shows in its URL, which the owner sees
  happen; WebRTC, which no browser's CSP governs, can reach a STUN or TURN
  server the page names without the owner seeing it; and what the owner
  copies, downloads or prints is theirs to take. A page's storage in the
  browser (`localStorage`, IndexedDB, its cache) outlasts the service, and a
  later service given the same port reads it. So the policy keeps a page
  from sending the work out unseen through anything but WebRTC; it does not
  keep the work in the browser.
- **Shared tool uid.** Leases in one session sandbox share the sandbox's tool
  uid, so calls run one at a time and the per-call process kill is what keeps
  them apart.
- **What the harness profile does not cover.** The profile holds the
  harness's own process in the guest kernel; it is not a governance control.
  Claude Code is a JavaScript runtime, so code it is given still runs inside
  that process. It reads what DAC lets it read: the read-only rootfs,
  `/harness` and its own home, never the lease folders or the runner's
  one-time token. It reaches the model and `/mcp` through guest-proxy with the
  session's MCP token, and the gateway, not the profile, decides what each
  call may do. A compromised guest kernel defeats it, as it would AXIS.
- **Weaker backends.** The `container` backend shares the host kernel
  (`assurance: low`). `SANDBOX_PROFILE=high_assurance` refuses it.
- **The Claude Code hook.** It only logs and runs in the agent's own process
  tree, so it is not a control, even though it calls DefenseClaw. The
  `mcp__axis__run` connector is the only way commands run; the gateway's file
  tools (on unless `GAS_FILE_TOOLS=off`) take the same path, each call under
  the turn's lease with a verdict and a receipt.

Tool-call isolation complements session isolation; it does not replace it.

## Planned routes (not built)

Designed in [`stack/PLANNED_ROUTES.md`](./stack/PLANNED_ROUTES.md) and listed
here before any of it is built. WebFetch, taint that lasts the work and
services for the session's owner have shipped (the fetch, laundering and
server rows in the table above). The rest are not controls yet.

| Threat | Today | Planned control |
|---|---|---|
| A package as a way in: a look-alike or known-bad package, a substituted file, or an install script that reaches the network or persists | No route: the session sandbox has no network, so a package can't be fetched for it. | The registry hop admits packages the catalog allows, by name, version and hash, from registries it names. The host resolves and checks every package, wheels only, and the install runs with no network and checks the hashes again. A tainted session gets only what the lockfile at the work's pinned commit pins. |
| A service later calls reach: an index or a language server that turns of the session query | A service is reached only by its owner's browser (the server row above); no call reaches one. | The service envelope's loopback route: each `run` reaches it through a connection its policy allows, under the same lease, receipt and ledger rows. Needs AXIS's loopback mode. |

The registry hop (planned) and WebFetch (built, above) share one line: neither
admits an arbitrary URL or a downloaded artifact, and no catalog row can
change that. WebSearch, built (above), takes no URL at all: a link in its
results is fetched only through WebFetch.

## Cost

Per-call AXIS costs about 19.8 ms p50, against 244.7 ms for Docker and
460.6 ms for a cold Firecracker boot per call
([`experiments/latency_bench/`](./experiments/latency_bench/RESULTS.md)).
Keeping one warm microVM per session and running a fresh AXIS sandbox per call
inside it gives both boundaries without paying a VM boot per call.

## References

Isolation and privilege at the tool or tool-call level:

- Wu et al. [IsolateGPT: An Execution Isolation Architecture for LLM-Based
  Agentic Systems](https://arxiv.org/abs/2403.04960). NDSS 2025. Runs each app
  in its own isolated environment and mediates every interaction.
- [ACE: A Security Architecture for LLM-Integrated App
  Systems](https://arxiv.org/abs/2504.20984). NDSS 2026. Breaks IsolateGPT and
  adds data and capability barriers between apps during execution.
- Shi et al. [Progent: Programmable Privilege Control for LLM
  Agents](https://arxiv.org/abs/2504.11703). Identifies over-privileged tool
  access as the root cause and checks every tool call against a
  least-privilege policy.
- Bühler et al. [Securing AI Agent Execution
  (AgentBound)](https://arxiv.org/abs/2510.21236). OS-enforced, Android-style
  permissions for MCP servers.
- Tsai and Bagdasarian. [Contextual Agent Security: A Policy for Every
  Purpose (Conseca)](https://arxiv.org/abs/2501.17070). HotOS 2025.
  Just-in-time policies per task, enforced deterministically on each tool
  call.
- Debenedetti et al. [Defeating Prompt Injections by Design
  (CaMeL)](https://arxiv.org/abs/2503.18813). Capabilities enforced when tools
  are called.
- Costa et al. [Securing AI Agents with Information-Flow Control
  (FIDES)](https://arxiv.org/abs/2505.23643). Labels propagate through tool
  calls; policy is checked before each invocation.
- Beurer-Kellner et al. [Design Patterns for Securing LLM Agents against
  Prompt Injections](https://arxiv.org/abs/2506.08837). Lists sandboxed
  execution as a baseline for every agent.

Evidence that the session is the wrong unit of trust:

- Greshake et al. [Not what you've signed up for: Compromising Real-World
  LLM-Integrated Applications with Indirect Prompt
  Injection](https://arxiv.org/abs/2302.12173).
- Debenedetti et al. [AgentDojo](https://arxiv.org/abs/2406.13352).
- Wang et al. [MCPTox](https://arxiv.org/abs/2508.14925). 72.8% attack
  success from poisoned tool metadata; more capable models are more
  susceptible.
- Zhao et al. [When MCP Servers Attack](https://arxiv.org/abs/2509.24272).
  Treats MCP servers as active threat actors; existing scanners miss them.
- Song et al. [Beyond the Protocol](https://arxiv.org/abs/2506.02040).
  Malicious MCP servers pass marketplace audits and users install them.
- Nasr et al. [The Attacker Moves Second](https://arxiv.org/abs/2510.09023).
  USENIX Security 2026. Adaptive attacks bypass 12 prompt-injection and
  jailbreak defenses at over 90% success.
- Marchand et al. [Quantifying Frontier LLM Capabilities for Container
  Sandbox Escape](https://arxiv.org/abs/2603.02277). UK AISI. Frontier models
  reliably exploit common container misconfigurations.
- Christodorescu et al. [Systems Security Foundations for Agentic
  Computing](https://arxiv.org/abs/2512.01295). Classic systems-security
  principles applied to agents, with 11 real-world attack case studies.

Industry and classic:

- Meta. [Agents Rule of Two](https://ai.meta.com/blog/practical-ai-agent-security/).
  Per-call envelopes enforce it for every call rather than once per session.
- Anthropic. [Making Claude Code more secure and autonomous with
  sandboxing](https://www.anthropic.com/engineering/claude-code-sandboxing).
  Sandboxes each Bash command and its child processes.
- Chang et al. [Cisco Integrated AI Security and Safety Framework
  Report](https://arxiv.org/abs/2512.12921). Lists tool mediation and agent
  sandboxing under agentic security.
- Saltzer and Schroeder, *The Protection of Information in Computer Systems*
  (1975); Provos et al., *Preventing Privilege Escalation* (USENIX Security
  2003); Reis et al., *Site Isolation* (USENIX Security 2019).
