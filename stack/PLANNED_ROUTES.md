<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Planned routes: the registry hop, WebFetch and the service envelope

WebFetch is built ([`gateway/web_fetch.js`](./gateway/web_fetch.js));
the registry hop and the service envelope are not. It designs three routes
that bring something into a session from outside it, and the change all
three depend on: taint that lasts the work, not only the session. Each has
its entry under
[Planned routes](../THREAT_MODEL.md#planned-routes-not-built) in the threat
model before any of it is built.

- **The registry hop** fetches packages on the host, by name and version,
  from registries the catalog names, and hands them to the session sandbox,
  where they are installed with no network.
- **WebFetch** fetches text pages on the host, from sites the catalog names.
- **The service envelope** runs a long-lived process, such as a dev server or
  an index, inside the session, under a lease of its own.

## Provenance across sessions

### Today

Taint lives on the session: `identity.taint` in
[`gateway/unified_server.js`](./gateway/unified_server.js). A tool result
that taints writes an `axis.taint` row with the session's taint so far and
the lineage fields of the lease acting at the time
([`TELEMETRY_CONTRACT.md`](./TELEMETRY_CONTRACT.md) §3.5), and the taint
lasts the session unless cleared. A tainted session holds each turn at
ExecuteLocal or narrower with no egress, and a turn that needs more is held
for the approver. `gas-approve approve <id> --clear-taint <reason>` clears
the taint until the next result that taints.

A resumed conversation is a new session on the same root lease, and nothing
carries the taint into it. Nothing carries it into a sub-agent started by
[`scripts/spawn_subagent_session.sh`](./scripts/spawn_subagent_session.sh)
either. So a session that read outside content can write files and end, and
a later session on the same work reads them as ordinary workspace content.
The gap exists today for anything a tainted session writes through `run`,
independent of the routes below.

### Taint belongs to the work

The work is its root lease. Every session on the work, resumed or a
sub-agent, reads the work's taint when it starts, and every session's taint
counts toward it.

**Terms.** A session's state is its own newest `axis.taint` row on the work.

- **Tainted:** that row has `cleared` null.
- **Cleared:** that row has `cleared` set: an approver cleared the taint in
  that session.
- **Lifted:** the session is tainted, but no longer counts toward the work's
  taint, because a later session inherited its taint and was then cleared. A
  lifted session has no clear of its own, and nothing in its rows changes.

**How the work's taint is read.**

- The work's rows are every `axis.taint` row whose lineage names its root
  (`campaign_id`), sub-agents' rows included, in ledger order. Rows are never
  rewritten: a clear is a new row, which changes the current state, not the
  history.
- A session that starts tainted writes an `inherited` row. It names each
  session it inherits from, with that session's `taint_id` and evidence, so
  that `gas-approve list` can show the approver where the content came from.
- When a session that started tainted is cleared, each session its
  `inherited` row names is lifted, for as long as that session writes no
  tainting row newer than the `inherited` row. A clear lifts what the
  approver was shown, no more.
- The work is tainted while any session on it is tainted and not lifted.
- A work with no taint history starts untainted. A work whose sessions are
  all cleared or lifted starts untainted too.

**A lift never widens a running session.** It changes what later sessions
start with. A session that is still running keeps its own taint, capped as
before, until it is cleared itself.

**Examples.**

1. *Two taints, one clear.* Sessions A and B run on the same work. A reads an
   issue and is tainted. B reads a web page and is tainted, and the approver
   clears B. B didn't inherit from A, so A is not lifted: the work stays
   tainted, and the next session on it starts tainted.
2. *A clear lifts what was inherited.* A is tainted and ends. C resumes the
   work, starts tainted, and its `inherited` row names A. The approver,
   shown A's evidence, clears C. C is cleared and A is lifted, so the next
   session starts untainted.
3. *A later row taints the work again.* A is tainted and still running. B
   starts on the work, as a sub-agent or in a second window, inherits from A,
   and is cleared, which lifts A. A then reads more outside content and
   writes a new tainting row. That row is newer than B's `inherited` row, so
   A is no longer lifted, and the work is tainted again.

### Starting a session

- A session that starts on a tainted work starts tainted, and is capped like
  any tainted session: ExecuteLocal or narrower, no egress, and a turn that
  needs more is held for the approver.
- A sub-agent starts tainted if its parent is tainted or the work is. A
  sub-agent's own taint that isn't cleared when it ends taints its parent.
  The `delegate` tool proposed in #69 already does both, and reuses the
  parent's `taint_id`; this design adds the work's taint, and the evidence,
  which #69's copy leaves empty.
- A session that can't hold taint refuses to start on a tainted work. Only
  the unified gateway holds taint today, so this covers the stdio connector,
  [`gateway/tool_plane/server.js`](./gateway/tool_plane/server.js), which
  `spawn_subagent_session.sh` starts.
- Every `axis.taint` row names the work's root, including one written before
  the session's lease is bound.
- The approver's clear works as it does today, in the session it was
  approved in. The lift is what is new.

### Coarse on purpose

This is coarse on purpose: once a piece of work is tainted, every later
session on it starts tainted until an approver clears it, even a session
that never touches what the tainted session wrote. In exchange it's simple,
it uses rows the ledger already writes, and moving to a finer model later
only loosens it, which is the safe direction to change a control in. The
cost to developers is more approvals, so measurements of how long tasks take
should count them.

### A finer model is a different architecture

Tracking tainted files one by one would make provenance a property of the
data rather than of the work: a label stored with each file, carried through
sync-back and import, and a check whenever that content reaches the model. A
tool that reads one file knows which file it read, but `run` doesn't: a
command that reads a labelled file needs the sandbox to report what it
opened. That is information-flow tracking, the layer the threat model points
to CaMeL and FIDES for. It is a later option, not a second step of this
design.

### What each route's output keeps

What persists keeps the trust it was produced under, and a clear never
rewrites a route's record of where something came from.

- **A package** keeps its record: registry, name, version, hash, the lease
  that fetched it, and the class it was admitted as. Installing an admitted
  package doesn't taint the session. A package is still outside code. It is
  treated as a dependency rather than as content the model read because it
  enters only through the hop: from a registry the catalog names, as a name
  and version that the catalog or the work's pinned lockfile allows or that
  the approver approved, with its hash checked and its origin recorded. That
  is the trust a dependency pinned in the repository has, and no more: its
  code runs only in the sandbox, with no network, and text it shows the
  model at run time is the dependency gap the threat model already lists.
- **A page saved to disk** keeps the trust of the site it came from. Under
  the work-level taint above, this needs no file labels: a page that tainted
  the session that fetched it has tainted the work.
- **A service's output** counts as workspace output from `run`: a service
  runs the repository's own code, with no network, and only while its
  session is untainted.

## The rule for all three: state may persist, authority may not, provenance must

- What a route produces is data. It may outlive the call, the lease and the
  session, under the lease directory's usual rules (sync-back, and resume on
  the same root lease): a downloaded package, a page saved to disk, a
  service's logs, the index or database it built.
- Authority never outlives the lease that granted it. No running process,
  network entitlement, lease, approval, credential or wider envelope survives
  taint, revocation or the end of that lease.
- Provenance must persist: what persists keeps the trust it was produced
  under (above). Otherwise a tainted session could launder content by saving
  it and reading it again later.

GAS already draws the first two lines for the wallet. It keeps the last
lineage roots across sessions, but a wallet hit is not a grant: resume is
explicit, and a revoked root is never offered
([`demos/gateway_wallet/README.md`](./demos/gateway_wallet/README.md)). In
the same way, a hash is not an approval. It proves which bytes they are, not
that they are allowed.

## What each route takes: green, amber, red

The registry hop is for artifacts, named by identity. WebFetch is for
information, as text. Each resource is classed by what it is, not by the
site that serves it.

- **Green:** a catalog row allows it, and the route takes it.
- **Amber:** a catalog row sends it to the approver, a separate principal, or
  refuses it. That is AMD's policy, set in the catalog.
- **Red:** the route refuses it in its own code. No catalog row can allow it;
  otherwise red would only be amber.

| Resource | Registry hop | WebFetch |
|---|---|---|
| A package name and version the catalog allows, from a registry it names, hash checked | green | not this route |
| An entry in the lockfile at the work's pinned commit | green | not this route |
| Any other package from a registry the catalog names, including a lockfile entry added during the session | amber; refused in a tainted session | not this route |
| A registry the catalog doesn't name | red: adding one is a catalog change, not an approval | not this route |
| A documentation page on a site the catalog names | not this route | green |
| Any other text page: an article, a forum, an issue | not this route | amber |
| A file by URL: a wheel, an archive, a release asset, a binary | red | red |
| Any other URL | red | amber or red, by policy |
| Not HTTPS, an IP address, credentials in the URL, a redirect off the allowlist | red | red |

- Green needs both a policy that allows the package and a hash that matches.
- WebFetch's red is also decided by the response: anything that isn't text
  is refused, whatever site served it. Text from a paste site or an issue is
  information, so it is amber, and taint covers what the model does with it
  next.
- In a tainted session, the hop takes only green entries from the lockfile at
  the work's pinned commit, and WebFetch only pages under trusted prefixes
  (below).

## How a request is decided: policy grants, DefenseClaw narrows

GAS holds the authority. DefenseClaw can refuse, hold or narrow a request,
but never grant one. The catalog and the lease answer "may this kind of
resource be fetched at all?"; the policy authority answers "is this
particular request dangerous?". A route runs only if every step says yes, in
this order:

1. **The route's own refusals.** Anything red is refused before anyone is
   asked: a URL given to the hop; for WebFetch, a URL that isn't HTTPS, an IP
   address, or credentials in the URL. No catalog row or approver can
   overrule these.
2. **The lease.** A live lease whose envelope allows the route. Taint narrows
   it here: in a tainted session, the hop takes only green entries from the
   pinned lockfile, and WebFetch only trusted prefixes.
3. **The catalog class.** Green goes on. Amber goes to the approver, or is
   refused, as the row says. Anything the catalog doesn't list is refused.
4. **The consult on the request.** The policy authority judges the specific
   package or URL, as it judges each `run` (`GAS_POLICY_AUTHORITY` in
   [`README.md`](./README.md)); where DefenseClaw and the AMD rules both
   judge, as #70 proposes, the stricter verdict decides. It looks for a name
   close to a popular package, a known-bad package, or a URL that carries
   data out: a secret, a key, a customer's name in the path or query. It can
   refuse the request or hold it for the approver, but never let through
   what steps 1 to 3 refused. An alert holds the request for the approver,
   since these routes bring code or outside text in. A consult that can't
   answer refuses the request, as an unavailable policy authority does for
   `run` (`guard_unavailable`).
5. **The receipt.** The decision is recorded and the receipt issued before
   anything is fetched.
6. **The fetch,** from the named registry or site only. Each redirect goes
   back through steps 1 to 4.
7. **The check on the result:** for the hop, the hash checks and the
   screening stage; for WebFetch, the ingress screen.
8. **The ledger** records every step's answer on the call's row.

A service's start command is a command like any other `run`: the same lease,
consult and receipt.

## The registry hop

Python first, through pip. npm follows on the same design.

### What the model may ask for

Package names and versions, or the work's lockfile. Never a URL, an index or
a file host: those come from the catalog.

Only the lockfile at the work's pinned commit counts toward green: the commit
recorded when the work started, read from the repository's objects rather
than its working tree, like the pin #78 proposes for the repository's
`CLAUDE.md`. The copy in the session's workspace is never consulted, so a
lockfile entry added during the session is like any other package: amber.
The first lockfile format is a hash-pinned requirements file, the kind pip's
`--require-hashes` takes.

### The catalog row

A new egress kind, `registry`, in the catalog row the hop's lease comes from
([`shared/catalog.js`](./shared/catalog.js) validates egress kinds):

- the ecosystem, `pypi` first;
- the index, by HTTPS URL;
- the hosts its files come from: for PyPI, `pypi.org` and
  `files.pythonhosted.org`. A file link to any other host is red;
- the packages and versions the catalog allows (green), and what it sends to
  the approver or refuses (amber);
- the row's approval, as for any catalog row;
- larger limits for named packages, where needed (below).

### Resolving, fetching and checking

1. The host resolves the whole set before anything is fetched: the packages
   asked for and every dependency, for the session sandbox's interpreter and
   platform, not the host's. It reads wheel metadata only and runs no
   package code.
2. Each package in the set is classed on its own. A request is green only if
   every package in it is; otherwise the approver sees the whole list.
3. The gateway fetches as itself, with no developer credentials and no pip
   configuration from the workspace. A registry that needs a login uses a
   credential the gateway holds, which never reaches the sandbox.
4. The files land in a quarantine folder on the host and are checked against
   the lockfile's hash or, for a package the catalog allows by name, the
   index's.
5. They pass the screening stage ([Package screening](#package-screening))
   and go into a cache on the host, keyed by their hash. The cache may stay
   across sessions; the fetch's authority ends with its lease.

### Minimum secure mode

These need no scanner, and catch common persistence paths:

- wheels only, so no `setup.py` runs: a package that ships only source is
  amber;
- a wheel that installs a `.pth` file, which Python runs on every start, is
  amber unless the catalog allows that package.

The host checks both from the wheel's file list, before delivery.

### Delivery and the install

The files go into the turn lease's `inbox/`, with a requirements file the
hop writes: each package pinned to its version and hash. The host owns that
folder: the session sandbox imports it before the next call and never syncs
it back
([`gateway/tool_plane/session_sandbox.js`](./gateway/tool_plane/session_sandbox.js)),
so a lease can't forge a delivery, and the downloaded files never come back
as workspace files. Nothing in the guest changes.

The hop then runs the install itself, as a `run` under the turn's lease,
with no network:

```sh
pip install --no-index --find-links <folder> --only-binary :all: \
  --require-hashes -r <folder>/requirements.txt
```

Bytes changed in the sandbox after delivery fail the hash check there too.
The model asks for packages; it doesn't write the install command. The
request names the environment to install into, such as a virtual
environment in the workspace.

### What is recorded

The receipt and the call's `axis.toolcall` row record each package's
registry, name, version, hash and class, and its screening verdict. The
record stays in the ledger and with the cached files, so a downloaded
package never becomes indistinguishable from the developer's own code,
whatever sync-back or a later session does.

### Limits

64 MiB and 60 seconds per artifact by default. A catalog row can raise them
for a named package: ROCm builds of PyTorch, for example, are far larger.
There is no larger global limit.

### npm

npm follows in a later change, on the same design. Every install runs with
`--ignore-scripts` unless the catalog allows a named package's scripts.

## WebFetch

- It runs on the host, because the session sandbox has no network interface.
- GET only, with no credentials and no cookies. Each redirect is checked
  again from step 1.
- Text only, up to 256 KiB. Any other response is red, whatever site served
  it. WebFetch is for documentation, API references and release notes, not
  for crawling.
- The URL is data leaving. The consult's data rules run on it, and so does
  DefenseClaw's LLM judge: a customer's name in a URL needs the judge, since
  rules catch only known secret shapes.
- The page goes through the ingress screen like any outside content
  ([`shared/ingress.js`](./shared/ingress.js)): what it flags is withheld,
  and the session is tainted.
- Green decides whether a page is fetched without the approver. Trust
  decides whether it taints: every page taints, unless it comes from a
  trusted prefix.

### Trusted prefixes

The catalog can mark sites trusted, so that their pages don't taint by
origin. The list is empty by default: by default every page taints, and AMD
can trust a site without a code change.

- Trust is by URL prefix, not domain, and never on a host where anyone can
  publish: `readthedocs.io`, `github.io`, Microsoft Q&A under
  `learn.microsoft.com`.
- Only green sites can be trusted, and only in the catalog.
- Issues, forums and blogs are never trusted, so reading an issue and then
  pushing still needs the approver.
- A trusted page is still screened, and a flagged one is withheld and taints.

A tainted session may fetch only trusted prefixes, as it may call only
trusted outside MCP servers today. With the list empty, a tainted session
fetches nothing.

This is the main developer-experience trade-off in the design. If every page
taints, reading the documentation drops the session to ExecuteLocal with no
egress, and the next push waits for the approver. Trusting a site keeps
developers productive, at the risk of a trusted site serving injected text,
which the screen and the conditions above limit.

### As built

[`gateway/web_fetch.js`](./gateway/web_fetch.js) and
[`shared/web_fetch.js`](./shared/web_fetch.js), where the design left room:

- The tool is `web_fetch` on the gateway's `/mcp`. It is offered where a
  catalog row names sites, and Claude Code's launch then allows it. Claude
  Code's own `WebFetch` stays disallowed.
- The catalog item is `{"audience": "web", "sites", "pages"}`, with optional
  `trusted` and `limits`. `pages` is the green or amber setting, `allow` or
  `require_approval`; the row's own `approval` still decides whether its
  turn is held. `trusted` is empty unless the row lists prefixes, each under
  a site; a host where anyone can publish, and a path that is an issue,
  forum or blog, cannot be trusted.
- The check on the URL is DefenseClaw's data rules on the inspect route, as
  for an outside call's arguments, on the URL as sent and decoded. The
  policy engines that judge `run` are not asked: they judge commands. A
  confirm holds the URL for the approver.
- By default, customer names and other data no rule knows are not detected
  in URLs. The design gives that to DefenseClaw's LLM judge, but the URL
  goes to DefenseClaw as a prompt, and the judge reads prompts only with
  `DC_JUDGE=on` and `DC_JUDGE_PROMPT` set to `regex_judge` or
  `judge_first`. Even then, a finding that names only rules other than the
  data rules (`SEC-*`, `ENT-*`, and the AMD private-key and exfiltration
  rules) counts as clean.
- The receipt is `axis.fetch.intent`, written before the GET leaves, by the
  broker when `GAS_BROKER_SOCKET` is set.
- The approver gets a request of kind `web_fetch`, and `gas-approve list`
  shows the URL that will leave, up to the row's `url_chars`, with known
  credential shapes masked and nothing else. A name-based redaction would
  hide every parameter after `password=` or `TOKEN=`, which is the data
  this hold exists to show. The ledger keeps the redacted form. Approving
  it approves that page and clears no taint.
- A tainted session keeps its web item when the row's only egress is web:
  `exceedsTaintCap` doesn't count it, so the turn is neither narrowed nor
  held, and only trusted prefixes are fetched. A row with web and other
  egress is narrowed to none, so that session fetches nothing.
- A tainted session may still send data in the URL when fetching trusted
  prefixes. The design relies on the assumption that an attacker cannot
  observe those sites' logs.
- A URL with a credential of a shape GAS knows in it, written as escapes
  or not, an IP address, a path that hides a slash, a backslash or a dot
  segment in an escape (`..%2F`, `%5C`, `..;`), a file by extension, or a
  response that is not UTF-8 text is red, refused in code. An escaped
  letter, digit, `-`, `.`, `_` or `~` is read as that character, so prefixes
  and the issue, forum and blog rule match the path the server reads.
  Plain http is allowed only to this machine, for a local stand-in.
- `GAS_WORKSPACE_TOOLS` may not name the tool: a page is outside content;
  trust is the catalog's prefixes, not a workspace listing.
- Not yet: saving a fetched page to disk with its outside origin, taint
  that lasts the work (Part G), or the registry hop and the service envelope.

## The service envelope

A service, such as a dev server, a language server or an index, is
session-owned: it runs under a lease of its own, scoped to the session that
started it.

- Its lease comes from a catalog row under the session's work lease, with
  that row's approval.
- It runs as its own uid, not the tool uid, so the kill after every call
  still holds for every other call. It has no network.
- Starting it is a `run`, with the same lease, consult and receipt. It has a
  place in the session's status and rows in the ledger.
- It writes only its own output folder, never the folders later calls run
  from. It reads the workspace read-only, later turns' edits included, as a
  dev server that reloads needs to.
- Any turn in that session may reach it over loopback. Each `run` has its
  own network namespace, so the build has to connect each call to the
  service, for example with a forwarded port or a unix socket that the
  call's policy allows.
- Taint, revocation, lease expiry or the end of the session stops it. After
  a taint, it starts again only once the approver has cleared the session.
  No later session reconnects to it, inherits from it or restarts it: what
  it left behind is data, and the service itself is gone.
- Its answers count like `run` output from the same workspace, since it runs
  the repository's own code, with no network, and only while the session is
  untainted.

This is what makes it different from the hidden background process in the
threat model's persistence row: it is visible and separately owned, with a
receipt when it starts, its own lease and uid, a place in status and rows in
the ledger, and later calls reach it only through that one connection.

## Package screening

Screening a package's name and screening its contents differ enough to shape
the pipeline, so the pipeline has a place for both, though only the first is
planned.

- **Name screening,** before the fetch, in the consult (step 4): the name and
  version against known-bad packages, and against names close to popular
  ones (`reqeusts` for `requests`). It is cheap, and it fits the consult GAS
  already makes. Whether DefenseClaw's rules cover it is open; if not, the
  AMD rules can carry it, or the catalog's green list is the only check on
  names.
- **Artifact screening,** after the fetch and before the sandbox: DefenseClaw
  or Cisco AI Defense reads the wheel or archive, install scripts first. It
  is much more powerful and much more expensive: a wheel can hold thousands
  of files, and compiled files can't be read as text. If AMD wants package
  risk scoring, this is where it lives.
- **The stage exists while it is empty.** Downloads wait in quarantine and
  reach the sandbox only after it, so artifact screening, SBOM checks or a
  malware scanner can be added later without changing the pipeline. Until
  then it passes everything through, as the trusted-site list starts empty.
- **Verdicts are cached** by the artifact's hash and the version of the rules
  that produced them. The same file isn't scanned again in a later session,
  and a rules update rescans it. A verdict is data under the rule above; the
  catalog still decides what is allowed.

## Open questions

- Which DefenseClaw route carries these requests: a request kind for a
  package and for a fetch, or tool calls with structured arguments, the way
  `run` goes today. Until that is settled, the consult takes the same path as
  `run`.
- Whether DefenseClaw's rules cover package names (above).
- Whether DefenseClaw or Cisco AI Defense can screen packages' contents, and
  at what cost.
