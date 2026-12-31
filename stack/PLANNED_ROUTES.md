<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Planned routes: the registry hop, WebFetch, WebSearch and the service envelope

WebFetch and WebSearch are built ([`gateway/web_fetch.js`](./gateway/web_fetch.js),
[`gateway/web_search.js`](./gateway/web_search.js)); the registry hop and the
service envelope are not. It designs four routes that bring something into a
session from outside it, and the change all four depend on: taint that lasts
the work, not only the session. Each has its entry in the threat model:
WebFetch and WebSearch under
[Threats and controls](../THREAT_MODEL.md#threats-and-controls), the others
under [Planned routes](../THREAT_MODEL.md#planned-routes-not-built) before
any of them is built.

- **The registry hop** fetches packages on the host, by name and version,
  from registries the catalog names, and hands them to the session sandbox,
  where they are installed with no network.
- **WebFetch** fetches text pages on the host, from sites the catalog names.
- **WebSearch** sends a query, from the host, to one search provider the
  catalog names, and returns titles, snippets and links as text.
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

A resumed conversation is a new session on the same root lease. Before
`GAS_WORK_TAINT`, nothing carried the taint into it, or into a sub-agent
started by
[`scripts/spawn_subagent_session.sh`](./scripts/spawn_subagent_session.sh).
So a session that read outside content could write files and end, and a
later session on the same work read them as ordinary workspace content. The
gap existed for anything a tainted session writes through `run`, independent
of the routes below. The design below closes it; "The work's taint as built"
says how.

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
- The work is tainted for a starting session while any session on it is
  tainted, not lifted, and can reach it (below).
- A work with no taint history starts untainted. A work whose sessions are
  all cleared or lifted starts untainted too.

**Where a tainted session's content can reach a later one.** Two ways, and a
taint carries along each one only:

- *The work's files.* The tainted session ran a call that could change them
  after it was tainted: any call on a lease wider than ReadOnly, the
  gateway's file tools, and the parent's copy of a sub-agent's inbox
  included. The gateway marks it (`wrote`) before the call runs. A clear and
  a new taint start with nothing marked: what was written before the clear
  was the approver's to see.
- *The conversation.* A resume continues the harness conversation, whose
  transcript holds the outside content, and no tool result brings it back
  for the screen to see. A session on the same conversation as a tainted one
  inherits it whether or not files changed.

A session that only read outside content, and then a new conversation on the
work, leaves no taint behind. What cannot be told counts: a row with no
`wrote`, or a session or row with no conversation named, carries both ways.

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
  needs more is held for the approver. Having held nothing before the taint,
  it does not widen on its own either: any turn wider than ReadOnly is held.
- A sub-agent starts tainted if its parent is tainted or the work is. A
  sub-agent's own taint that isn't cleared when it ends taints its parent.
  The `delegate` tool (#69) already does both, and reuses the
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

### The work's taint as built

`GAS_WORK_TAINT` (on by default). When the unified gateway binds a session
to its work, it asks the broker for the work's `axis.taint` rows
(`taint.history`, read from the ledger's `campaign_id`) and folds them as
above ([`shared/work_taint.js`](./shared/work_taint.js)), each session by its
newest row, which carries its whole taint so far. Every row says `wrote` and
the session's `conversation_id` (`GAS_HARNESS_CONVERSATION_ID`). A tainted
work taints the session before its first turn, with reason `inherited`, the
sources' tools, rule ids and digests, and an `inherited` list naming each
source session with its evidence and `carried_by` (`files`,
`conversation`); `gas-approve list` shows it. The session writes that taint
as one `axis.taint` row once its lease is bound, as it does a taint it took
before the bind, so every row names the work.

- A ledger that can't give the history (an error, or more than 5000 sessions with a row)
  taints the session with `work_taint_unreadable`: failing closed.
- The project door's pull to the developer's checkout is refused (409,
  `work_tainted`) while files changed under a taint not cleared, this
  session's or an earlier one's, or while the history can't be read. Out
  there no taint cap holds the files. The catalog's `tainted_exits` can let
  a pull, a review into a new directory, or a release through without a
  person when GAS's own checks of what the changes add pass (the publish
  scan and DefenseClaw, [`gateway/exit_check.js`](./gateway/exit_check.js)).
  That is the catalog granting an exit, which DefenseClaw can only narrow:
  a pass clears no taint, and the next exit is checked again.
- The approver who decides on that taint, on a held turn or a plan, sees
  what changed ([`gateway/work_changes.js`](./gateway/work_changes.js)): from
  the lease the taint whose writes began first (`wrote_at`) started from
  (`wrote_base`, else the work-root) to what a pull would bring, the
  sandbox's files synced back first, as a list and a diff, with
  DefenseClaw's advice on what the changes add, overall and file by file.
  `gas-approve list` clips the diff; `gas-approve show` gives it with the
  digest a clear takes, and the gateway checks that digest against the files
  before it clears. Files that could not be compared clear nothing. Every changed file's whole diff
  follows the request as pages, up to 8 MB a request, which the approver
  service keeps while it is pending: `gas-approve files` lists each changed
  file with DefenseClaw's verdict on it, and `gas-approve show <id> <file>
  [page]` reads one page by page. A file with too many changed lines for a
  diff is shown as it is now. The advice is shown and recorded; it holds nothing and clears
  nothing. The approval rows keep the digest, the counts, the advice and the
  decision, so a later reader can tell what the approver was shown and what
  DefenseClaw said (`TELEMETRY_CONTRACT.md` §3.12).
- A `delegate` sub-agent inherits the parent's taint as before and the
  work's on top. When it ends, only taint it took itself flows back to the
  parent, not `inherited` or `work_taint_unreadable`.
- The stdio connector reads the same history once its lease is bound and
  exits (code 2) on a tainted or unreadable work.
- `GAS_WORK_TAINT=off` skips the read.

### Coarse on purpose

This is coarse on purpose: once a session wrote under a taint, every later
session on the work starts tainted until an approver clears it, even a session
that never touches what the tainted session wrote, and the gateway counts a
call that could change files, not a change it saw. In exchange it's simple,
it uses rows the ledger already writes, and moving to a finer model later
only loosens it, which is the safe direction to change a control in. The
cost to developers is more approvals, so measurements of how long tasks take
should count them. `tainted_exits` takes some of them back without making
the taint finer: by default a review into a new directory is checked
unattended, and a desk can let a release or a pull be too.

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
- **Search results saved to disk** keep their outside origin. Every set of
  results taints the session that asked for it, and so the work.
- **A service's output** counts as workspace output from `run`: a service
  runs the repository's own code, with no network, and only while its
  session is untainted.

## The rule for every route: state may persist, authority may not, provenance must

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
information, as text. WebSearch is for finding information: a query goes
out, and links and snippets come back, as text. Each resource is classed by
what it is, not by the site that serves it.

- **Green:** a catalog row allows it, and the route takes it.
- **Amber:** a catalog row sends it to the approver, a separate principal, or
  refuses it. That is AMD's policy, set in the catalog.
- **Red:** the route refuses it in its own code. No catalog row can allow it;
  otherwise red would only be amber.

| Resource | Registry hop | WebFetch | WebSearch |
|---|---|---|---|
| A package name and version the catalog allows, from a registry it names, hash checked | green | not this route | not this route |
| An entry in the lockfile at the work's pinned commit | green | not this route | not this route |
| Any other package from a registry the catalog names, including a lockfile entry added during the session | amber; refused in a tainted session | not this route | not this route |
| A registry the catalog doesn't name | red: adding one is a catalog change, not an approval | not this route | not this route |
| A documentation page on a site the catalog names | not this route | green | not this route |
| Any other text page: an article, a forum, an issue | not this route | amber | not this route |
| A file by URL: a wheel, an archive, a release asset, a binary | red | red | not this route |
| Any other URL | red | amber or red, by policy | not this route |
| Not HTTPS, an IP address, credentials in the URL, a redirect off the allowlist | red | red | red: such a result is dropped |
| A query of up to 400 characters, with no URL in it, to the search provider the catalog names | not this route | not this route | green or amber, by the row; amber in a tainted session, whatever the row says |
| A search provider the catalog doesn't name | not this route | not this route | red: adding one is a catalog change, not an approval |
| A longer query, or one with a URL or a credential of a shape GAS knows in it | not this route | not this route | red |
| A result: a title, a snippet and a URL, as text | not this route | not this route | green, and it taints, whatever site it comes from |
| A provider's own answer or summary, a page's full text, an image | not this route | not this route | red |

- Green needs both a policy that allows the package and a hash that matches.
- WebFetch's red is also decided by the response: anything that isn't text
  is refused, whatever site served it. Text from a paste site or an issue is
  information, so it is amber, and taint covers what the model does with it
  next.
- WebSearch's results may come from any site, including those WebFetch
  sends to the approver: the query goes to the provider, not to them, and
  what comes back is a snippet, which taints. A result's link is a URL like
  any other, which WebFetch classes if the model asks for it. A search hit
  is not a grant.
- In a tainted session, the hop takes only green entries from the lockfile at
  the work's pinned commit, WebFetch only pages under trusted prefixes, and
  WebSearch treats every query as amber (both below).

## How a request is decided: policy grants, DefenseClaw narrows

GAS holds the authority. DefenseClaw can refuse, hold or narrow a request,
but never grant one. The catalog and the lease answer "may this kind of
resource be fetched at all?"; the policy engines answer "is this
particular request dangerous?". A route runs only if every step says yes, in
this order:

1. **The route's own refusals.** Anything red is refused before anyone is
   asked: a URL given to the hop; for WebFetch, a URL that isn't HTTPS, an IP
   address, or credentials in the URL; for WebSearch, a query longer than 400
   characters, or with a URL or a credential of a shape GAS knows in it. No
   catalog row or approver can overrule these.
2. **The lease.** A live lease whose envelope allows the route. Taint narrows
   it here: in a tainted session, the hop takes only green entries from the
   pinned lockfile, WebFetch only trusted prefixes, and WebSearch treats
   every query as amber.
3. **The catalog class.** Green goes on. Amber goes to the approver, or is
   refused, as the row says. Anything the catalog doesn't list is refused.
4. **The consult on the request.** The policy engines judge the specific
   package, URL or search query, as they judge each `run`
   (`GAS_POLICY_ENGINES` in [`README.md`](./README.md)); with DefenseClaw
   and the AMD rules both judging, the default, the stricter verdict
   decides. It looks for a name close to a popular package, a known-bad
   package, or a URL or search query that carries data out: a secret, a key,
   a customer's name in a URL's path or query string, or in a search's words.
   It can refuse the request or hold it for the approver, but never let
   through what steps 1 to 3 refused. An alert holds the request for the
   approver, since these routes bring code or outside text in. A consult that
   can't answer refuses the request, as an engine with no answer does for
   `run` (`guard_unavailable`).
5. **The receipt.** The decision is recorded and the receipt issued before
   anything is fetched.
6. **The fetch,** from the named registry, site or search provider only.
   Each redirect goes back through steps 1 to 4.
7. **The check on the result:** for the hop, the hash checks and the
   screening stage; for WebFetch and WebSearch, the ingress screen.
8. **The ledger** records every step's answer on the call's row.

A service's start command is a command like any other `run`: the same lease,
consult and receipt.

## The registry hop

Python first, through pip; npm, for a work's lockfile, on the same design ([npm](#npm)).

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

Built ([`shared/registry/npm_hop.js`](./shared/registry/npm_hop.js)), on
the same design, for a work's `package-lock.json` (versions 2 and 3), and
for packages by name. A catalog row with `ecosystem: npm` names the index,
`nodejs.org` among its file hosts, and the Node release (with its npm) by
exact version and the sha256 of its tarball per platform. The host plans the
lockfile without running npm
([`shared/registry/npm_lockfile.js`](./shared/registry/npm_lockfile.js)):

- a registry package pinned by the lockfile's sha512 is green, whichever
  registry the lockfile recorded it from: its tarball comes from the row's
  index and is checked against that sha512;
- with no sha512, `lock_hashes: strict` (the default) refuses it, and
  `lock_hashes: registry` takes the sha512 the index publishes and records
  it; a tainted session refuses it;
- a tarball by URL on one of the row's hosts, with a sha512, is amber; git
  dependencies, local paths outside the project's workspaces, plain http
  and registries that need a credential are refused;
- optional packages for another platform are left out.

The sandbox's `npm ci` runs offline, with `--ignore-scripts` and no shell
for one, on a pinned copy of the lockfile that gives every entry the URL
and sha512 it was fetched and checked by, so npm finds each tarball in its
cache by that digest; the workspace's lockfile is put back after. npm reads
a package's metadata document when a peer range in the lockfile is not met:
the host fetches that document from the index and the install runs again,
three times at most; a tarball npm asks for is a refusal. Install scripts
run, after the install and with no network, for the packages the row's
`allow_scripts` names and those the approver allows; the rest stay off, and
the install goes on. An install script that downloads its package's
binary with `prebuild-install` fails with no network, and then fails to
compile it, since the sandbox has no compiler. The row's `prebuilt` pins
such binaries: each by package, exact version, platform, release URL on
one of its file hosts, and sha256, and named as prebuild-install names it,
for the pinned Node's ABI or a Node-API version. The host fetches one
after the receipt, only for that package and version on the sandbox's
platform and only when its install script runs, checks it in quarantine,
and delivers it to a folder `npm_config_<package>_local_prebuilds` names,
where prebuild-install looks before it downloads. A rebuild must find the
same binaries in the catalog, or installs nothing (`restore_changed`). A
package that ships its binaries inside its npm tarball, such as
`better-sqlite3` 13.2, needs none of this. The pinned Node's `bin/` and `lib/` are unpacked by the
sandbox's Python (under AXIS, GNU tar fails to create files with EPERM)
and stay in `node_modules/.gas-node`, which sync-back never brings home, for
the model's own `npm` and `node`.

By name (`ecosystem: npm`, `packages: ["is-odd@^3"]`): a version, a range
or a dist-tag of a package on the row's index, never a URL, a path, git or
an alias; 20 names at most; refused in a tainted session. The host does not
run npm, so the sandbox's npm resolves the tree
([`shared/registry/npm_resolve.js`](./shared/registry/npm_resolve.js)):

- a name the row's `allow` does not list goes to the approver before the
  index is asked about it;
- the host fetches the metadata documents of the tree it guesses, both
  forms of each, then records the receipt, so nothing but metadata comes
  before it;
- the sandbox's `npm install --package-lock-only` runs offline in a scratch
  project; when it stops on a document the host did not guess, the host
  fetches it and npm resolves again, eight times at most, 1000 documents
  at most;
- of the lockfile npm wrote, the host keeps only each entry's path and
  version. Each must be a version a document the host fetched publishes;
  its tarball URL is the row's, and its sha512, install script, bin,
  platform and dependencies are the document's. Each must also be reached
  from the request, as node finds it, at a version inside the range that
  asks for it (a dist-tag, the version the tag names), so a name on the
  row's list cannot bring an older version or a package nothing needs past
  the approver. A bundled package counts only inside a package the walk
  reached. Anything else is refused;
- a dependency the row does not list is amber, shown to the approver with
  what required it; then the install goes on as for a lockfile, in the
  scratch project, and its packages are moved into the workspace's
  `node_modules`. The workspace's own `package.json` and lockfile are not
  changed;
- a rebuild takes exactly the paths, versions and sha512s the install
  recorded, with no resolve: a file the index no longer serves the same, or
  a record that does not name them, installs nothing.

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
  publish: `readthedocs.io`, `github.io`, and the Q&A pages of vendor
  documentation sites.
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
- A page is fetched once and kept for the session, at most `page_bytes`.
  `web_fetch` with no `start` fetches it and returns the first
  `result_chars`. `start` reads that many characters from that offset of
  the body already fetched. Nothing is sent, and the call takes no place
  in the session's count. The turn's lease must still hold the web item,
  and a tainted session gets a later slice only from a trusted prefix.
  The data rules and the approver are not asked again:
  they judged the URL when it left, and the approver approved that page.
  A cut result names the characters kept, the page's digest, and the next
  `start`. A `start` past the end is GAS's own words. Omitting `start`
  fetches the page again and replaces the kept body.
- Not yet: saving a fetched page to disk with its outside origin, or the
  service envelope.

## WebSearch

WebSearch's primary risk is outbound disclosure through its queries, not
inbound compromise through its results. Screening, taint and the approver
handle what comes in. Nothing recalls a query once it is sent: a query that
puts an internal codename next to an error string, or names an API that
isn't released, has told the provider, even if every result is withheld. So
most of what follows limits the query.

It exists because developers will search somehow. The model provider's own
web search runs on its side, where neither the session sandbox nor the
ingress screen sees the query or the results, so the launch denies the
harness's own search, and with the harness in the session VM the gateway
takes it out of every request. Without a governed route, search happens
anyway: results get pasted into the prompt, where they count as the
developer's own words, or a search server is added under `GAS_MCP_SERVERS`,
where only the data rules see the query. WebSearch lets GAS judge each query
before it leaves, issue a receipt for it, and keep the search visible.

- It is a GAS tool on `/mcp`, like the file tools, but it runs on the host,
  because the session sandbox has no network interface.
- It finds; it never fetches. Reading a page is WebFetch's job, under
  WebFetch's rules.
- It asks one search provider, which the catalog names, with a credential
  the gateway holds. The credential never reaches the sandbox or the model.
  Nothing identifies the developer or the session to the provider: no
  cookies, no workspace configuration, and one account for the gateway.
- The model sends a query and nothing else: no URL, no endpoint and no
  provider option. The gateway asks the provider for plain results.

### What leaves: the query

- The query is free text in the model's words, a wider way out than a URL.
  It is capped at 400 characters. A query with a URL in it is red: a URL is
  WebFetch's to class, and a provider that fetched it would carry the query
  to a site the attacker picked. So is a query with a credential of a shape
  GAS knows in it: it never leaves, whatever the data rules answer.
- The consult's data rules run on it, and so does DefenseClaw's LLM judge.
  The rules catch known secret shapes; a codename, a customer's name or the
  name of an unreleased API needs the judge. An alert holds the query for
  the approver.
- In a tainted session, every query is amber, whatever the row says: held
  for the approver, unless the row refuses amber queries. What the session
  read may be steering it, so the approver sees exactly what would leave,
  secrets masked as in a held command, and approves only that query. A push
  from a tainted session waits for the approver for the same reason: data
  leaving. Refusing instead would make search a one-shot: the first search
  taints the session, and only clearing the taint, which reopens everything
  else too, would let it search again.
- Searches the model asks for in one response are judged as the session
  stood when it asked, since all of them were written before any result was
  read. The taint lands when the next model request carries the results, as
  for any tool result.
- No check on one query sees what the queries say together. Every query
  from every session goes to one provider, from one AMD account, and
  together they describe what AMD is working on. That is for the provider's
  terms to limit, and for AMD to watch in the ledger (open questions).

### What comes in: the results

- Results are text: for each, a title, a snippet and a URL. A provider's own
  answer or summary, a page's full text and an image are red. Once a
  provider writes the answer, nothing says which site a sentence came from:
  its citations are the provider's claim, the screen reads the provider's
  words rather than a site's, and the record's digests describe text no site
  wrote.
- A result whose URL isn't HTTPS, is an IP address or has credentials in it
  is dropped, and so is one given only as a redirect through the provider.
  If the catalog row names the sites results may come from, any other result
  is dropped too, whatever the provider returned.
- The results go through the ingress screen like any outside content: what
  it flags is withheld, and the session is tainted, whichever sites they
  come from, trusted prefixes included. A snippet is the provider's copy of
  a page, chosen by the provider's ranking, and trust is WebFetch's decision
  about a page it fetched. Trusting snippets as well would add a second
  trust model to reason about. Search results taint; WebFetch decides
  whether a page is trusted.
- No setting can make search results count as workspace content: the
  gateway refuses to start with a `GAS_WORKSPACE_TOOLS` that names
  WebSearch.
- A result's link carries nothing from the search. WebFetch classes it like
  any other URL, so in the session the search tainted, it fetches only
  trusted prefixes. A search hit is not a grant.

### The catalog row

A new egress kind, `search`, in the catalog row the lease comes from:

- the provider, by the HTTPS URL of its API. A provider the catalog doesn't
  name is red: adding one is a catalog change, not an approval;
- whether a query from an untainted session is green, or amber, so that
  every query waits for the approver: a row for open-source work can let
  queries go, and a row for unreleased work can hold them all. A work whose
  catalog has no `search` row has no WebSearch;
- optionally, the sites results may come from;
- the row's approval, as for any catalog row;
- lower limits than the defaults, if AMD wants them (below).

A provider can be named only if it answers from its own index and returns
results to the gateway as data. A provider that fetches a page because a
query names it would carry the query to that page's site. One that answers
through its own model, as grounding services do, has the flaw of the model
provider's own search: a model on its side reads the pages, and GAS sees
only the answer.

### What is recorded

The receipt and the call's `axis.toolcall` row record the provider; the
query, with secrets masked as a command's are in `argv_redacted`; its digest
and length; the class and any approval; the consult's verdicts; and for the
results, their number, each URL, the digest of their text and the screen's
verdict. A held or refused query is recorded the same way, so the ledger
shows what left and what was stopped. Where the provider's terms forbid
keeping results, the row keeps the digest and not the URLs.

### Limits

One query per call, up to 400 characters; up to 10 results, each with a
title of up to 200 characters and a snippet of up to 500, 16 KiB in all; 10
seconds per call; and 20 queries per session. A catalog row can lower these
but never raise them: a longer query is a wider way out, and more results a
wider way in.

This is the developer-experience cost: every search taints the session, and
so the work. After it, WebFetch fetches only trusted prefixes, the registry
hop takes only green entries from the pinned lockfile, each further search
and the next push wait for the approver, and later sessions on the work
start tainted until the approver clears it. That is what reading one page
from a site that isn't trusted costs. WebSearch is for finding where to
look, at the start of a task.

### As built

[`gateway/web_search.js`](./gateway/web_search.js) and
[`shared/web_search.js`](./shared/web_search.js), where the design left room:

- The tool is `web_search` on the gateway's `/mcp`. It is offered where a
  catalog row names a provider and `GAS_WEBSEARCH_KEY_FILE` holds the key,
  and Claude Code's launch then allows it. The model provider's own search
  stays off the model path.
- The catalog item is `{"audience": "search", "provider", "format",
  "queries"}`, with optional `sites` and `limits`. `queries` is the green or
  amber setting, `allow` or `require_approval`; the row's own `approval`
  still decides whether its turn is held.
- The check on the query is DefenseClaw's data rules on the inspect route,
  as for an outside call's arguments; the LLM judge counts wherever
  DefenseClaw runs it there. The policy engines that judge `run` are not
  asked: they judge commands. A confirm holds the query for the approver.
- The receipt is `axis.search.intent`, written before the query leaves, by
  the broker when `GAS_BROKER_SOCKET` is set.
- The approver gets a request of kind `search`, and `gas-approve list` shows
  the query, redacted. Approving it approves that query and clears no taint.
- A tainted session keeps its search item: `exceedsTaintCap` doesn't count
  it, so the session's search turn is neither narrowed nor held, and each
  query is held instead.
- A query with a credential of a shape GAS knows in it (AWS, GitHub,
  Anthropic, OpenAI and Slack keys, PEM private keys:
  [`shared/credential_shapes.js`](./shared/credential_shapes.js)) is red,
  refused before DefenseClaw is asked. On Halo, DefenseClaw's rules judged
  a query carrying AWS's documented example key clean, so the check on what
  leaves no longer rests on them alone.
- Besides the design's rules on links, a link longer than 2,048 characters
  is dropped: it carries text past the snippet's cap.
- The first format is Brave's web search API; the stand-in provider in the
  tests speaks it.
- Not yet: WebFetch, so a result's link can't be read in the session, and a
  live provider, which needs AMD's contract and key.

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

Where it stands:

- The catalog item is `"services"` (or `{"audience": "services",
  "scopes"}`), with no other field. A row without it has no services, and a
  tainted session holds none, as with every egress but web, search and a
  narrowed registry claim.
- The broker issues a service receipt (`commitServiceStart`) only under a
  live lease that holds the item, for the digest of the service's id, argv
  and env, and the helper redeems it once (`service.redeem`), with the lease
  still live, still holding the item, and the policy the service runs under
  one the lease is entitled to (`axis.service.intent`,
  `axis.service.redeemed`).
- The sandbox side, a service as its own uid reached through a port only the
  host dials, is in the isolation sandbox's README, "Services".
- The gateway's side is `open_service` and `close_service`
  (`GAS_SERVICE_PORTS=on`, `gateway/service_tool.js`): the approval per open,
  the receipt, a port on 127.0.0.1 per service that takes only the owner's
  token, which the session door gives them and the model never sees, a
  `Content-Security-Policy` on every answer that keeps what its pages send
  to that port (`THREAT_MODEL.md` says what it leaves open), and
  `axis.service_open`, `axis.service_traffic` and `axis.service_close`.
- As built it differs from the design above in two ways. It runs from the
  turn's own lease, not a lease of its own, so it lasts as long as that
  lease: to the turn's end, unless the next turn keeps the lease. And only
  the owner's browser reaches it, never a turn.
- Not yet: websockets, TCP servers and a turn's own connection to a service
  (they need AXIS's loopback mode).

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
  package, a fetch and a search, or tool calls with structured arguments,
  the way `run` goes today. Until that is settled, the consult takes the
  same path as `run`.
- Whether DefenseClaw's rules cover package names (above).
- Whether DefenseClaw or Cisco AI Defense can screen packages' contents, and
  at what cost.
- Which search provider. As of November 2026: Bing's search APIs were
  retired in August 2025, and their successor answers through a model,
  which rules it out (above). Google's Custom Search JSON API takes no new
  customers and stops on 1 January 2027, and Google's whole-web search is
  for partners only. That leaves an independent index, such as Brave's; an
  AI search API, if it answers from its own index without fetching pages;
  or, for documentation only, an index of the catalog's sites that AMD runs,
  or a cloud search service limited to those sites under AMD's account.
- What the provider learns from the queries, the main risk above: every
  query, when and how often, from one AMD account. Its terms decide how long
  it keeps them and what it may do with them; Brave's API, for example,
  keeps query logs for 90 days unless an enterprise plan turns retention
  off. An index of the catalog's sites that AMD runs keeps documentation
  queries inside AMD. Whether AMD gives the rules or the judge a list of
  names that may not leave (codenames, unreleased products and APIs,
  customers) is AMD's call, and such a list is sensitive in itself.
- What the ledger may keep of the results. Some providers' terms forbid
  storing them without a separate agreement, Brave's among them; the row
  then keeps digests, not URLs.
- Whether the screen withholds a flagged result alone, or the whole set.
  Today it withholds a whole tool result.
