<!--
Copyright © Advanced Micro Devices, Inc., or its affiliates.

SPDX-License-Identifier: MIT
-->

# Security Policy

## Reporting a Vulnerability

Do not report security vulnerabilities through a public GitHub issue or pull request.

Report potential vulnerabilities to the AMD Product Security Incident Response Team at
[psirt@amd.com](mailto:psirt@amd.com), following the instructions in the
[AMD Vulnerability Disclosure Policy](https://www.amd.com/en/resources/product-security.html).
Include the affected GAS version or commit, the platform (Linux or Windows) and catalog, the impact,
reproduction steps, and a minimal proof of concept when possible.

AMD follows coordinated vulnerability disclosure. Please allow time for the report to be acknowledged,
investigated and remediated before public disclosure.

## Supported Versions

Security fixes are developed on `main` and included in subsequent releases. Run the latest release.
Older releases may not receive backported fixes unless a release notice says otherwise.

## What counts as a security report

GAS governs what an AI agent may do on a machine, and it fails closed: when it cannot enforce a control,
it refuses the action. A report that shows any of these is a security report:

- an action taken without the authority its turn was given (a write, a push, a send or a fetch the
  catalog row does not allow, or one that skipped its approval);
- a command escaping its sandbox or the session microVM;
- a credential or a file outside the project reaching the agent;
- an action with no audit record, or an audit record that can be changed without detection;
- a control that fails open.

[`THREAT_MODEL.md`](./THREAT_MODEL.md) says what GAS defends against and what is out of scope, and
`redteam/known_gaps.json` lists the gaps that are already known.
