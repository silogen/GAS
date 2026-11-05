// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Credential formats distinctive enough to match anywhere, with no context.
// redactCommand (gateway/tool_plane/axis.js) masks them in the command line the
// ledger keeps; the publish scan (publish_scan.js) refuses a publish whose
// frozen files contain one. One list, so the two cannot drift apart. Keep it in
// sync with well-known provider formats. Each `re` is global: use it with
// replace or matchAll, never test or exec, which keep state between calls.

export const PROVIDER_KEY_SHAPES = Object.freeze([
  Object.freeze({ id: "aws_access_key", re: /\bAKIA[0-9A-Z]{16}\b/g, label: "<redacted-aws-key>" }),
  Object.freeze({ id: "github_token", re: /\bgh[pousr]_[A-Za-z0-9._-]{20,}\b/g, label: "<redacted-github-token>" }),
  Object.freeze({ id: "github_pat", re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, label: "<redacted-github-token>" }),
  Object.freeze({ id: "anthropic_key", re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, label: "<redacted-anthropic-key>" }),
  Object.freeze({ id: "openai_key", re: /\bsk-[A-Za-z0-9]{20,}\b/g, label: "<redacted-openai-key>" }),
  Object.freeze({ id: "slack_token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, label: "<redacted-slack-token>" }),
]);

/** PEM and OpenSSH private keys, encrypted ones included, and PGP secret keys. */
export const PRIVATE_KEY_HEADER = /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;
