// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Secrets (HEC tokens, the DefenseClaw gateway token) are read from files, never
// from the environment: an env value would sit in mcp.json and in every child
// process's environment, where the harness can read it.

import { readFileSync } from "node:fs";

/** Read a token from its file. An empty or unreadable file is an error for
 *  the caller to report at startup. */
export function readTokenFile(path, { readFile = readFileSync } = {}) {
  let token;
  try {
    token = readFile(path, "utf8").trim();
  } catch (e) {
    throw new Error(`cannot read the token file ${path}: ${e.message || e}`);
  }
  if (!token) throw new Error(`the token file ${path} is empty`);
  return token;
}
