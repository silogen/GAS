#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

import { existsSync, readFileSync } from "node:fs";
import { conversationIdFromClaudeJson } from "../shared/liveb_sibling_revoke.js";

const p = process.argv[2];
const text = p && existsSync(p) ? readFileSync(p, "utf8") : "";
process.stdout.write(conversationIdFromClaudeJson(text));
