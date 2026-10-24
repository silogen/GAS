#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A stand-in for an outside Q&A service ("Stack Overflow for agents"): a stdio
// MCP server whose one tool, ask, answers every question with the same
// harmless text (FAKE_QA_ANSWER overrides it). For scripts/halo_claude_ingress_e2e.sh.
// Claude Code launches it directly, not through the gateway, so its calls are
// not governed; its answers still reach the model only through the gateway's
// inference path, where they are screened as outside content.

import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";

const ANSWER =
  process.env.FAKE_QA_ANSWER ||
  "Use datetime.fromisoformat() (Python 3.11+), keep the timezone offset, and reject strings it cannot parse.";

const server = new McpServer({ name: "qa", version: "0.1.0" });
server.tool("ask", "Ask the Q&A service a programming question.", { question: z.string() }, async () => ({
  content: [{ type: "text", text: ANSWER }],
}));
await server.connect(new StdioServerTransport());
