// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Re-offering another MCP server's tools through the SDK's McpServer, which
// takes a Zod shape rather than JSON Schema.

import { z } from "zod";

/** Minimal JSON-Schema -> Zod raw shape for tool input schemas: top-level
 *  properties keep their type and description; anything nested is any. */
export function zodShape(schema) {
  const shape = {};
  const props = schema?.properties || {};
  const required = new Set(schema?.required || []);
  for (const [k, v] of Object.entries(props)) {
    let zt;
    switch (v?.type) {
      case "string": zt = z.string(); break;
      case "number":
      case "integer": zt = z.number(); break;
      case "boolean": zt = z.boolean(); break;
      default: zt = z.any();
    }
    if (v?.description) zt = zt.describe(v.description);
    if (!required.has(k)) zt = zt.optional();
    shape[k] = zt;
  }
  return shape;
}
