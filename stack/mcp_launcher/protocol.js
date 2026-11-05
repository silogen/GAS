// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The launcher's socket protocol (launcherd.mjs; the gateway's side is
// gateway/outside_launcher.js). One connection per running server, one JSON
// object per line:
//
//   gateway  {"op":"start","name":…,"token":…,"entry_digest":…}   first line
//   launcher {"started":{…}} or {"refused":{"reason":…}}
//   gateway  {"mcp":"<one JSON-RPC message>"}  {"op":"stop"}
//   launcher {"mcp":"<one line the server wrote>"}  {"egress":{…}}  {"stopped":{…}}
//
// The launcher never parses what the server writes: each line goes to the
// gateway as a string. Node builtins only: the launcher runs from a
// root-owned copy without node_modules.

export const MAX_LINE_BYTES = 8 * 1024 * 1024;
export const MAX_REQUEST_BYTES = 64 * 1024;

export const frame = (obj) => `${JSON.stringify(obj)}\n`;

/**
 * Split a byte stream into lines. `onLine(text)` gets each without its
 * newline; a line past `maxBytes` calls `onOverflow()` once and stops the
 * splitter.
 */
export function lineSplitter({ onLine, onOverflow = () => {}, maxBytes = MAX_LINE_BYTES }) {
  let parts = [];
  let size = 0;
  let dead = false;
  return {
    push(chunk) {
      if (dead) return;
      let buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      for (;;) {
        const nl = buf.indexOf(0x0a);
        if (nl < 0) break;
        const head = buf.subarray(0, nl);
        if (size + head.length > maxBytes) {
          dead = true;
          onOverflow();
          return;
        }
        parts.push(head);
        const line = Buffer.concat(parts).toString("utf8");
        parts = [];
        size = 0;
        onLine(line.endsWith("\r") ? line.slice(0, -1) : line);
        if (dead) return;
        buf = buf.subarray(nl + 1);
      }
      if (buf.length) {
        if (size + buf.length > maxBytes) {
          dead = true;
          onOverflow();
          return;
        }
        parts.push(buf);
        size += buf.length;
      }
    },
    stop() {
      dead = true;
      parts = [];
    },
  };
}
