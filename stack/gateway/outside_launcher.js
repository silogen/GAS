// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The gateway's side of the launcher's socket (mcp_launcher/protocol.js): an
// MCP client transport to a stdio server the launcher runs contained. The
// first frame says how it was started (its account, policy, limits and
// network) or why it was refused; after that each frame is one MCP message,
// an egress decision of AXIS's proxy, or the stop report.

import { connect as netConnect } from "node:net";
import { JSONRPCMessageSchema } from "@modelcontextprotocol/sdk/types.js";

import { frame, lineSplitter, MAX_LINE_BYTES } from "../mcp_launcher/protocol.js";

const STOP_WAIT_MS = 8000;

export class LauncherTransport {
  /**
   * @param {{ socketPath: string, name: string, token: string, entryDigest: string,
   *   onEvent?: (kind: "egress"|"stopped", record: object) => void, connect?: Function }} args
   */
  constructor({ socketPath, name, token, entryDigest, onEvent = () => {}, connect = netConnect }) {
    this._socketPath = socketPath;
    this._name = name;
    this._token = token;
    this._entryDigest = entryDigest;
    this._onEvent = onEvent;
    this._connect = connect;
    this._sock = null;
    this._closed = false;
    this.started = null;
    this.stopped = null;
  }

  start() {
    if (this._sock) throw new Error("LauncherTransport already started");
    const sock = (this._sock = this._connect(this._socketPath));
    return new Promise((resolve, reject) => {
      let settled = false;
      const settle = (fn, value) => {
        if (settled) return;
        settled = true;
        fn(value);
      };
      const lines = lineSplitter({
        maxBytes: MAX_LINE_BYTES,
        onOverflow: () => {
          const e = new Error(`a line from the launcher passed ${MAX_LINE_BYTES} bytes`);
          settle(reject, e);
          this.onerror?.(e);
          sock.destroy();
        },
        onLine: (line) => {
          let f;
          try {
            f = JSON.parse(line);
          } catch {
            this.onerror?.(new Error("the launcher sent a line that is not JSON"));
            return;
          }
          if (!settled) {
            if (f?.started) {
              this.started = f.started;
              settle(resolve);
              return;
            }
            const reason = f?.refused?.reason ?? "no answer";
            const e = new Error(`the launcher refused ${this._name}: ${reason}`);
            e.refused = reason;
            settle(reject, e);
            sock.destroy();
            return;
          }
          if (typeof f?.mcp === "string") {
            let message;
            try {
              message = JSONRPCMessageSchema.parse(JSON.parse(f.mcp));
            } catch (e) {
              this.onerror?.(e);
              return;
            }
            this.onmessage?.(message);
          } else if (f?.egress) {
            this._onEvent("egress", f.egress);
          } else if (f?.stopped) {
            this.stopped = f.stopped;
            this._onEvent("stopped", f.stopped);
          }
        },
      });
      sock.on("connect", () =>
        sock.write(frame({ op: "start", name: this._name, token: this._token, entry_digest: this._entryDigest })),
      );
      sock.on("data", (c) => lines.push(c));
      sock.on("error", (e) => {
        settle(reject, e);
        this.onerror?.(e);
      });
      sock.on("close", () => {
        settle(reject, new Error(`the launcher closed the connection for ${this._name}`));
        if (this._closed) return;
        this._closed = true;
        this.onclose?.();
      });
    });
  }

  async send(message) {
    if (!this._sock || this._closed) throw new Error("Not connected");
    this._sock.write(frame({ mcp: JSON.stringify(message) }));
  }

  /** Asks the launcher to stop the server and waits for its report (`stopped`), at most STOP_WAIT_MS. */
  async close() {
    const sock = this._sock;
    if (!sock || this._closed) return;
    const gone = new Promise((r) => sock.once("close", r));
    sock.write(frame({ op: "stop" }));
    await Promise.race([gone, new Promise((r) => setTimeout(r, STOP_WAIT_MS).unref())]);
    sock.destroy();
  }
}
