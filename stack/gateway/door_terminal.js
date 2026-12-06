// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The session door's terminal: the developer's terminal on the session's
// harness, through this gateway (session_door.js, POST /session/terminal).
//
// The door has read the person's uid from the kernel and checked it is the uid
// that started the session. Here the gateway attaches to the harness's
// terminal on the sandbox helper, as the sandbox's owner, which refuses a
// second client. Then, before anything is relayed, the broker checks the
// attach, that the work's root lease is live and the person is its owner, and
// records axis.terminal.attach (tool_plane/broker.js attachTerminal): a
// terminal the helper or the broker refused has the door's refusal row and no
// other. The gateway relays frames read whole each way: from the person only
// keys and sizes. While attached it asks the broker again every few seconds, and a
// lease the broker no longer confirms live closes the terminal, as the
// gateway closing does. At the end the broker records axis.terminal.detach:
// the bytes each way, the helper's filter's drops by kind, and why it ended.
// A terminal that ended because the harness exited is then told to
// `onHarnessEnded`, which may end the session (unified_server.js).

import { attachTerminal as attachHelperTerminal, encodeDecoded, FrameReader } from "../isolation_sandbox/client/terminal.js";
import { attachTerminal, checkTerminal, detachTerminal } from "./tool_plane/broker.js";

export const TERMINAL_CHECK_MS = 5000;
const CLOSE_GRACE_MS = 2000;
const NOTICE = {
  lease_not_active: "\r\n[gas] the broker no longer confirms the session's lease: this terminal is closed\r\n",
  gateway_closing: "\r\n[gas] the gateway is closing: this terminal is closed\r\n",
};

/**
 * @param {{
 *   sink: object, // the gateway's ledger: the broker process's, or its own
 *   identity: import("./tool_plane/identity.js").SessionIdentity,
 *   terminalSandbox: () => Promise<string|null>, // the sandbox whose harness is on a terminal
 *   socketPath: string, // the sandbox helper's control socket
 *   log?: (...args: unknown[]) => void,
 *   checkMs?: number,
 *   attachHelper?: typeof attachHelperTerminal, // tests replace the helper
 *   onHarnessEnded?: (ended: { lease_id: string, sandbox_id: string }) => void, // after the detach is recorded
 * }} opts
 */
export function createDoorTerminal({
  sink,
  identity,
  terminalSandbox,
  socketPath,
  log = () => {},
  checkMs = TERMINAL_CHECK_MS,
  attachHelper = attachHelperTerminal,
  onHarnessEnded = () => {},
}) {
  const attached = new Set();
  let closing = false;

  function relay({ socket, head, helper, lease, sandbox_id, uid }) {
    return new Promise((resolve) => {
      let bytesOut = 0;
      let bytesIn = 0;
      let dropped = null;
      let reason = null;
      let done = false;
      let timer = null;
      const closeWith = (why) => {
        if (done) return;
        reason = why;
        socket.write(encodeDecoded({ kind: "data", bytes: Buffer.from(NOTICE[why]) }));
        finish();
      };
      const finish = () => {
        if (done) return;
        done = true;
        attached.delete(closeWith);
        clearInterval(timer);
        helper.socket.destroy();
        // end, not destroy: what the harness wrote last, its exit included, goes out first.
        socket.end();
        setTimeout(() => socket.destroy(), CLOSE_GRACE_MS).unref();
        const ended = reason ?? "client_left";
        const out = detachTerminal(sink, {
          identity,
          lease_id: lease.lease_id,
          uid,
          sandbox_id,
          bytes_out: bytesOut,
          bytes_in: bytesIn,
          dropped,
          reason: ended,
        });
        if (!out?.ok) log(`door terminal: its detach was not recorded: ${out?.reason ?? "?"}`);
        log(`door terminal ${sandbox_id} closed: ${ended} (${bytesOut} bytes out, ${bytesIn} in)`);
        resolve();
        if (ended === "harness_ended") {
          try {
            onHarnessEnded({ lease_id: lease.lease_id, sandbox_id });
          } catch (e) {
            log(`door terminal ${sandbox_id}: onHarnessEnded: ${e.message || e}`);
          }
        }
      };
      const toPerson = (frames) => {
        for (const frame of frames) {
          if (frame.kind === "data") bytesOut += frame.bytes.length;
          else if (frame.kind === "report") dropped = frame.report?.dropped ?? null;
          else if (frame.kind === "exit") reason ??= "harness_ended";
          socket.write(encodeDecoded(frame));
        }
      };
      const fromPerson = new FrameReader();
      const keys = (chunk) => {
        try {
          for (const frame of fromPerson.push(chunk)) {
            if (frame.kind === "data") bytesIn += frame.bytes.length;
            else if (frame.kind !== "resize") throw new Error(`a ${frame.kind} frame from the person`);
            helper.socket.write(encodeDecoded(frame));
          }
        } catch (e) {
          log(`door terminal ${sandbox_id}: ${e.message || e}`);
          reason ??= "client_left";
          finish();
        }
      };

      // A person who left while the terminal opened: the end or close came
      // before any listener here, so the attach is let go now.
      if (socket.destroyed || socket.readableEnded) {
        finish();
        return;
      }
      // The person's client reads the answer first, as from the helper itself.
      socket.write(`${JSON.stringify({ status: "ok", body: { kind: "terminal_attached", sandbox_id, pid: helper.pid } })}\n`);
      toPerson(helper.frames);
      helper.socket.on("data", (chunk) => {
        try {
          toPerson(helper.reader.push(chunk));
        } catch (e) {
          log(`door terminal ${sandbox_id}: ${e.message || e}`);
          reason ??= "helper_closed";
          finish();
        }
      });
      helper.socket.on("close", () => {
        reason ??= "helper_closed";
        finish();
      });
      helper.socket.on("error", () => helper.socket.destroy());
      if (head?.length) keys(head);
      socket.on("data", keys);
      // The door's server leaves a connection half open when its client
      // ends it: the person has gone at "end", not only at "close".
      const left = () => {
        reason ??= "client_left";
        finish();
      };
      socket.on("end", left);
      socket.on("close", left);
      socket.on("error", () => socket.destroy());
      attached.add(closeWith);
      // Opened while the gateway closed: close() has gone by, so it ends here.
      if (closing) {
        closeWith("gateway_closing");
        return;
      }
      timer = setInterval(() => {
        if (done || checkTerminal(sink, lease)?.ok) return;
        closeWith("lease_not_active");
      }, checkMs);
      timer.unref();
    });
  }

  return {
    /** The gateway is closing: every attached terminal is closed, and its end recorded. */
    close() {
      closing = true;
      for (const closeWith of [...attached]) closeWith("gateway_closing");
    },
    /** Checks a person's attach and opens the helper's terminal; refuses with an error, or gives what runs it. */
    async open({ peer, size }) {
      if (closing) return { ok: false, error: "gateway_closing" };
      if (!identity.lineageBound) return { ok: false, error: "session_has_no_work" };
      let sandbox_id = null;
      try {
        sandbox_id = await terminalSandbox();
      } catch (e) {
        log("door terminal: no sandbox:", e.message || e);
      }
      if (!sandbox_id) return { ok: false, error: "no_terminal" };
      const uid = peer.uid;
      let helper;
      try {
        helper = await attachHelper(socketPath, { sandboxId: sandbox_id, size });
      } catch (e) {
        log(`door terminal: the sandbox helper refused: ${e.message || e}`);
        return { ok: false, error: /another client/.test(e.message || "") ? "terminal_in_use" : "terminal_unavailable" };
      }
      const lease = attachTerminal(sink, { identity, uid, sandbox_id, rows: size.rows, cols: size.cols });
      if (!lease?.ok) {
        helper.socket.destroy();
        return { ok: false, error: lease?.reason ?? "attach_refused" };
      }
      return { ok: true, run: (socket, head) => relay({ socket, head, helper, lease, sandbox_id, uid }) };
    },
  };
}
