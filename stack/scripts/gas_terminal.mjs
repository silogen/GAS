#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Attach this terminal to the harness running on a terminal in the session VM
// (the gateway's HARNESS_TTY=1).
//
//   node scripts/gas_terminal.mjs attach [--socket PATH] [--sandbox ID]
//
// --socket defaults to SANDBOX_SOCKET, the sandbox helper's control socket,
// and --sandbox to your only sandbox with a harness on a terminal. The helper
// reads who you are from the kernel: only the sandbox's owner attaches, one
// client at a time. What the harness draws reaches this terminal only as the
// helper's filter passed it. A person whose session the session door started
// attaches through the door instead (session_door.mjs start --interactive).
//
// Ctrl-Space detaches, and the harness goes on; attach again to come back. While
// attached the window title names GAS and the sandbox: the harness cannot set
// a title, so a screen that says you have left it, under that title, is the
// harness's. When the harness is refused a new process (a `!` command, a hook,
// the status line), this says so on a line of its own and in the title.
// Exits with the harness's exit code when it ends, 0 on a detach, 1
// when the helper refuses or the terminal closes, 2 when the helper cannot be
// reached.

import { attachTerminal } from "../isolation_sandbox/client/terminal.js";
import { detachKeyOrExit, runTerminal, sizeNow } from "./terminal_client.mjs";

const [cmd, ...rest] = process.argv.slice(2);
const valueOf = (flag) => {
  const at = rest.indexOf(flag);
  return at >= 0 ? String(rest[at + 1] || "").trim() : null;
};
const socketPath = (valueOf("--socket") ?? process.env.SANDBOX_SOCKET ?? "").trim();
const sandboxId = valueOf("--sandbox");
if (cmd !== "attach" || !socketPath || sandboxId === "") {
  console.error("usage: node gas_terminal.mjs attach [--socket PATH] [--sandbox ID]  (or set SANDBOX_SOCKET)");
  process.exit(2);
}

const detach = detachKeyOrExit("[gas-terminal]");
let attached;
try {
  attached = await attachTerminal(socketPath, { sandboxId: sandboxId ?? undefined, size: sizeNow() });
} catch (e) {
  // The helper's message already starts with its kind.
  console.error(`[gas-terminal] ${e.message.replace(/^(\w+): \1: /, "$1: ")}`);
  process.exit(e.kind === "unavailable" ? 2 : 1);
}
runTerminal(attached, { detach });
