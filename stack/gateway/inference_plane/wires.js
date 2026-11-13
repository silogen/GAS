// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The model APIs the inference plane governs, one wire each, chosen by the
// request's path. A wire reads a request for the pipeline: its model, prompt
// and whether it opens a turn (read, isNewTurn), whether the harness is asking
// for a compaction summary (history, isCompaction, firstText), and where it
// keeps its tools, calls and results (shape, shared/ingress.js). Everything
// past the wire (stripping, the D0 check, the screen, classification, the
// ledger) is one path. A path no wire claims is not a model call the gateway
// can govern.
//
// Messages and Chat share one reading: before wires the gateway read either
// shape on either path, and still does.

import { MESSAGE_SHAPES } from "../../shared/ingress.js";
import { extractRequest, firstMessageText, historyOf, isCompactionRequest, isNewUserTurn } from "./anthropic.js";

const MESSAGES_READING = Object.freeze({
  read: extractRequest,
  isNewTurn: isNewUserTurn,
  history: historyOf,
  isCompaction: isCompactionRequest,
  firstText: firstMessageText,
  shape: MESSAGE_SHAPES,
});

export const WIRES = Object.freeze([
  Object.freeze({ id: "anthropic-messages", paths: Object.freeze(["/v1/messages"]), ...MESSAGES_READING }),
  Object.freeze({ id: "openai-chat", paths: Object.freeze(["/v1/chat/completions"]), ...MESSAGES_READING }),
]);

/** Every path a wire claims. */
export const WIRE_PATHS = Object.freeze(WIRES.flatMap((w) => w.paths));

/** The wire for a request URL (its path, without the query), or null. */
export function wireFor(url) {
  const path = String(url ?? "").split("?")[0];
  return WIRES.find((w) => w.paths.some((p) => path.endsWith(p))) ?? null;
}
