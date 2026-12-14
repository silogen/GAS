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
// shape on either path, and still does. The Responses API has its own, and
// is governed only where an upstream for it is set (GAS_RESPONSES_UPSTREAM,
// server.js): `optIn` names that.

import { MESSAGE_SHAPES } from "../../shared/ingress.js";
import { RESPONSES_SHAPE } from "../../shared/responses_shape.js";
import { extractRequest, firstMessageText, historyOf, isCompactionRequest, isNewUserTurn, messageUserWords, userContentWords } from "./anthropic.js";
import { firstResponsesText, isNewResponsesTurn, isResponsesCompaction, readResponsesRequest, responsesHistory } from "./responses.js";

const MESSAGES_READING = Object.freeze({
  read: extractRequest,
  userWords: messageUserWords,
  isNewTurn: isNewUserTurn,
  history: historyOf,
  isCompaction: isCompactionRequest,
  firstText: firstMessageText,
  shape: MESSAGE_SHAPES,
});

export const WIRES = Object.freeze([
  Object.freeze({ id: "anthropic-messages", paths: Object.freeze(["/v1/messages"]), ...MESSAGES_READING }),
  Object.freeze({ id: "openai-chat", paths: Object.freeze(["/v1/chat/completions"]), ...MESSAGES_READING }),
  Object.freeze({
    id: "openai-responses",
    paths: Object.freeze(["/v1/responses"]),
    optIn: "GAS_RESPONSES_UPSTREAM",
    read: readResponsesRequest,
    userWords: (body) => isNewResponsesTurn(body)
      ? userContentWords(typeof body?.input === "string" ? body.input : body?.input?.at?.(-1)?.content)
      : "",
    isNewTurn: isNewResponsesTurn,
    history: responsesHistory,
    isCompaction: isResponsesCompaction,
    firstText: firstResponsesText,
    shape: RESPONSES_SHAPE,
  }),
]);

/** The wires in force: every one, but an opt-in one only when it is on. */
export function wiresInForce({ responses = false } = {}) {
  return WIRES.filter((w) => !w.optIn || (w.id === "openai-responses" && responses));
}

/** Every path the wires in force claim. */
export function wirePaths(wires = wiresInForce()) {
  return wires.flatMap((w) => w.paths);
}

/** The wire for a request URL (its path, without the query), among `wires`, or null. */
export function wireFor(url, wires = WIRES) {
  const path = String(url ?? "").split("?")[0];
  return wires.find((w) => w.paths.some((p) => path.endsWith(p))) ?? null;
}
