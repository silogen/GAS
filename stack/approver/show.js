// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What gas-approve prints of a request. A terminal acts on control
// characters (a carriage return rewrites the line, an escape sequence can
// erase or hide it) and shows nothing for invisible and bidirectional ones,
// so the approver could read something other than what runs.

const UNSHOWN =
  /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u180e\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0\u{e0000}-\u{e007f}]/u;
const UNSHOWN_ALL = new RegExp(UNSHOWN.source, "gu");

/** True when `text` holds a character a terminal would act on or not show. */
export function hasUnshown(text) {
  return UNSHOWN.test(String(text ?? ""));
}

/**
 * `text` as it is, or, when it holds such a character, quoted with every one
 * of them escaped, so nothing in it acts on the terminal or hides.
 */
export function shown(text) {
  const s = String(text ?? "");
  if (!hasUnshown(s)) return s;
  return JSON.stringify(s).replace(UNSHOWN_ALL, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
}
