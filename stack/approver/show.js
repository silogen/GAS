// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// What gas-approve prints of a request. A terminal acts on control
// characters (a carriage return rewrites the line, an escape sequence can
// erase or hide it) and shows nothing for invisible and bidirectional ones,
// so the approver could read something other than what runs.

// Default_Ignorable_Code_Point covers what renders as nothing (joiners,
// variation selectors, fillers, tag characters), including code points
// Unicode has not assigned yet. A lone surrogate shows as a replacement mark.
const UNSHOWN =
  /[\u0000-\u001f\u007f-\u009f\u061c\u2028\u2029\p{Default_Ignorable_Code_Point}\p{Cs}]/u;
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
  const escaped = s
    .replace(/["\\]/g, "\\$&")
    .replace(UNSHOWN_ALL, (c) => `\\u{${c.codePointAt(0).toString(16)}}`);
  return `"${escaped}"`;
}
