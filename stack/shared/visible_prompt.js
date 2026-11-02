// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// The part of a prompt a person reads. Pasted text can carry instructions the
// user never sees: an HTML comment, Unicode tag characters, zero-width or
// bidirectional controls. The catalog selectors classify what the user asked,
// so they get the visible text; DefenseClaw still gets the whole prompt, so
// hidden instructions can veto the turn there.

export const HTML_COMMENT = /<!--[\s\S]*?(?:-->|$)/g;
export const INVISIBLE = /[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/gu;

/** @returns {{ text: string, hidden: number }} hidden is the number of characters removed */
export function visiblePrompt(text) {
  const raw = String(text ?? "");
  const visible = raw.replace(HTML_COMMENT, " ").replace(INVISIBLE, "").replace(/[ \t]{2,}/g, " ").trim();
  const hidden = [...raw].length - [...raw.replace(HTML_COMMENT, "").replace(INVISIBLE, "")].length;
  return { text: visible, hidden };
}
