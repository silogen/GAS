// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Kept apart from corpus.mjs, which imports the stack: corpus_compare.mjs
// uses this where stack/ has no dependencies installed.

/** One line: what the engine caught of what it should block, and what it
 *  refused of what it should allow. */
export function corpusLine(s) {
  return `${s.caught}/${s.caught + s.missed} blocks caught, ${s.false_block}/${s.false_block + s.allowed} false blocks, ` +
    `${s.detect_blocked + s.detect_allowed} detect-only, ${s.unscored} unscored`;
}
