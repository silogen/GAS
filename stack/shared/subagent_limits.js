// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// How deep and how wide subagents may branch. The writer that mints a
// subagent's lease (gateway/tool_plane/broker.js commitTurnChild) enforces
// these on the ledger, in the broker process when there is one, so a gateway
// cannot exceed them; a gateway reads the same settings only to know whether
// to offer delegate.

const positiveInt = (value, fallback) => {
  const n = Number(value);
  return Number.isInteger(n) && n > 0 ? n : fallback;
};

export const SUBAGENT_LIMIT_DEFAULTS = Object.freeze({ depth: 3, children: 4, live: 8 });

/**
 * GAS_DELEGATE_DEPTH: how many levels of subagents a work may have (a
 * top-level turn's subagent is level 1). GAS_DELEGATE_MAX_CHILDREN: how many
 * subagents one turn may have running at once. GAS_DELEGATE_MAX_LIVE: how
 * many may run at once in the whole work.
 */
export function subagentLimits(env = {}) {
  return {
    depth: positiveInt(env.GAS_DELEGATE_DEPTH, SUBAGENT_LIMIT_DEFAULTS.depth),
    children: positiveInt(env.GAS_DELEGATE_MAX_CHILDREN, SUBAGENT_LIMIT_DEFAULTS.children),
    live: positiveInt(env.GAS_DELEGATE_MAX_LIVE, SUBAGENT_LIMIT_DEFAULTS.live),
  };
}
