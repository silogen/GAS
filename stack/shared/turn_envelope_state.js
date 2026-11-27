// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// In-memory per-turn envelope state for the UNIFIED gateway (option 3).
//
// In the two-process design the turn's envelope proposal crosses from the
// inference plane to the tool plane through the ledger (an llm.turn_classified
// row the connector reads back). When both planes live in ONE process there is
// no cross-process hop: the classifier sets the envelope here and the tool plane
// reads it directly. The ledger event is still emitted for audit — this is just
// the live read path, replacing the DB round-trip.
//
// Same shape as SqliteSink.latestTurnEnvelope so it is a drop-in envelope source
// for mintTurnChild: (session, turn) -> { envelope, category, approval, egress } | null.

export class TurnEnvelopeState {
  #byKey = new Map();

  #key(session, turn) {
    return `${session}\0${turn}`;
  }

  /** Record the classifier's proposal for (session, turn). */
  set(session, turn, cls = {}) {
    if (!session || cls.envelope == null) return;
    this.#byKey.set(this.#key(session, turn), {
      envelope: cls.envelope,
      category: cls.category ?? null,
      approval: cls.approval ?? "allow",
      egress: cls.egress ?? [],
      decisions: Array.isArray(cls.decisions) ? cls.decisions : null,
      source: cls.source ?? null,
      scores_digest: cls.scores_digest ?? null,
      task_digest: cls.task_digest ?? null,
      task_source: cls.task_source ?? null,
      consult: cls.consult ?? null,
      cross_check: cls.cross_check ?? null,
      hidden_chars: cls.hidden_chars ?? 0,
    });
  }

  /** Drop-in envelope source for mintTurnChild. Null when unclassified. */
  latestTurnEnvelope(session, turn) {
    const v = this.#byKey.get(this.#key(session, turn));
    if (!v) return null;
    return { envelope: v.envelope, category: v.category, approval: v.approval, egress: v.egress };
  }

  /** Full classifier record, including catalog decisions. */
  get(session, turn) {
    return this.#byKey.get(this.#key(session, turn)) ?? null;
  }

  /** Bind `this` as an envelope source function. */
  source() {
    return (session, turn) => this.latestTurnEnvelope(session, turn);
  }
}
