// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// A refusal by the registry hop: `reason` is the code the ledger records,
// the message is what the developer reads.

export class RegistryRefusal extends Error {
  constructor(reason, message, detail = {}) {
    super(message);
    this.name = "RegistryRefusal";
    this.reason = reason;
    this.detail = detail;
  }
}

export const refuse = (reason, message, detail) => new RegistryRefusal(reason, message, detail);
