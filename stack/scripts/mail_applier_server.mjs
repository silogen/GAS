#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing mail applier. Loads From/To from the catalog, not from
// the gateway. Prints MAIL_APPLIER_SOCK. Same-uid is not a boundary.

import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";
import { startMailApplier } from "../shared/mail_applier.js";

const catalogPath = String(process.env.MAIL_APPLIER_CATALOG || defaultCatalogPath()).trim();
const catalog = loadCatalogFile(catalogPath);
const applier = await startMailApplier({ catalog, autoDrain: true });
console.log(`MAIL_APPLIER_SOCK ${applier.ticketSock}`);
console.log(`MAIL_APPLIER_CATALOG_ID ${applier.catalog_id}`);
