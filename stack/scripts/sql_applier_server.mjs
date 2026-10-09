#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing SQL applier. Loads the operation registry from the catalog,
// not from the gateway. Prints SQL_APPLIER_SOCK. Same-uid is not a boundary.

import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";
import { startSqlApplier } from "../shared/sql_applier.js";

const catalogPath = String(process.env.SQL_APPLIER_CATALOG || defaultCatalogPath()).trim();
const catalog = loadCatalogFile(catalogPath);
const applier = await startSqlApplier({ catalog });
console.log(`SQL_APPLIER_SOCK ${applier.ticketSock}`);
console.log(`SQL_APPLIER_CATALOG_ID ${applier.catalog_id}`);
