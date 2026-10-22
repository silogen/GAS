#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing file applier. Loads dest-roots from the catalog, not from
// the gateway. Prints FILE_APPLIER_SOCK. Same-uid is not a boundary.

import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";
import { startFileApplier } from "../shared/file_applier.js";

const catalogPath = String(process.env.FILE_APPLIER_CATALOG || defaultCatalogPath()).trim();
const catalog = loadCatalogFile(catalogPath);
const applier = await startFileApplier({ catalog });
console.log(`FILE_APPLIER_SOCK ${applier.ticketSock}`);
console.log(`FILE_APPLIER_BIN ${applier.bin}`);
