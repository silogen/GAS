#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing file applier. Loads dest-roots from the catalog, not from
// the gateway. Prints FILE_APPLIER_SOCK. Same-uid is not a boundary.
// GAS_BROKER_PROXY_SOCKET (+ GAS_BROKER_UID): every apply is checked against a
// live grant with the broker; required in production.

import { brokerCheckerFromEnv } from "../broker/client.js";
import { loadCatalogFile, defaultCatalogPath } from "../shared/catalog.js";
import { startFileApplier } from "../shared/file_applier.js";
import { isProduction } from "../shared/gas_profile.js";

const catalogPath = String(process.env.FILE_APPLIER_CATALOG || defaultCatalogPath()).trim();
const catalog = loadCatalogFile(catalogPath);
const broker = brokerCheckerFromEnv(process.env, { production: isProduction(process.env) });
const applier = await startFileApplier({ catalog, broker });
console.log(`FILE_APPLIER_SOCK ${applier.ticketSock}`);
console.log(`FILE_APPLIER_BIN ${applier.bin}`);
