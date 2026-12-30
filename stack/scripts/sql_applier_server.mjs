#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing SQL applier. Loads the operation registry from the catalog,
// not from the gateway. Prints SQL_APPLIER_SOCK. Same-uid is not a boundary.
// GAS_BROKER_PROXY_SOCKET (+ GAS_BROKER_UID): every apply is checked against a
// live grant with the broker immediately before it runs; required in production.

import { brokerCheckerFromEnv } from "../broker/client.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { isProduction, loadPinnedCatalog } from "../shared/gas_profile.js";
import { startSqlApplier } from "../shared/sql_applier.js";

const catalogPath = String(process.env.SQL_APPLIER_CATALOG || defaultCatalogPath()).trim();
const catalog = loadPinnedCatalog(process.env, { path: catalogPath, log: (...a) => console.error("[sql-applier]", ...a) });
if (!catalog) throw new Error(`sql applier: catalog ${catalogPath} did not load`);
const broker = brokerCheckerFromEnv(process.env, { production: isProduction(process.env) });
if (!broker) console.error("sql applier: no GAS_BROKER_PROXY_SOCKET, so updates are not checked with the broker before they run");
const applier = await startSqlApplier({ catalog, broker });
console.log(`SQL_APPLIER_SOCK ${applier.ticketSock}`);
console.log(`SQL_APPLIER_CATALOG_ID ${applier.catalog_id}`);
