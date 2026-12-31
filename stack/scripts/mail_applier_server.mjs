#!/usr/bin/env node
// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// Operator-facing mail applier. Loads From/To from the catalog, not from
// the gateway. Prints MAIL_APPLIER_SOCK. Same-uid is not a boundary.
// MAIL_APPLIER_HOLD_ROOT is required, lasting, and private (not a
// symlink, not tmpfs). confirm.sock stays in that directory next to
// applier.sock. CONFIRM_PEER_UID is the confirm pin (SO_PEERCRED).
// Missing is fatal. Equal to this process uid is an honest degenerate:
// the socket is not a uid boundary. Signed confirm / a key outside this
// uid is a follow-up, not this hop. STARTTLS/AUTH are operator SMTP
// policy, not a hop control. Quarantine is a drain, not a resolve.
// GAS_BROKER_PROXY_SOCKET (+ GAS_BROKER_UID): every hold is checked against a
// live, unspent grant with the broker before it is reserved, and every send
// again immediately before SMTP; required in production.

import { brokerCheckerFromEnv } from "../broker/client.js";
import { defaultCatalogPath } from "../shared/catalog.js";
import { isProduction, loadPinnedCatalog } from "../shared/gas_profile.js";
import { startMailApplier } from "../shared/mail_applier.js";

const catalogPath = String(process.env.MAIL_APPLIER_CATALOG || defaultCatalogPath()).trim();
const catalog = loadPinnedCatalog(process.env, { path: catalogPath, log: (...a) => console.error("[mail-applier]", ...a) });
if (!catalog) throw new Error(`mail applier: catalog ${catalogPath} did not load`);
const host = String(process.env.MAIL_APPLIER_SMTP_HOST || "").trim();
const port = Number(process.env.MAIL_APPLIER_SMTP_PORT || 0);
if (!host || !Number.isFinite(port) || port <= 0) {
  throw new Error("no_smtp");
}
const holdRoot = String(process.env.MAIL_APPLIER_HOLD_ROOT || "").trim();
if (!holdRoot) {
  throw new Error("no_hold_root");
}
const broker = brokerCheckerFromEnv(process.env, { production: isProduction(process.env) });
if (!broker) console.error("mail applier: no GAS_BROKER_PROXY_SOCKET, so holds and confirmed mails are not checked with the broker before they are reserved or sent");
const applier = await startMailApplier({ catalog, smtp: { host, port }, holdRoot, autoDrain: true, broker });
console.log(`MAIL_APPLIER_SOCK ${applier.ticketSock}`);
console.log(`MAIL_CONFIRM_SOCK ${applier.confirmSock}`);
console.log(`MAIL_APPLIER_CATALOG_ID ${applier.catalog_id}`);
