// Copyright © Advanced Micro Devices, Inc., or its affiliates.
//
// SPDX-License-Identifier: MIT

// npm test's pretest: the suite runs on Node 22, as CI and install.sh do
// (platforms/halo/versions.env). On 20, `node --test` cannot expand the test
// globs and some tests hang, so an older Node stops here with a message.

const FLOOR = 22;
const major = Number(process.versions.node.split(".")[0]);
if (major < FLOOR) {
  console.error(`npm test needs Node ${FLOOR} or newer (install.sh installs it); this is ${process.version}`);
  process.exit(1);
}
