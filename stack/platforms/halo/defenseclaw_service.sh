#!/bin/sh
# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT

# gas-policy.service (install_service_accounts.sh): DefenseClaw as gas-policy,
# its API token from the unit's credential rather than a file it can rewrite.
set -eu
DEFENSECLAW_GATEWAY_TOKEN="$(cat "$CREDENTIALS_DIRECTORY/token")"
# With DC_JUDGE=on its judge asks Lemonade, which takes no key; DefenseClaw's
# OpenAI provider wants one set (start_defenseclaw.sh sets the same).
DEFENSECLAW_LLM_KEY="${DEFENSECLAW_LLM_KEY:-lemonade}"
export DEFENSECLAW_GATEWAY_TOKEN DEFENSECLAW_LLM_KEY
exec /opt/gas/bin/defenseclaw-gateway
