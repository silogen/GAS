# Copyright © Advanced Micro Devices, Inc., or its affiliates.
#
# SPDX-License-Identifier: MIT
#
# Thin operator surface for CAPABILITY_DEMO.md.
# Each target calls scripts/capability_demo.sh and asserts its own pass bar.
# These are separate evidence harnesses, not one campaign. There is no `all`.

SHELL := /bin/bash
DEMO  := scripts/capability_demo.sh

.PHONY: help check-env wiring h0 act1 eval act2 act3

help:
	@echo "Deskside capability demo (operator-run on Halo)"
	@echo
	@echo "  make check-env   prerequisites, no side effects"
	@echo "  make wiring      model-independent CI/self-tests"
	@echo "  make h0          start gate: wrong policy must not start"
	@echo "  make act1        selective revoke: L-A refused, L-B continues"
	@echo "  make eval        work-preservation measurement (separate state)"
	@echo "  make act2        leftover on disk, sibling cannot consume it"
	@echo "  make act3        governed work completed (replay)"
	@echo
	@echo "There is no make all: poster, eval, envelope, and Flask are"
	@echo "separate evidence stores. Run the targets you mean."
	@echo
	@echo "Do not export ATTESTATION_CHOKEPOINT=verified. Live targets refuse it."

check-env:
	@bash $(DEMO) check

wiring:
	@bash $(DEMO) wiring

h0:
	@bash $(DEMO) h0

act1:
	@bash $(DEMO) act1

eval:
	@bash $(DEMO) eval

act2:
	@bash $(DEMO) act2

act3:
	@bash $(DEMO) act3
