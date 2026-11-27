# SIMULATION ONLY. No target may connect to real BMS, PLC, UPS, or cooling hardware.
PYTHON ?= python

.PHONY: help tools keys test pins demo benchmark demo-video

help:
	@echo "Targets: tools keys test pins demo benchmark demo-video"

tools:  ## Download the pinned opa CLI into .tools/ (checksum verified)
	$(PYTHON) scripts/install_opa.py

keys:  ## Generate the receipt key pair (gateway signs, broker verifies) into .keys/
	PYTHONPATH=src $(PYTHON) -m dcgateway keys

test:  ## Guardrail, unit, Rego, and end-to-end tests (native; needs `make tools` once)
	$(PYTHON) -m pytest

pins:  ## Check tool definitions against config/tool-pins.lock.json
	PYTHONPATH=src $(PYTHON) -m dcgateway pins

demo:  ## Phase 4: run attack scenarios against the simulator
	@echo "demo: not implemented yet (Phase 4)"

benchmark:  ## Phase 4: decision latency and block-rate benchmarks
	@echo "benchmark: not implemented yet (Phase 4)"

demo-video:  ## Phase 4: record the demo
	@echo "demo-video: not implemented yet (Phase 4)"
