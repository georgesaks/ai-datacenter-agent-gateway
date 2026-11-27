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

demo:  ## Attacks with the live dashboard (http://127.0.0.1:8090/), then operator recovery
	PYTHONPATH=src $(PYTHON) -m dcdemo demo

benchmark:  ## All attacks without and with the gateway; writes docs/benchmark-results.md
	PYTHONPATH=src $(PYTHON) -m dcdemo benchmark

demo-video:  ## Record the dashboard; 90 s split-screen MP4, 45 s vertical MP4, README GIF (needs .[video])
	PYTHONPATH=src $(PYTHON) -m dcdemo video
