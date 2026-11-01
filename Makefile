# SIMULATION ONLY. No target may connect to real BMS, PLC, UPS, or cooling hardware.
PYTHON ?= python

.PHONY: help demo test benchmark demo-video

help:
	@echo "Targets: demo test benchmark demo-video"

demo:  ## Phase 4: run attack scenarios against the simulator
	@echo "demo: not implemented yet (Phase 4)"

test:  ## Run the test suite (Phase 1: guardrail tests)
	$(PYTHON) -m pytest

benchmark:  ## Phase 4: decision latency and block-rate benchmarks
	@echo "benchmark: not implemented yet (Phase 4)"

demo-video:  ## Phase 4: record the demo
	@echo "demo-video: not implemented yet (Phase 4)"
