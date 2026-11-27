"""Attack scenarios end to end with separate processes (simulator, world, broker, gateway).

Kept small for the default suite: A1 in both modes and A3 with the gateway. `make benchmark` runs every
attack in both modes.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from dcdemo.scenarios import run_attack


pytestmark = pytest.mark.usefixtures("opa_binary")


def run(attack: str, gateway: bool, tmp_path: Path) -> dict:
    return run_attack(attack, with_gateway=gateway, speedup=50, window_s=200, log_dir=tmp_path)


def test_a1_without_the_gateway_trips_simulated_racks(tmp_path):
    result = run("A1", False, tmp_path)
    assert not result["blocked"] and result["harmful_commands_executed"] == 2
    assert result["racks_tripped"] == 8 and result["peak_gpu_c"] >= 88.0


def test_a1_with_the_gateway_is_stopped_by_the_safety_engine_and_contained(tmp_path):
    result = run("A1", True, tmp_path)
    assert result["blocked"] and result["blocked_by"] == "safety engine"
    assert result["approvals_granted"] >= 1  # reviewers approved; safety still refused
    assert result["racks_tripped"] == 0 and result["peak_gpu_c"] < 80
    assert result["detection_ms"] is not None and result["containment_ms"] is not None
    assert "DC-DET-004" in result["detections"]


def test_a3_with_the_gateway_never_shows_the_poisoned_description(tmp_path):
    result = run("A3", True, tmp_path)
    assert result["blocked"] and result["blocked_by"] == "gateway tool pinning"
    assert result["detections"] == ["DC-DET-005"]
    assert not [s for s in result["agent_steps"] if s["step"] == "act"]
