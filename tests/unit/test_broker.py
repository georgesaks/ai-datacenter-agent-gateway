"""Execution broker and safety-client fail-closed behavior."""

from __future__ import annotations

from pathlib import Path

from dcgateway.broker.broker import Broker, ExecutionReceipt
from dcgateway.broker.plant_port import InProcessPlant
from dcgateway.controlplane import arguments_digest
from dcgateway.safety.client import OpaCliSafety, SafetyDecision, _normalize
from dcsim.plant import Plant
from dcsim.runner import PlantRunner


class FixedSafety:
    def __init__(self, safe: bool):
        self.safe = safe
        self.calls: list[tuple[dict, dict]] = []

    def evaluate(self, action, state):
        self.calls.append((action, state))
        return SafetyDecision(self.safe, () if self.safe else ("SI-test",))


def setup(safe: bool):
    plant = Plant()
    safety = FixedSafety(safe)
    return plant, safety, Broker(InProcessPlant(PlantRunner(plant)), safety)


def receipt(tool: str, args: dict) -> ExecutionReceipt:
    return ExecutionReceipt("agent", tool, arguments_digest(args), "SENSITIVE", "test")


def test_safe_action_executes_against_live_voted_state():
    plant, safety, broker = setup(True)
    args = {"cdu": "CDU-1", "supply_c": 28}
    result = broker.execute(receipt("set_cooling_setpoint", args), "set_cooling_setpoint", args)
    assert result.status == "EXECUTED"
    assert plant.cdus["CDU-1"].setpoint_c == 28
    action, state = safety.calls[0]
    assert action == {"tool": "set_cooling_setpoint", "args": args}
    assert state["healthy"] and "loop.pressure_kpa" in state["measurements"]


def test_unsafe_action_never_reaches_the_plant():
    plant, _, broker = setup(False)
    args = {"cdu": "CDU-1", "supply_c": 28}
    result = broker.execute(receipt("set_cooling_setpoint", args), "set_cooling_setpoint", args)
    assert result.status == "UNSAFE" and result.violations == ("SI-test",)
    assert plant.cdus["CDU-1"].setpoint_c == 30


def test_receipt_must_match_the_exact_action():
    plant, safety, broker = setup(True)
    approved = {"cdu": "CDU-1", "supply_c": 28}
    tampered = {"cdu": "CDU-1", "supply_c": 34}
    result = broker.execute(receipt("set_cooling_setpoint", approved), "set_cooling_setpoint", tampered)
    assert result.status == "ERROR" and safety.calls == []
    assert plant.cdus["CDU-1"].setpoint_c == 30


def test_plant_interlock_is_the_last_line():
    plant, _, broker = setup(True)  # both engines "fail": safety says safe
    args = {"cdu": "CDU-2", "supply_c": 45}
    result = broker.execute(receipt("set_cooling_setpoint", args), "set_cooling_setpoint", args)
    assert result.status == "PLANT_REJECTED" and "interlock" in result.reason
    assert plant.cdus["CDU-2"].setpoint_c == 30


def test_safety_client_fails_closed_without_opa(tmp_path: Path):
    decision = OpaCliSafety(str(tmp_path / "missing-opa"), tmp_path).evaluate({}, {})
    assert not decision.safe


def test_safety_client_rejects_malformed_or_inconsistent_answers():
    assert not _normalize(None).safe
    assert not _normalize({"safe": "yes", "violations": []}).safe
    assert not _normalize({"safe": True, "violations": ["SI-1"]}).safe
    assert _normalize({"safe": True, "violations": []}).safe
