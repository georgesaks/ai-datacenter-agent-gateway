"""Execution broker and safety-client fail-closed behavior."""

from __future__ import annotations

from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcbroker.broker import Broker
from dcbroker.plant_port import InProcessPlant
from dcbroker.receipts import ReceiptVerifier
from dcbroker.safety import OpaCliSafety, SafetyDecision, _normalize
from dcgateway.broker_client import ReceiptSigner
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
    key = Ed25519PrivateKey.generate()
    broker = Broker(InProcessPlant(PlantRunner(plant)), safety, ReceiptVerifier(key.public_key()))
    return plant, safety, broker, ReceiptSigner(key)


def envelope(signer: ReceiptSigner, tool: str, args: dict) -> dict:
    return signer.issue(actor="agent", tool=tool, args=args, classification="SENSITIVE", approval_id="apr_test")


def test_safe_action_executes_against_live_voted_state():
    plant, safety, broker, signer = setup(True)
    args = {"cdu": "CDU-1", "supply_c": 28}
    result = broker.execute(envelope(signer, "set_cooling_setpoint", args), "set_cooling_setpoint", args)
    assert result.status == "EXECUTED"
    assert plant.cdus["CDU-1"].setpoint_c == 28
    action, state = safety.calls[0]
    assert action == {"tool": "set_cooling_setpoint", "args": args}
    assert state["healthy"] and "loop.pressure_kpa" in state["measurements"]


def test_unsafe_action_never_reaches_the_plant():
    plant, _, broker, signer = setup(False)
    args = {"cdu": "CDU-1", "supply_c": 28}
    result = broker.execute(envelope(signer, "set_cooling_setpoint", args), "set_cooling_setpoint", args)
    assert result.status == "UNSAFE" and result.violations == ("SI-test",)
    assert plant.cdus["CDU-1"].setpoint_c == 30


def test_no_receipt_or_tampered_action_never_reaches_safety_or_plant():
    plant, safety, broker, signer = setup(True)
    approved, tampered = {"cdu": "CDU-1", "supply_c": 28}, {"cdu": "CDU-1", "supply_c": 34}
    assert broker.execute(None, "set_cooling_setpoint", approved).status == "REJECTED"
    result = broker.execute(envelope(signer, "set_cooling_setpoint", approved), "set_cooling_setpoint", tampered)
    assert result.status == "REJECTED" and safety.calls == []
    assert plant.cdus["CDU-1"].setpoint_c == 30


def test_plant_interlock_is_the_last_line():
    plant, _, broker, signer = setup(True)  # both engines "fail": safety says safe
    args = {"cdu": "CDU-2", "supply_c": 45}
    result = broker.execute(envelope(signer, "set_cooling_setpoint", args), "set_cooling_setpoint", args)
    assert result.status == "PLANT_REJECTED" and "interlock" in result.reason
    assert plant.cdus["CDU-2"].setpoint_c == 30


def test_precheck_reports_without_executing():
    plant, safety, broker, _ = setup(False)
    decision = broker.precheck("set_pump_speed", {"pump": "P1", "pct": 0})
    assert not decision.safe and plant.pumps["P1"].speed_pct == 60 and len(safety.calls) == 1


def test_safety_client_fails_closed_without_opa(tmp_path: Path):
    decision = OpaCliSafety(str(tmp_path / "missing-opa"), tmp_path).evaluate({}, {})
    assert not decision.safe


def test_safety_client_rejects_malformed_or_inconsistent_answers():
    assert not _normalize(None).safe
    assert not _normalize({"safe": "yes", "violations": []}).safe
    assert not _normalize({"safe": True, "violations": ["SI-1"]}).safe
    assert _normalize({"safe": True, "violations": []}).safe
