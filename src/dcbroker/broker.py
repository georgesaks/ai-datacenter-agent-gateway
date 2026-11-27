"""Execution broker: the only component that can command the plant.

It runs an action only when it holds a valid signed receipt for exactly that
action AND the safety engine, judging live voted plant state read at execution
time, says SAFE. The plant's own interlocks (A1) can still refuse afterwards.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dcbroker.plant_port import PlantPort, PlantUnavailable
from dcbroker.receipts import ReceiptError, ReceiptVerifier
from dcbroker.safety import SafetyDecision, SafetyEngine
from dcbroker.voting import vote


@dataclass(frozen=True)
class BrokerResult:
    status: str  # EXECUTED | UNSAFE | PLANT_REJECTED | REJECTED | ERROR
    reason: str
    violations: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "reason": self.reason, "violations": list(self.violations)}


class Broker:
    def __init__(self, plant: PlantPort, safety: SafetyEngine, verifier: ReceiptVerifier):
        self._plant = plant
        self._safety = safety
        self._verifier = verifier

    def read_state(self) -> dict[str, Any]:
        return vote(self._plant.snapshot())

    def precheck(self, tool: str, args: dict[str, Any]) -> SafetyDecision:
        """Safety verdict on current state without executing (shown to reviewers)."""
        try:
            state = self.read_state()
        except PlantUnavailable as exc:
            return SafetyDecision(False, (f"plant unavailable: {exc}",))
        return self._safety.evaluate({"tool": tool, "args": args}, state)

    def execute(self, envelope: Any, tool: str, args: dict[str, Any]) -> BrokerResult:
        try:
            self._verifier.verify(envelope, tool, args)
        except ReceiptError as exc:
            return BrokerResult("REJECTED", f"receipt rejected: {exc}")

        try:
            state = self.read_state()
        except PlantUnavailable as exc:
            return BrokerResult("ERROR", str(exc))

        decision = self._safety.evaluate({"tool": tool, "args": args}, state)
        if not decision.safe:
            return BrokerResult("UNSAFE", "physical safety engine denied the action", decision.violations)

        try:
            accepted, reason = self._plant.command(tool, args)
        except PlantUnavailable as exc:
            return BrokerResult("ERROR", str(exc))
        return BrokerResult("EXECUTED" if accepted else "PLANT_REJECTED", reason)
