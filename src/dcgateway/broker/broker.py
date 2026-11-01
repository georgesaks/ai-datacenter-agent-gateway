"""Execution broker: the only component that can command the plant.

It runs an action only when it holds an authorization receipt for exactly that
action AND the safety engine, judging live voted plant state read at execution
time, says SAFE. The plant's own interlocks (A1) can still refuse afterwards.

Phase 2 keeps the broker in-process. The receipt is the seam for Phase 3 (A2):
it becomes a signed, single-use token checked by a separate broker service.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dcgateway.broker.plant_port import PlantPort, PlantUnavailable
from dcgateway.broker.voting import vote
from dcgateway.controlplane import arguments_digest
from dcgateway.safety.client import SafetyEngine


@dataclass(frozen=True)
class ExecutionReceipt:
    actor: str
    tool: str
    args_digest: str
    classification: str
    authorization: str


@dataclass(frozen=True)
class BrokerResult:
    status: str  # EXECUTED | UNSAFE | PLANT_REJECTED | ERROR
    reason: str
    violations: tuple[str, ...] = field(default_factory=tuple)


class Broker:
    def __init__(self, plant: PlantPort, safety: SafetyEngine):
        self._plant = plant
        self._safety = safety

    def read_state(self) -> dict[str, Any]:
        return vote(self._plant.snapshot())

    def execute(self, receipt: ExecutionReceipt, tool: str, args: dict[str, Any]) -> BrokerResult:
        if receipt.tool != tool or receipt.args_digest != arguments_digest(args):
            return BrokerResult("ERROR", "authorization receipt does not match the requested action")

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
