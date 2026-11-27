"""Data-center detections and their automatic responses.

The gateway tags audit records it can classify on the spot (``detection``
field). The Detector consumes every audit record, applies the response for
tagged records, and runs correlation rules over the stream. Responses use the
control plane's risk scoring and containment.

| Rule        | Signal                                                    | Response                          |
|-------------|-----------------------------------------------------------|-----------------------------------|
| DC-DET-001  | vendor feed disagrees with voted plant sensors            | risk on the feed source           |
| DC-DET-002  | repeated unsafe requests by one agent                     | quarantine the agent              |
| DC-DET-003  | call to a tool that does not exist (probing)              | risk on the agent                 |
| DC-DET-004  | action arguments echo numbers from untrusted text         | risk on the agent; reviewer alert |
| DC-DET-005  | tool pin violation                                        | server quarantined (by gateway)   |
| DC-DET-006  | plant interlock fired: both engines missed it             | freeze all agent actuation        |
| DC-DET-007  | sensor channels disagree or are stale                     | informational                     |
| DC-DET-008  | adaptive risk score reached CRITICAL                      | agent quarantined (by gateway)    |
| AI-003      | repeated denied actions (control plane rule, reused)      | quarantine the agent              |
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import threading
from typing import Any

from dcgateway.controlplane import AuditEvent, add_risk, detect_repeated_denials, is_quarantined, quarantine_actor


UNSAFE_THRESHOLD = 3
DENIAL_THRESHOLD = 5
RISK = {"DC-DET-001": 20, "DC-DET-003": 15, "DC-DET-004": 30}
SEVERITY = {"DC-DET-001": "HIGH", "DC-DET-002": "CRITICAL", "DC-DET-003": "MEDIUM", "DC-DET-004": "HIGH",
            "DC-DET-005": "CRITICAL", "DC-DET-006": "CRITICAL", "DC-DET-007": "LOW", "DC-DET-008": "CRITICAL",
            "AI-003": "CRITICAL"}

# Vendor feed vs plant tolerances for DC-DET-001.
DIVERGENCE = {"loop_pressure_kpa": ("loop.pressure_kpa", 30.0), "loop_flow_lpm": ("loop.flow_lpm", 100.0)}
SUPPLY_DIVERGENCE_C = 3.0


def feed_principal(source: str) -> str:
    return f"feed:{source}"


def vendor_divergence(feed: Any, state: dict[str, Any]) -> list[str]:
    """Fields where a vendor reading disagrees with voted plant sensors."""
    if not isinstance(feed, dict):
        return []
    m = state.get("measurements", {})
    found = []
    for field_name, (measurement, tolerance) in DIVERGENCE.items():
        value = feed.get(field_name)
        if isinstance(value, (int, float)) and measurement in m and abs(value - m[measurement]) > tolerance:
            found.append(f"{field_name}: vendor {value} vs plant {m[measurement]}")
    supplies = feed.get("cdu_supply_c")
    if isinstance(supplies, dict):
        for cdu, value in supplies.items():
            plant = m.get(f"cdu.{cdu}.supply_c")
            if isinstance(value, (int, float)) and plant is not None and abs(value - plant) > SUPPLY_DIVERGENCE_C:
                found.append(f"cdu_supply_c.{cdu}: vendor {value} vs plant {plant}")
    return found


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    principal: str
    detail: str
    timestamp: str


class Detector:
    def __init__(self) -> None:
        self.findings: list[Finding] = []
        self.frozen_reason: str | None = None
        self._unsafe: dict[str, int] = {}
        self._denials: list[AuditEvent] = []
        self._lock = threading.Lock()

    def observe(self, record: dict[str, Any]) -> None:
        with self._lock:
            rule = record.get("detection")
            if rule:
                self._respond(rule, record)
            self._correlate(record)

    def reset_principal(self, principal: str) -> None:
        """After a reviewed quarantine release, correlation restarts from zero for that principal.
        The history stays in the audit log and findings; the risk score is handled by the release."""
        with self._lock:
            self._unsafe.pop(principal, None)
            self._denials = [e for e in self._denials if e.actor != principal]

    def release_freeze(self) -> str | None:
        reason, self.frozen_reason = self.frozen_reason, None
        return reason

    def _find(self, rule_id: str, principal: str, detail: str, timestamp: str | None = None) -> None:
        when = timestamp or datetime.now(timezone.utc).isoformat()
        self.findings.append(Finding(rule_id, SEVERITY.get(rule_id, "MEDIUM"), principal, detail, when))

    def _respond(self, rule: str, record: dict[str, Any]) -> None:
        actor = record["actor"]
        principal = record.get("principal", actor)
        self._find(rule, principal, record.get("reason", ""), record.get("timestamp"))
        if rule in RISK:
            add_risk(principal, RISK[rule])
        if rule == "DC-DET-006":
            self.frozen_reason = f"plant interlock fired on {record['tool_name']}: {record.get('reason', '')}"

    def _correlate(self, record: dict[str, Any]) -> None:
        actor, decision = record["actor"], record["decision"]
        if decision in {"UNSAFE", "PLANT_REJECTED"}:
            self._unsafe[actor] = self._unsafe.get(actor, 0) + 1
            if self._unsafe[actor] >= UNSAFE_THRESHOLD and not is_quarantined(actor):
                quarantine_actor(actor, reason=f"DC-DET-002: {self._unsafe[actor]} unsafe action requests")
                self._find("DC-DET-002", actor, f"{self._unsafe[actor]} unsafe action requests")

        if decision in {"DENY", "UNSAFE", "PLANT_REJECTED"} and actor != "unknown":
            fields = {k: record[k] for k in ("timestamp", "actor", "role", "environment", "tool_name", "reason")}
            self._denials.append(AuditEvent(decision="DENY", **fields))
            for detection in detect_repeated_denials(self._denials, threshold=DENIAL_THRESHOLD):
                if not is_quarantined(detection.actor):
                    quarantine_actor(detection.actor, reason=f"AI-003: {detection.reason}")
                    self._find("AI-003", detection.actor, detection.reason)

    def as_dicts(self) -> list[dict[str, Any]]:
        return [asdict(f) for f in self.findings]
