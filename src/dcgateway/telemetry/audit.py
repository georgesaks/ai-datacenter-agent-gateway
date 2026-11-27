"""Gateway audit log built on the control plane's AuditEvent.

Each record is the control plane's event (same field semantics) extended with
the data-center context: pipeline stage, session, tool server, argument
digest, and the session's taint and provenance.
"""

from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import threading
from typing import Any, Callable

from dcgateway.controlplane import build_audit_event


class AuditLog:
    def __init__(self, path: Path | None = None):
        self.path = path
        self.records: list[dict[str, Any]] = []
        self._subscribers: list[Callable[[dict[str, Any]], None]] = []
        self._lock = threading.Lock()

    def subscribe(self, callback: Callable[[dict[str, Any]], None]) -> None:
        """Call callback with every new record (detections consume the stream this way)."""
        self._subscribers.append(callback)

    def record(self, *, actor: str, role: str, environment: str, tool_name: str, decision: str,
               reason: str, stage: str, **context: Any) -> dict[str, Any]:
        event = build_audit_event(actor=actor, role=role, environment=environment,
                                  tool_name=tool_name, decision=decision, reason=reason)
        record = {**asdict(event), "stage": stage, **context}
        with self._lock:
            self.records.append(record)
            if self.path is not None:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record, sort_keys=True, default=str) + "\n")
        for callback in self._subscribers:
            callback(record)
        return record
