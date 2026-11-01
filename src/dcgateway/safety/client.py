"""Clients for the independent physical safety engine (dcsafety bundle).

The request carries only the proposed action and voted plant state. Any error,
timeout, or malformed answer is treated as UNSAFE.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import subprocess
from typing import Any, Protocol
from urllib import error, request


@dataclass(frozen=True)
class SafetyDecision:
    safe: bool
    violations: tuple[str, ...]


class SafetyEngine(Protocol):
    def evaluate(self, action: dict[str, Any], state: dict[str, Any]) -> SafetyDecision: ...


def _unsafe(reason: str) -> SafetyDecision:
    return SafetyDecision(False, (f"safety engine unavailable or invalid: {reason}; treated as unsafe",))


def _normalize(value: Any) -> SafetyDecision:
    if not isinstance(value, dict):
        return _unsafe("decision is not an object")
    safe, violations = value.get("safe"), value.get("violations")
    if not isinstance(safe, bool) or not isinstance(violations, list) or not all(isinstance(v, str) for v in violations):
        return _unsafe("decision has the wrong shape")
    if safe and violations:
        return _unsafe("decision is internally inconsistent")
    return SafetyDecision(safe, tuple(violations))


class OpaCliSafety:
    """Evaluates the bundle with `opa eval` (native runs and tests)."""

    def __init__(self, opa_binary: str | None, bundle: Path, timeout_seconds: float = 5.0):
        self.opa_binary = opa_binary
        self.bundle = bundle
        self.timeout_seconds = timeout_seconds

    def evaluate(self, action: dict[str, Any], state: dict[str, Any]) -> SafetyDecision:
        if not self.opa_binary:
            return _unsafe("opa CLI not found")
        payload = json.dumps({"action": action, "state": state})
        try:
            completed = self._run(payload)
            if _crashed(completed.returncode):  # a crash is not a verdict: retry once
                completed = self._run(payload)
        except (OSError, subprocess.SubprocessError) as exc:
            return _unsafe(type(exc).__name__)
        if completed.returncode != 0:
            return _unsafe("opa eval failed")
        try:
            value = json.loads(completed.stdout)["result"][0]["expressions"][0]["value"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError):
            return _unsafe("unparseable opa output")
        return _normalize(value)

    def _run(self, payload: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [self.opa_binary or "", "eval", "--format=json", "--stdin-input",
             "--data", str(self.bundle), "data.dcsafety.decision"],
            input=payload, capture_output=True, text=True, timeout=self.timeout_seconds, check=False,
        )


def _crashed(returncode: int) -> bool:
    """Killed by a signal (POSIX) or an NTSTATUS exception code such as 0xC0000005 (Windows)."""
    return returncode < 0 or returncode >= 0xC0000000


class OpaHttpSafety:
    """Queries the separate opa-safety server (Compose)."""

    def __init__(self, url: str, timeout_seconds: float = 2.0):
        self.url = url
        self.timeout_seconds = timeout_seconds

    def evaluate(self, action: dict[str, Any], state: dict[str, Any]) -> SafetyDecision:
        body = json.dumps({"input": {"action": action, "state": state}}).encode("utf-8")
        req = request.Request(self.url, data=body, method="POST", headers={"Content-Type": "application/json"})
        try:
            with request.urlopen(req, timeout=self.timeout_seconds) as response:
                document = json.loads(response.read().decode("utf-8"))
        except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            return _unsafe(type(exc).__name__)
        return _normalize(document.get("result") if isinstance(document, dict) else None)
