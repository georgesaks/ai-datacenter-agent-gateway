"""The gateway's side of the broker contract: receipt signing and broker access.

The gateway can reach the plant only through the broker. In Compose (and when
DCGW_BROKER_URL is set) that is HttpBroker over the internal control network;
in-process runs use dcbroker.Broker directly, with the same receipt checks.
"""

from __future__ import annotations

import json
import secrets
import time
from typing import Any, Protocol
from urllib import error, request

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcbroker.broker import BrokerResult
from dcbroker.plant_port import PlantUnavailable
from dcbroker.receipts import Receipt, action_digest, sign
from dcbroker.safety import SafetyDecision


RECEIPT_TTL_SECONDS = 30


class BrokerPort(Protocol):
    def read_state(self) -> dict[str, Any]: ...

    def precheck(self, tool: str, args: dict[str, Any]) -> SafetyDecision: ...

    def execute(self, envelope: Any, tool: str, args: dict[str, Any]) -> BrokerResult: ...


class ReceiptSigner:
    def __init__(self, key: Ed25519PrivateKey, ttl_seconds: int = RECEIPT_TTL_SECONDS):
        self._key = key
        self._ttl = ttl_seconds

    def issue(self, *, actor: str, tool: str, args: dict[str, Any], classification: str,
              approval_id: str) -> dict[str, Any]:
        now = float(time.time())
        receipt = Receipt(actor=actor, tool=tool, args_digest=action_digest(args), classification=classification,
                          approval_id=approval_id, nonce=secrets.token_hex(16), issued_at=now,
                          expires_at=now + self._ttl)
        return sign(receipt, self._key)


class HttpBroker:
    def __init__(self, base_url: str, timeout_seconds: float = 5.0):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = request.Request(self.base_url + path, data=data, method=method,
                              headers={"Content-Type": "application/json"})
        try:
            with request.urlopen(req, timeout=self.timeout_seconds) as response:
                return json.loads(response.read().decode("utf-8"))
        except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise PlantUnavailable(f"broker unreachable ({type(exc).__name__})") from exc

    def read_state(self) -> dict[str, Any]:
        return self._call("GET", "/state")

    def precheck(self, tool: str, args: dict[str, Any]) -> SafetyDecision:
        try:
            body = self._call("POST", "/precheck", {"tool": tool, "args": args})
        except PlantUnavailable as exc:
            return SafetyDecision(False, (str(exc),))
        return SafetyDecision(body.get("safe") is True, tuple(body.get("violations") or ()))

    def execute(self, envelope: Any, tool: str, args: dict[str, Any]) -> BrokerResult:
        try:
            body = self._call("POST", "/execute", {"envelope": envelope, "tool": tool, "args": args})
        except PlantUnavailable as exc:
            return BrokerResult("ERROR", str(exc))
        status = body.get("status")
        if status not in {"EXECUTED", "UNSAFE", "PLANT_REJECTED", "REJECTED", "ERROR"}:
            return BrokerResult("ERROR", "broker returned an invalid result")
        return BrokerResult(status, str(body.get("reason", "")), tuple(body.get("violations") or ()))
