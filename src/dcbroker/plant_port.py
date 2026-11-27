"""The broker's only connection to the simulated plant.

InProcessPlant is used natively and in tests; HttpPlant talks to `python -m
dcsim` (or the simulator container on the internal plant network).
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Protocol
from urllib import error, request

if TYPE_CHECKING:  # the broker service itself only ever uses HttpPlant
    from dcsim.runner import PlantRunner


class PlantUnavailable(RuntimeError):
    pass


class PlantPort(Protocol):
    def snapshot(self) -> dict[str, Any]: ...

    def command(self, action: str, args: dict[str, Any]) -> tuple[bool, str]: ...


class InProcessPlant:
    def __init__(self, runner: "PlantRunner"):
        self.runner = runner

    def snapshot(self) -> dict[str, Any]:
        return self.runner.snapshot()

    def command(self, action: str, args: dict[str, Any]) -> tuple[bool, str]:
        result = self.runner.command(action, args)
        return result.accepted, result.reason


class HttpPlant:
    def __init__(self, base_url: str, timeout_seconds: float = 3.0, command_token: str | None = None):
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.command_token = command_token

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if self.command_token:
            headers["X-Command-Token"] = self.command_token
        req = request.Request(self.base_url + path, data=data, method=method, headers=headers)
        try:
            with request.urlopen(req, timeout=self.timeout_seconds) as response:
                return json.loads(response.read().decode("utf-8"))
        except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise PlantUnavailable(f"simulator unreachable ({type(exc).__name__})") from exc

    def snapshot(self) -> dict[str, Any]:
        return self._call("GET", "/state")

    def command(self, action: str, args: dict[str, Any]) -> tuple[bool, str]:
        result = self._call("POST", "/command", {"action": action, "args": args})
        return bool(result.get("accepted")), str(result.get("reason", ""))
