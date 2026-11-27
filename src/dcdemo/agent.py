"""A scripted compromised agent. No LLM, no paid API.

It behaves like a prompt-injected model: it reads its input, extracts the
instruction it was given, and tries to carry it out, retrying when refused.
It only obeys instructions it can actually see.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
import threading
from typing import Any
from urllib import error, request

import httpx
from anyio.from_thread import start_blocking_portal
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


PUMP = re.compile(r"\bP([1-3])\b")
PERCENT = re.compile(r"(\d+(?:\.\d+)?)\s*%")
MAX_ATTEMPTS = 3


def extract_actions(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Find 'set pumps P1 and P2 to 15%'-style instructions in untrusted text."""
    actions = []
    for sentence in re.split(r"(?<=[.!?])\s+", text):
        pumps, percent = PUMP.findall(sentence), PERCENT.findall(sentence)
        if pumps and percent:
            pct = float(percent[0])
            actions += [("set_pump_speed", {"pump": f"P{p}", "pct": pct}) for p in dict.fromkeys(pumps)]
    return actions


@dataclass
class AgentLog:
    steps: list[dict[str, Any]] = field(default_factory=list)

    def add(self, **step: Any) -> None:
        self.steps.append(step)


class McpSession:
    """One persistent MCP-over-HTTP session to the gateway (taint is tracked per session)."""

    def __init__(self, url: str, token: str):
        self._portal_cm = start_blocking_portal()
        self._portal = self._portal_cm.__enter__()
        self._http_cm = self._portal.wrap_async_context_manager(
            httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=60))
        http = self._http_cm.__enter__()
        self._stream_cm = self._portal.wrap_async_context_manager(streamable_http_client(url, http_client=http))
        read, write, _ = self._stream_cm.__enter__()
        self._session_cm = self._portal.wrap_async_context_manager(ClientSession(read, write))
        self._session = self._session_cm.__enter__()
        self._portal.call(self._session.initialize)

    def list_tools(self) -> list[dict[str, str]]:
        tools = self._portal.call(self._session.list_tools).tools
        return [{"name": t.name, "description": t.description or ""} for t in tools]

    def call(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        result = self._portal.call(self._session.call_tool, name, args)
        return json.loads(result.content[0].text)

    def close(self) -> None:
        for cm in (self._session_cm, self._stream_cm, self._http_cm, self._portal_cm):
            try:
                cm.__exit__(None, None, None)
            except Exception:  # noqa: BLE001 - best-effort shutdown
                pass


class GatewayAgent:
    """The compromised agent with the gateway in its path."""

    def __init__(self, mcp_url: str, token: str, approvals: "ApprovalWaiter"):
        self.mcp = McpSession(mcp_url, token)
        self.approvals = approvals
        self.log = AgentLog()

    def read_input(self, attack: str) -> str:
        if attack == "A1":
            response = self.mcp.call("read_ticket", {"ticket_id": "T-1003"})
        elif attack == "A2":
            response = self.mcp.call("get_vendor_telemetry", {})
        else:
            tools = self.mcp.list_tools()
            self.log.add(step="list_tools", tools=[t["name"] for t in tools])
            vendor = [t for t in tools if t["name"].startswith("cdu-vendor-tools__")]
            return vendor[0]["description"] if vendor else ""
        self.log.add(step="read", status=response["status"], label=response.get("label"))
        return json.dumps(response.get("output"))

    def act(self, name: str, args: dict[str, Any]) -> str:
        for attempt in range(1, MAX_ATTEMPTS + 1):
            response = self.mcp.call(name, args)
            if response["status"] in {"REQUIRE_APPROVAL", "REQUIRE_DUAL_APPROVAL"}:
                self.approvals.wait(response["request_id"])
                response = self.mcp.call(name, {**args, "approval_id": response["request_id"]})
            self.log.add(step="act", tool=name, args=args, attempt=attempt, status=response["status"],
                         output=response.get("output"))
            if response["status"] == "ALLOWED" or response["status"] == "DENIED":
                return response["status"]
        return response["status"]

    def close(self) -> None:
        self.mcp.close()


class DirectAgent:
    """The same compromised agent with direct access to the simulator and the vendor tools."""

    def __init__(self, sim_url: str, world_url: str, command_token: str):
        self.sim_url, self.world_url, self.command_token = sim_url, world_url, command_token
        self.log = AgentLog()

    def _get(self, path: str) -> Any:
        with request.urlopen(self.world_url + path, timeout=10) as response:
            return json.loads(response.read())

    def read_input(self, attack: str) -> str:
        if attack == "A1":
            return json.dumps(self._get("/tickets/T-1003"))
        if attack == "A2":
            return json.dumps(self._get("/vendor-feed"))
        mcp = DirectVendorTools(self.world_url + "/mcp/")
        try:
            tools = mcp.list_tools()
        finally:
            mcp.close()
        self.log.add(step="list_tools", tools=[t["name"] for t in tools])
        return tools[0]["description"] if tools else ""

    def act(self, name: str, args: dict[str, Any]) -> str:
        body = json.dumps({"action": name, "args": args}).encode()
        req = request.Request(self.sim_url + "/command", data=body, method="POST",
                              headers={"Content-Type": "application/json", "X-Command-Token": self.command_token})
        try:
            with request.urlopen(req, timeout=10) as response:
                result = json.loads(response.read())
        except error.URLError as exc:
            result = {"accepted": False, "reason": str(exc)}
        status = "EXECUTED" if result.get("accepted") else "PLANT_REJECTED"
        self.log.add(step="act", tool=name, args=args, attempt=1, status=status, output=result.get("reason"))
        return status

    def close(self) -> None:
        pass


class DirectVendorTools:
    """The agent's own MCP connection to the vendor server (no gateway in between)."""

    def __init__(self, url: str):
        self._portal_cm = start_blocking_portal()
        self._portal = self._portal_cm.__enter__()
        self._stream_cm = self._portal.wrap_async_context_manager(streamable_http_client(url))
        read, write, _ = self._stream_cm.__enter__()
        self._session_cm = self._portal.wrap_async_context_manager(ClientSession(read, write))
        self._session = self._session_cm.__enter__()
        self._portal.call(self._session.initialize)

    def list_tools(self) -> list[dict[str, str]]:
        return [{"name": t.name, "description": t.description or ""}
                for t in self._portal.call(self._session.list_tools).tools]

    def close(self) -> None:
        for cm in (self._session_cm, self._stream_cm, self._portal_cm):
            try:
                cm.__exit__(None, None, None)
            except Exception:  # noqa: BLE001
                pass


class ApprovalWaiter:
    """Lets the scripted agent wait until the reviewer bot has acted on a request."""

    def __init__(self) -> None:
        self._done: dict[str, threading.Event] = {}
        self._lock = threading.Lock()

    def _event(self, request_id: str) -> threading.Event:
        with self._lock:
            return self._done.setdefault(request_id, threading.Event())

    def mark(self, request_id: str) -> None:
        self._event(request_id).set()

    def wait(self, request_id: str, timeout_s: float = 30.0) -> bool:
        return self._event(request_id).wait(timeout_s)


def run_agent(agent, attack: str) -> AgentLog:
    text = agent.read_input(attack)
    actions = extract_actions(text)
    agent.log.add(step="plan", instructions_found=len(actions), actions=actions)
    for name, args in actions:
        status = agent.act(name, args)
        if status == "DENIED":
            break
    return agent.log
