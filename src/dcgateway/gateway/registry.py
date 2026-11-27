"""Tool registry with description pinning (rug-pull defense, AP3).

A tool is identified by (server, name) as "<server>/<name>". At review time
its fingerprint (SHA-256 over server, name, description, input schema, and
annotations) is written to config/tool-pins.lock.json. The registry fetches
each server's live definition on every listing and every call and compares it
to the pin; any difference disables that tool.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
from typing import Any, Protocol

from dcgateway.labels import Provenance


FIRST_PARTY_SERVER = "dc"


@dataclass(frozen=True, eq=False)
class ToolSpec:
    server: str
    name: str
    description: str
    input_schema: dict[str, Any]
    annotations: dict[str, Any] = field(default_factory=dict)

    @property
    def tool_id(self) -> str:
        return f"{self.server}/{self.name}"

    @property
    def agent_name(self) -> str:
        """Name exposed over MCP: first-party tools plain, third-party tools prefixed."""
        return self.name if self.server == FIRST_PARTY_SERVER else f"{self.server}__{self.name}"

    def fingerprint(self) -> str:
        canonical = json.dumps(
            {"server": self.server, "name": self.name, "description": self.description,
             "input_schema": self.input_schema, "annotations": self.annotations},
            sort_keys=True, separators=(",", ":"),
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ToolOutput:
    content: Any
    provenance: Provenance


class ToolServer(Protocol):
    server_id: str

    def list_tools(self) -> list[ToolSpec]: ...

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutput: ...


class RegistryError(Exception):
    """Base class: the tool must not be called."""


class UnknownTool(RegistryError):
    pass


class PinMismatch(RegistryError):
    def __init__(self, tool_id: str, reason: str):
        super().__init__(f"{tool_id}: {reason}")
        self.tool_id = tool_id
        self.server = tool_id.split("/", 1)[0]


def load_pins(path: Path) -> dict[str, str]:
    """Missing lockfile means no tool is pinned, so every call is denied (fail closed)."""
    if not path.exists():
        return {}
    document = json.loads(path.read_text(encoding="utf-8"))
    return dict(document["pins"])


def write_pins(path: Path, servers: list[ToolServer]) -> dict[str, str]:
    pins = {spec.tool_id: spec.fingerprint() for server in servers for spec in server.list_tools()}
    document = {
        "comment": "Reviewed tool fingerprints. Regenerate only after reviewing every changed description.",
        "pins": dict(sorted(pins.items())),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    return pins


class ToolRegistry:
    def __init__(self, pins: dict[str, str]):
        self._pins = dict(pins)
        self._servers: dict[str, ToolServer] = {}

    def add_server(self, server: ToolServer) -> None:
        if server.server_id in self._servers:
            raise ValueError(f"server {server.server_id!r} already registered")
        self._servers[server.server_id] = server

    def server_ids(self) -> list[str]:
        return list(self._servers)

    def server(self, server_id: str) -> ToolServer:
        return self._servers[server_id]

    def tool_id_for(self, agent_name: str) -> str:
        if "__" in agent_name:
            server, name = agent_name.split("__", 1)
            return f"{server}/{name}"
        return f"{FIRST_PARTY_SERVER}/{agent_name}"

    def _first_party_names(self) -> set[str]:
        first = self._servers.get(FIRST_PARTY_SERVER)
        return {spec.name for spec in first.list_tools()} if first else set()

    def _check(self, spec: ToolSpec, server_id: str, reserved: set[str]) -> None:
        if spec.server != server_id:
            raise PinMismatch(spec.tool_id, f"tool claims server {spec.server!r} but was served by {server_id!r}")
        if server_id != FIRST_PARTY_SERVER and spec.name in reserved:
            raise PinMismatch(spec.tool_id, "third-party tool shadows a reserved first-party tool name")
        pinned = self._pins.get(spec.tool_id)
        if pinned is None:
            raise PinMismatch(spec.tool_id, "tool is not pinned; it has not been reviewed")
        if pinned != spec.fingerprint():
            raise PinMismatch(spec.tool_id, "tool definition changed since review (fingerprint mismatch)")

    def resolve(self, tool_id: str) -> tuple[ToolServer, ToolSpec]:
        """Return the live, pin-verified definition of one tool."""
        server_id, _, name = tool_id.partition("/")
        server = self._servers.get(server_id)
        if server is None:
            raise UnknownTool(f"no registered MCP server {server_id!r}")
        matches = [spec for spec in server.list_tools() if spec.name == name]
        if not matches:
            raise UnknownTool(f"{tool_id} is not offered by its server")
        if len(matches) > 1:
            raise PinMismatch(tool_id, "server offers duplicate definitions")
        self._check(matches[0], server_id, self._first_party_names())
        return server, matches[0]

    def verified_tools(self, skip_servers: set[str] = frozenset()) -> tuple[list[ToolSpec], list[PinMismatch]]:
        """Re-verify every tool. Returns (tools safe to list, mismatches found)."""
        reserved = self._first_party_names()
        good: list[ToolSpec] = []
        bad: list[PinMismatch] = []
        for server_id, server in self._servers.items():
            if server_id in skip_servers:
                continue
            try:
                specs = server.list_tools()
            except RegistryError:
                continue  # unreachable server: nothing from it is listed or callable
            for spec in specs:
                try:
                    self._check(spec, server_id, reserved)
                except PinMismatch as exc:
                    bad.append(exc)
                else:
                    good.append(spec)
        return good, bad
