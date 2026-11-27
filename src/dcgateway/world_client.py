"""Gateway clients for the external world (dcworld): tickets, vendor feed, vendor MCP server.

The vendor's tools are reached as a real MCP client over Streamable HTTP. Every
listing and call fetches the live definition, so the registry's pin check sees
exactly what the vendor serves at that moment (rug-pull defense, attack A3).
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from typing import Any
from urllib import error, request

import anyio
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from dcgateway.gateway.registry import RegistryError, ToolOutput, ToolSpec
from dcgateway.labels import Provenance, TrustLabel
from dcsim.external import VENDOR_SERVER_ID


class WorldUnavailable(RegistryError):
    """The external system could not be reached; its tools must not be called."""


def _get(url: str) -> Any:
    try:
        with request.urlopen(url, timeout=5) as response:
            return json.loads(response.read())
    except error.HTTPError as exc:
        if exc.code == 404:
            raise KeyError(url) from exc
        raise WorldUnavailable(f"{url}: HTTP {exc.code}") from exc
    except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise WorldUnavailable(f"{url}: {type(exc).__name__}") from exc


class RemoteTicketStore:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def list(self) -> list[dict[str, str]]:
        return _get(self.base_url + "/tickets")

    def read(self, ticket_id: str) -> dict[str, str]:
        return _get(f"{self.base_url}/tickets/{ticket_id}")


class RemoteVendorFeed:
    source = "cdu-vendor-cloud"

    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")

    def read(self) -> dict[str, Any]:
        return _get(self.base_url + "/vendor-feed")


class RemoteMcpToolServer:
    """A third-party MCP server reached over Streamable HTTP."""

    def __init__(self, mcp_url: str, server_id: str = VENDOR_SERVER_ID):
        self.server_id = server_id
        self.mcp_url = mcp_url
        # The gateway's own handlers are synchronous and may already be inside an
        # event loop (MCP over HTTP), so client calls run on a dedicated thread.
        self._pool = ThreadPoolExecutor(max_workers=1, thread_name_prefix=f"mcp-{server_id}")

    def _run(self, operation):
        async def session_call():
            async with streamable_http_client(self.mcp_url) as (read, write, _):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    return await operation(session)

        try:
            return self._pool.submit(anyio.run, session_call).result(timeout=20)
        except Exception as exc:  # noqa: BLE001 - any transport failure means "unavailable"
            raise WorldUnavailable(f"MCP server {self.server_id!r} unavailable ({type(exc).__name__})") from exc

    def list_tools(self) -> list[ToolSpec]:
        async def op(session: ClientSession):
            return (await session.list_tools()).tools

        return [
            ToolSpec(self.server_id, tool.name, tool.description or "", dict(tool.inputSchema),
                     tool.annotations.model_dump(exclude_none=True) if tool.annotations else {})
            for tool in self._run(op)
        ]

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutput:
        async def op(session: ClientSession):
            return await session.call_tool(name, arguments)

        result = self._run(op)
        text = "".join(getattr(block, "text", "") for block in result.content)
        try:
            content: Any = json.loads(text)
        except json.JSONDecodeError:
            content = text
        return ToolOutput(content, Provenance(TrustLabel.THIRD_PARTY, self.server_id, name))
