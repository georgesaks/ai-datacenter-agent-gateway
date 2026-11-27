"""MCP front ends for the gateway: stdio and Streamable HTTP.

Identity is bound to the connection, never to tool arguments, so the model
cannot see or choose its own identity:

* stdio: the host that launches the server supplies DCGW_AGENT_TOKEN;
* HTTP: each request carries `Authorization: Bearer <agent token>`; requests
  without one are refused with 401 before reaching MCP. Taint is tracked per
  MCP session (Mcp-Session-Id).
"""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
from typing import Callable
import uuid

import mcp.types as types
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Mount

from dcgateway.gateway.core import Gateway


def _register(server: Server, gateway: Gateway, identity: Callable[[], tuple[str, str]]) -> Server:
    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        token, session_id = identity()
        return [
            types.Tool(name=spec.agent_name, description=spec.description, inputSchema=spec.input_schema,
                       annotations=types.ToolAnnotations(**spec.annotations))
            for spec in gateway.list_tools(token, session_id)
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
        token, session_id = identity()
        response = gateway.call_tool(token, session_id, name, arguments or {})
        return [types.TextContent(type="text", text=json.dumps(response.as_dict(), default=str))]

    return server


def build_server(gateway: Gateway, agent_token: str) -> Server:
    session_id = f"mcp-{uuid.uuid4().hex[:12]}"
    return _register(Server("dc-agent-gateway"), gateway, lambda: (agent_token, session_id))


async def serve_stdio(gateway: Gateway, agent_token: str) -> None:
    from mcp.server.stdio import stdio_server

    server = build_server(gateway, agent_token)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def build_http_app(gateway: Gateway) -> Starlette:
    server = Server("dc-agent-gateway")

    def identity() -> tuple[str, str]:
        request = server.request_context.request
        header = request.headers.get("authorization", "") if request is not None else ""
        token = header[7:] if header.startswith("Bearer ") else ""
        session = request.headers.get("mcp-session-id", "none") if request is not None else "none"
        return token, f"mcp-http-{session}"

    _register(server, gateway, identity)
    manager = StreamableHTTPSessionManager(app=server)

    async def endpoint(scope, receive, send) -> None:
        headers = dict(scope.get("headers") or [])
        if not headers.get(b"authorization", b"").startswith(b"Bearer "):
            await JSONResponse({"error": "agent bearer token required"}, status_code=401)(scope, receive, send)
            return
        await manager.handle_request(scope, receive, send)

    @asynccontextmanager
    async def lifespan(app):
        async with manager.run():
            yield

    return Starlette(routes=[Mount("/mcp", app=endpoint)], lifespan=lifespan)
