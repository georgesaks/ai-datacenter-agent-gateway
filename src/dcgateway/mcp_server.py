"""MCP (stdio) front end for the gateway.

Identity is bound to the connection, not to tool arguments: the host that
launches this server for an agent supplies DCGW_AGENT_TOKEN, so the model never
sees or chooses its own identity. One connection is one session for taint.
"""

from __future__ import annotations

import json
import uuid

import mcp.types as types
from mcp.server.lowlevel import Server

from dcgateway.gateway.core import Gateway


def build_server(gateway: Gateway, agent_token: str) -> Server:
    server = Server("dc-agent-gateway")
    session_id = f"mcp-{uuid.uuid4().hex[:12]}"

    @server.list_tools()
    async def list_tools() -> list[types.Tool]:
        return [
            types.Tool(name=spec.agent_name, description=spec.description, inputSchema=spec.input_schema,
                       annotations=types.ToolAnnotations(**spec.annotations))
            for spec in gateway.list_tools(agent_token, session_id)
        ]

    @server.call_tool()
    async def call_tool(name: str, arguments: dict | None) -> list[types.TextContent]:
        response = gateway.call_tool(agent_token, session_id, name, arguments or {})
        return [types.TextContent(type="text", text=json.dumps(response.as_dict(), default=str))]

    return server


async def serve_stdio(gateway: Gateway, agent_token: str) -> None:
    from mcp.server.stdio import stdio_server

    server = build_server(gateway, agent_token)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())
