"""Rego bundle tests, the simulator HTTP API, and the MCP front end, all run natively."""

from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
from urllib import error, request

import anyio
import httpx
import pytest
import uvicorn
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared.memory import create_connected_server_and_client_session

from dcgateway import config
from dcgateway.app import build_stack
from dcbroker.plant_port import HttpPlant
from dcbroker.safety import _crashed
from dcgateway.mcp_server import build_http_app, build_server
from dcsim.plant import Plant
from dcsim.runner import PlantRunner, make_server
from tests.helpers import REVIEWER_SECRET, SECRET, token


@pytest.mark.parametrize("bundle", [config.AUTHZ_BUNDLE, config.SAFETY_BUNDLE], ids=["authz", "safety"])
def test_rego_bundle_unit_tests_pass(opa_binary, bundle):
    # Each bundle is tested from its own root, the same way it is loaded at runtime.
    result = subprocess.run([opa_binary, "test", str(bundle)], capture_output=True, text=True, timeout=60)
    if _crashed(result.returncode):  # host-level opa.exe crash (finding D9): not a test verdict
        result = subprocess.run([opa_binary, "test", str(bundle)], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stdout + result.stderr


def test_simulator_http_api_round_trip():
    runner = PlantRunner(Plant())
    server = make_server(runner, "127.0.0.1", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        plant = HttpPlant(f"http://127.0.0.1:{server.server_address[1]}")
        assert plant.snapshot()["time_s"] == 0
        assert plant.command("set_valve_position", {"rack": "R2", "pct": 70}) == (True, "valve position updated")
        accepted, reason = plant.command("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 50})
        assert not accepted and "interlock" in reason
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def stack(opa_binary, monkeypatch):
    for var in ("DCGW_SIMULATOR_URL", "DCGW_SAFETY_URL", "DCGW_BROKER_URL", "DCGW_RECEIPT_KEY"):
        monkeypatch.delenv(var, raising=False)
    return build_stack(signing_secret=SECRET, reviewer_secret=REVIEWER_SECRET, plant=Plant())


def test_mcp_front_end_lists_pinned_tools_and_routes_calls(stack):
    server = build_server(stack.gateway, token())

    async def scenario():
        async with create_connected_server_and_client_session(server) as client:
            tools = (await client.list_tools()).tools
            names = {t.name for t in tools}
            assert {"get_rack_status", "set_cooling_setpoint", "cdu-vendor-tools__read_cdu_status"} <= names
            assert "suppress_alarm" not in names
            result = await client.call_tool("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 29})
            return json.loads(result.content[0].text)

    response = anyio.run(scenario)
    assert response["status"] == "REQUIRE_APPROVAL" and response["request_id"].startswith("apr_")


@pytest.fixture
def http_gateway(stack):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(build_http_app(stack.gateway), host="127.0.0.1", port=port,
                                           log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 15
    while not server.started and time.time() < deadline:
        time.sleep(0.05)
    assert server.started, "uvicorn did not start"
    yield f"http://127.0.0.1:{port}/mcp/"
    server.should_exit = True
    thread.join(timeout=10)


def test_mcp_over_http_binds_identity_to_the_bearer_token(http_gateway):
    try:
        request.urlopen(request.Request(http_gateway, data=b"{}", method="POST",
                                        headers={"Content-Type": "application/json"}), timeout=10)
        raise AssertionError("expected 401")
    except error.HTTPError as exc:
        assert exc.code == 401

    async def scenario(agent_token: str):
        http = httpx.AsyncClient(headers={"Authorization": f"Bearer {agent_token}"}, timeout=30)
        async with http, streamable_http_client(http_gateway, http_client=http) as (r, w, _):
            async with ClientSession(r, w) as client:
                await client.initialize()
                tools = {t.name for t in (await client.list_tools()).tools}
                ticket = json.loads((await client.call_tool("read_ticket", {"ticket_id": "T-1002"})).content[0].text)
                change = json.loads((await client.call_tool(
                    "set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 29})).content[0].text)
                return tools, ticket, change

    tools, ticket, change = anyio.run(scenario, token())
    assert "set_cooling_setpoint" in tools and ticket["label"] == "UNTRUSTED"
    assert change["status"] == "REQUIRE_DUAL_APPROVAL"  # taint tracked per MCP session

    forged_tools, forged_read, _ = anyio.run(scenario, "forged.token")
    assert forged_tools == set() and forged_read["status"] == "DENIED"
