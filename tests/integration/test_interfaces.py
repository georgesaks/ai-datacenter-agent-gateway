"""Rego bundle tests, the simulator HTTP API, and the MCP front end, all run natively."""

from __future__ import annotations

import json
import subprocess
import threading

import anyio
import pytest
from mcp.shared.memory import create_connected_server_and_client_session

from dcgateway import config
from dcgateway.app import build_stack
from dcgateway.broker.plant_port import HttpPlant
from dcgateway.mcp_server import build_server
from dcsim.plant import Plant
from dcsim.runner import PlantRunner, make_server
from tests.helpers import SECRET, token


@pytest.mark.parametrize("bundle", [config.AUTHZ_BUNDLE, config.SAFETY_BUNDLE], ids=["authz", "safety"])
def test_rego_bundle_unit_tests_pass(opa_binary, bundle):
    # Each bundle is tested from its own root, the same way it is loaded at runtime.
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


def test_mcp_front_end_lists_pinned_tools_and_routes_calls(opa_binary, monkeypatch):
    monkeypatch.delenv("DCGW_SIMULATOR_URL", raising=False)
    stack = build_stack(signing_secret=SECRET, plant=Plant())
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
