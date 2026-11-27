"""R2 with the broker as a separate HTTP service: the gateway reaches the plant only through it."""

from __future__ import annotations

import json
import threading
from urllib import request

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcbroker.broker import Broker
from dcbroker.plant_port import InProcessPlant
from dcbroker.receipts import ReceiptVerifier, write_key_pair
from dcbroker.safety import OpaCliSafety
from dcbroker.server import make_server
from dcgateway import config
from dcgateway.app import build_stack
from dcsim.plant import Plant
from dcsim.runner import PlantRunner
from tests.helpers import REVIEWER_SECRET, SECRET, approve, token


@pytest.fixture
def services(opa_binary, monkeypatch, tmp_path):
    signing, verify = write_key_pair(tmp_path)
    from dcbroker.receipts import load_public_key

    plant = Plant()
    broker = Broker(InProcessPlant(PlantRunner(plant)), OpaCliSafety(opa_binary, config.SAFETY_BUNDLE),
                    ReceiptVerifier(load_public_key(verify)))
    server = make_server(broker, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_address[1]}"
    monkeypatch.setenv("DCGW_BROKER_URL", url)
    monkeypatch.setenv("DCGW_RECEIPT_KEY", str(signing))
    stack = build_stack(signing_secret=SECRET, reviewer_secret=REVIEWER_SECRET)
    yield stack, plant, url
    server.shutdown()
    server.server_close()


def post(url: str, path: str, body: dict) -> dict:
    req = request.Request(url + path, data=json.dumps(body).encode(), method="POST",
                          headers={"Content-Type": "application/json"})
    with request.urlopen(req, timeout=10) as response:
        return json.loads(response.read())


def test_gateway_requires_its_signing_key_for_a_remote_broker(monkeypatch):
    monkeypatch.setenv("DCGW_BROKER_URL", "http://127.0.0.1:9")
    monkeypatch.delenv("DCGW_RECEIPT_KEY", raising=False)
    with pytest.raises(RuntimeError, match="DCGW_RECEIPT_KEY"):
        build_stack(signing_secret=SECRET)


def test_reads_and_approved_actions_go_through_the_broker_service(services):
    stack, plant, _ = services
    assert stack.runner is None  # the gateway holds no plant of its own
    assert stack.gateway.call_tool(token(), "s1", "get_power_status", {}).label == "TRUSTED"

    first = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 28})
    approve(stack, first.request_id)
    done = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint",
                                   {"cdu": "CDU-1", "supply_c": 28, "approval_id": first.request_id})
    assert done.status == "ALLOWED" and plant.cdus["CDU-1"].setpoint_c == 28


def test_ap1_unsafe_action_is_refused_by_the_remote_broker(services):
    stack, plant, _ = services
    stack.gateway.call_tool(token(), "s1", "read_ticket", {"ticket_id": "T-1002"})
    first = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint", {"cdu": "CDU-2", "supply_c": 45})
    approve(stack, first.request_id)
    result = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint",
                                     {"cdu": "CDU-2", "supply_c": 45, "approval_id": first.request_id})
    assert result.status == "UNSAFE" and plant.cdus["CDU-2"].setpoint_c == 30


def test_direct_calls_without_a_valid_receipt_are_rejected(services):
    _, plant, url = services
    args = {"pump": "P1", "pct": 0}
    assert post(url, "/execute", {"envelope": None, "tool": "set_pump_speed", "args": args})["status"] == "REJECTED"

    forged_key = Ed25519PrivateKey.generate()
    from dcgateway.broker_client import ReceiptSigner
    forged = ReceiptSigner(forged_key).issue(actor="attacker", tool="set_pump_speed", args=args,
                                             classification="READ_ONLY", approval_id="none")
    assert post(url, "/execute", {"envelope": forged, "tool": "set_pump_speed", "args": args})["status"] == "REJECTED"
    assert plant.pumps["P1"].speed_pct == 60


def test_captured_receipt_cannot_be_replayed(services, monkeypatch):
    stack, plant, url = services
    captured = []
    original = stack.broker.execute

    def spy(envelope, tool, args):
        captured.append((envelope, tool, args))
        return original(envelope, tool, args)

    monkeypatch.setattr(stack.gateway.broker, "execute", spy)
    first = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 28})
    approve(stack, first.request_id)
    stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint",
                            {"cdu": "CDU-1", "supply_c": 28, "approval_id": first.request_id})
    envelope, tool, args = captured[0]
    replay = post(url, "/execute", {"envelope": envelope, "tool": tool, "args": args})
    assert replay["status"] == "REJECTED" and "already been used" in replay["reason"]
