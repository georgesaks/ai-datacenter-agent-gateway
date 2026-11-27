"""Wires the gateway, reviewer desk, detections, broker, and simulated plant.

Modes, chosen by environment:

* default (native, tests): broker and plant in-process; both Rego bundles via
  the local opa CLI. Receipt keys come from DCGW_RECEIPT_KEY if set, otherwise
  an ephemeral key pair is generated for the process.
* DCGW_BROKER_URL: the broker is a separate service (`python -m dcbroker`, or
  the broker container). The gateway then has no route to the plant or the
  safety engine at all; DCGW_RECEIPT_KEY is required.
* DCGW_SIMULATOR_URL (in-process broker only): the plant is `python -m dcsim`.
* DCGW_WORLD_URL: tickets, the vendor feed, and the vendor's MCP server come
  from the external-world process (`python -m dcworld`) instead of in-process
  stand-ins.
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcbroker.broker import Broker
from dcbroker.plant_port import HttpPlant, InProcessPlant, PlantPort
from dcbroker.receipts import ReceiptVerifier, load_private_key
from dcbroker.safety import OpaCliSafety, OpaHttpSafety, SafetyEngine
from dcgateway import config
from dcgateway.approvals import ApprovalDesk, load_reviewers
from dcgateway.broker_client import BrokerPort, HttpBroker, ReceiptSigner
from dcgateway.gateway.core import Gateway
from dcgateway.gateway.registry import ToolRegistry, load_pins
from dcgateway.review import ReviewService
from dcgateway.telemetry.audit import AuditLog
from dcgateway.telemetry.detections import Detector
from dcgateway.third_party import VendorToolServer
from dcgateway.world_client import RemoteMcpToolServer, RemoteTicketStore, RemoteVendorFeed
from dcgateway.tools import FirstPartyServer
from dcsim.external import TicketStore, VendorFeed
from dcsim.plant import Plant
from dcsim.runner import PlantRunner


@dataclass
class Stack:
    gateway: Gateway
    broker: BrokerPort
    runner: PlantRunner | None
    tickets: TicketStore | RemoteTicketStore
    vendor_feed: VendorFeed | RemoteVendorFeed
    vendor_server: VendorToolServer | RemoteMcpToolServer
    approvals: ApprovalDesk
    review: ReviewService
    audit: AuditLog
    detector: Detector


def _remote_mirror(broker: BrokerPort):
    def read() -> dict:
        m = broker.read_state()["measurements"]
        return {"loop_pressure_kpa": m.get("loop.pressure_kpa"), "loop_flow_lpm": m.get("loop.flow_lpm"),
                "cdu_supply_c": {k.split(".")[1]: v for k, v in m.items() if k.endswith(".supply_c")}}
    return read


def build_stack(*, signing_secret: str | None, reviewer_secret: str | None = None, plant: Plant | None = None,
                safety: SafetyEngine | None = None, receipt_key: Ed25519PrivateKey | None = None,
                pins_path: Path = config.TOOL_PINS, reviewers_path: Path = config.REVIEWERS,
                audit_path: Path | None = None) -> Stack:
    opa = config.find_opa()
    broker_url = os.environ.get("DCGW_BROKER_URL")
    key_path = os.environ.get("DCGW_RECEIPT_KEY")
    if receipt_key is None:
        if key_path:
            receipt_key = load_private_key(Path(key_path))
        elif broker_url:
            raise RuntimeError("DCGW_RECEIPT_KEY is required when the broker runs as a separate service")
        else:
            receipt_key = Ed25519PrivateKey.generate()

    runner: PlantRunner | None = None
    if broker_url:
        broker: BrokerPort = HttpBroker(broker_url)
        feed = VendorFeed(reader=_remote_mirror(broker))
    else:
        simulator_url = os.environ.get("DCGW_SIMULATOR_URL")
        if simulator_url and plant is None:
            port: PlantPort = HttpPlant(simulator_url, command_token=os.environ.get("DCGW_SIMULATOR_TOKEN") or None)
        else:
            runner = PlantRunner(plant or Plant())
            port = InProcessPlant(runner)
        if safety is None:
            safety_url = os.environ.get("DCGW_SAFETY_URL")
            safety = OpaHttpSafety(safety_url) if safety_url else OpaCliSafety(opa, config.SAFETY_BUNDLE)
        broker = Broker(port, safety, ReceiptVerifier(receipt_key.public_key()))
        feed = VendorFeed(runner.plant) if runner else VendorFeed(reader=_remote_mirror(broker))

    world_url = os.environ.get("DCGW_WORLD_URL")
    if world_url:
        tickets: TicketStore | RemoteTicketStore = RemoteTicketStore(world_url)
        feed = RemoteVendorFeed(world_url)
        vendor_server: VendorToolServer | RemoteMcpToolServer = RemoteMcpToolServer(world_url.rstrip("/") + "/mcp/")
    else:
        tickets = TicketStore()
        vendor_server = VendorToolServer(feed)
    registry = ToolRegistry(load_pins(pins_path))
    registry.add_server(FirstPartyServer(broker, tickets, feed))
    registry.add_server(vendor_server)

    approvals = ApprovalDesk(load_reviewers(reviewers_path), reviewer_secret, precheck=broker.precheck)
    audit = AuditLog(audit_path)
    detector = Detector()
    gateway = Gateway(registry=registry, broker=broker, signer=ReceiptSigner(receipt_key),
                      signing_secret=signing_secret, opa_binary=opa, approvals=approvals,
                      audit=audit, detector=detector)
    return Stack(gateway, broker, runner, tickets, feed, vendor_server, approvals,
                 ReviewService(gateway, approvals), audit, detector)
