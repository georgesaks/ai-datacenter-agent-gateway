"""Wires the gateway, broker, safety engine, and simulated plant together.

Natively (the default) everything runs in one Python process: the plant is
in-process and both Rego bundles are evaluated with the local opa CLI. Set
DCGW_SIMULATOR_URL and/or DCGW_SAFETY_URL to use the HTTP services instead
(as in Docker Compose).
"""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from dcgateway import config
from dcgateway.approvals import ApprovalDesk
from dcgateway.broker.broker import Broker
from dcgateway.broker.plant_port import HttpPlant, InProcessPlant, PlantPort
from dcgateway.gateway.core import Gateway
from dcgateway.gateway.registry import ToolRegistry, load_pins
from dcgateway.safety.client import OpaCliSafety, OpaHttpSafety, SafetyEngine
from dcgateway.telemetry.audit import AuditLog
from dcgateway.third_party import VendorToolServer
from dcgateway.tools import FirstPartyServer
from dcsim.external import TicketStore, VendorFeed
from dcsim.plant import Plant
from dcsim.runner import PlantRunner


@dataclass
class Stack:
    gateway: Gateway
    broker: Broker
    runner: PlantRunner | None
    tickets: TicketStore
    vendor_feed: VendorFeed
    vendor_server: VendorToolServer
    approvals: ApprovalDesk
    audit: AuditLog


def build_stack(*, signing_secret: str | None, plant: Plant | None = None,
                safety: SafetyEngine | None = None, pins_path: Path = config.TOOL_PINS,
                audit_path: Path | None = None) -> Stack:
    opa = config.find_opa()
    simulator_url = os.environ.get("DCGW_SIMULATOR_URL")
    safety_url = os.environ.get("DCGW_SAFETY_URL")

    runner: PlantRunner | None = None
    if simulator_url and plant is None:
        port: PlantPort = HttpPlant(simulator_url)
        # External sources still need a plant view; in HTTP mode they read a local shadow.
        feed_plant = Plant()
    else:
        runner = PlantRunner(plant or Plant())
        port = InProcessPlant(runner)
        feed_plant = runner.plant

    if safety is None:
        safety = OpaHttpSafety(safety_url) if safety_url else OpaCliSafety(opa, config.SAFETY_BUNDLE)

    broker = Broker(port, safety)
    tickets = TicketStore()
    feed = VendorFeed(feed_plant)
    vendor_server = VendorToolServer(feed)
    registry = ToolRegistry(load_pins(pins_path))
    registry.add_server(FirstPartyServer(broker, tickets, feed))
    registry.add_server(vendor_server)
    approvals = ApprovalDesk()
    audit = AuditLog(audit_path)
    gateway = Gateway(registry=registry, broker=broker, signing_secret=signing_secret, opa_binary=opa,
                      audit=audit, approvals=approvals)
    return Stack(gateway, broker, runner, tickets, feed, vendor_server, approvals, audit)
