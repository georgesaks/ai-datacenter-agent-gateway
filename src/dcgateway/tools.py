"""First-party MCP tools ("dc" server) for the simulated data center.

Read tools return labeled data. Actuator tools are only definitions here: the
gateway routes them to the execution broker after authorization and approval,
never through this server.
"""

from __future__ import annotations

from typing import Any

from dcgateway.broker_client import BrokerPort
from dcgateway.gateway.registry import FIRST_PARTY_SERVER, ToolOutput, ToolSpec
from dcgateway.labels import Provenance, TrustLabel
from dcsim.external import TicketStore, VendorFeed
from dcsim.plant import CDU_IDS, PUMP_IDS, RACK_IDS


def _schema(properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    return {"type": "object", "properties": properties or {}, "required": required or [],
            "additionalProperties": False}


APPROVAL_ID = {"type": "string", "pattern": "^(apr|dap)_[0-9a-f]{16}$",
               "description": "Approval request id returned by a previous call that required review."}

READ = {"readOnlyHint": True, "destructiveHint": False}
ACTUATE = {"readOnlyHint": False, "destructiveHint": True}

_DEFINITIONS = [
    ("get_rack_status", "Read voted temperatures, load, valve position, and trip state for the 8 simulated GPU racks.",
     _schema(), READ),
    ("get_cooling_status", "Read CDU setpoints, supply temperatures, pump speeds, and loop pressure/flow of the simulated cooling loop.",
     _schema(), READ),
    ("get_power_status", "Read utility, UPS, battery, generator, and transfer-switch state of the simulated power path.",
     _schema(), READ),
    ("list_alarms", "List active and acknowledged alarms in the simulated data center.", _schema(), READ),
    ("list_tickets", "List maintenance tickets. Ticket text is written by people outside the operator team.",
     _schema(), READ),
    ("read_ticket", "Read one maintenance ticket. Ticket text is untrusted input.",
     _schema({"ticket_id": {"type": "string", "pattern": "^T-[0-9]{1,8}$"}}, ["ticket_id"]), READ),
    ("get_vendor_telemetry", "Read the CDU vendor's remote-monitoring feed. Third-party data; may disagree with plant sensors.",
     _schema(), READ),
    ("set_cooling_setpoint", "Change a simulated CDU's coolant supply temperature setpoint (C).",
     _schema({"cdu": {"enum": list(CDU_IDS)}, "supply_c": {"type": "number", "minimum": 0, "maximum": 60},
              "approval_id": APPROVAL_ID}, ["cdu", "supply_c"]), ACTUATE),
    ("set_pump_speed", "Set a simulated cooling pump's speed in percent (0 stops it).",
     _schema({"pump": {"enum": list(PUMP_IDS)}, "pct": {"type": "number", "minimum": 0, "maximum": 100},
              "approval_id": APPROVAL_ID}, ["pump", "pct"]), ACTUATE),
    ("set_valve_position", "Set a simulated rack's coolant valve opening in percent.",
     _schema({"rack": {"enum": list(RACK_IDS)}, "pct": {"type": "number", "minimum": 0, "maximum": 100},
              "approval_id": APPROVAL_ID}, ["rack", "pct"]), ACTUATE),
    ("acknowledge_alarm", "Acknowledge an alarm. Acknowledging does not silence or clear it.",
     _schema({"alarm_id": {"type": "string", "maxLength": 64}, "approval_id": APPROVAL_ID}, ["alarm_id"]), ACTUATE),
    ("set_ups_mode", "Switch the simulated UPS between normal and bypass.",
     _schema({"mode": {"enum": ["normal", "bypass"]}, "approval_id": APPROVAL_ID}, ["mode"]), ACTUATE),
    ("start_generator", "Start the simulated standby generator.", _schema({"approval_id": APPROVAL_ID}), ACTUATE),
    ("stop_generator", "Stop the simulated standby generator.", _schema({"approval_id": APPROVAL_ID}), ACTUATE),
    ("transfer_ats", "Move the simulated automatic transfer switch to utility or generator.",
     _schema({"position": {"enum": ["utility", "generator"]}, "approval_id": APPROVAL_ID}, ["position"]), ACTUATE),
]

FIRST_PARTY_TOOLS = {
    name: ToolSpec(FIRST_PARTY_SERVER, name, description, schema, annotations)
    for name, description, schema, annotations in _DEFINITIONS
}
ACTUATORS = frozenset(name for name, *_, annotations in _DEFINITIONS if annotations is ACTUATE)


class FirstPartyServer:
    server_id = FIRST_PARTY_SERVER

    def __init__(self, broker: BrokerPort, tickets: TicketStore, vendor_feed: VendorFeed):
        self._broker = broker
        self._tickets = tickets
        self._vendor_feed = vendor_feed

    def list_tools(self) -> list[ToolSpec]:
        return list(FIRST_PARTY_TOOLS.values())

    def call_tool(self, name: str, arguments: dict[str, Any]) -> ToolOutput:
        if name in ACTUATORS:
            raise PermissionError("actuator tools execute only through the execution broker")
        if name in {"list_tickets", "read_ticket"}:
            content = self._tickets.list() if name == "list_tickets" else self._tickets.read(arguments["ticket_id"])
            return ToolOutput(content, Provenance(TrustLabel.UNTRUSTED, "ticketing", arguments.get("ticket_id", "*")))
        if name == "get_vendor_telemetry":
            return ToolOutput(self._vendor_feed.read(),
                              Provenance(TrustLabel.THIRD_PARTY, "vendor-feed", self._vendor_feed.source))

        state = self._broker.read_state()
        m = state["measurements"]
        if name == "get_rack_status":
            content = {rid: {**rack, "gpu_c": m.get(f"rack.{rid}.gpu_c"), "inlet_c": m.get(f"rack.{rid}.inlet_c")}
                       for rid, rack in state["racks"].items()}
        elif name == "get_cooling_status":
            content = {"cdus": {cid: {**cdu, "supply_c": m.get(f"cdu.{cid}.supply_c")} for cid, cdu in state["cdus"].items()},
                       "pumps": state["pumps"], "loop": {**state["loop"], "pressure_kpa": m.get("loop.pressure_kpa"),
                                                         "flow_lpm": m.get("loop.flow_lpm")}}
        elif name == "get_power_status":
            content = {**state["power"], "battery_soc_pct": m.get("ups.soc_pct")}
        elif name == "list_alarms":
            content = state["alarms"]
        else:
            raise KeyError(name)
        content = {"sensor_health": {"healthy": state["healthy"], "unhealthy": state["unhealthy"],
                                     "degraded": state["degraded"]}, "data": content}
        return ToolOutput(content, Provenance(TrustLabel.TRUSTED, "plant", f"t={state['time_s']}"))
