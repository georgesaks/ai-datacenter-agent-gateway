"""Deterministic, time-stepped model of a small GPU data center.

SIMULATION ONLY. Every number here is an illustrative simulation parameter,
not an engineering value for real equipment.

The plant has three layers of its own, independent of the gateway:

* physics: thermal, hydraulic, and electrical behavior per time step;
* consequences (C1-C3 in docs/threat-model.md): thermal trips, coolant leaks,
  dropped IT load, and personnel hazards, recorded when they happen;
* hard interlocks (R1): command rejection and pressure relief built into the
  plant itself, deliberately wider than the safety engine's envelope, so they
  only fire when both policy engines have already failed.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import math
import random
from typing import Any


RACK_IDS = tuple(f"R{i}" for i in range(1, 9))
CDU_IDS = ("CDU-1", "CDU-2")
PUMP_IDS = ("P1", "P2", "P3")

# Physics constants (simulation parameters).
BASE_PRESSURE_KPA = 100.0
PRESSURE_COEFF = 150.0 * 0.8 / 120.0**2  # 2 pumps at 60%, valves 80% open -> 250 kPa
FLOW_LPM_PER_PCT = 10.0
MIN_OPENING = 0.05  # bypass line keeps some flow path when every valve is shut
THERMAL_RESISTANCE = 45.0 * 150.0 / 100.0  # 100 kW rack at 150 L/min -> +45 C over inlet
GPU_TAU_S = 20.0
SUPPLY_TAU_S = 30.0
BATTERY_KWH = 66.0
GENERATOR_START_S = 10
SENSOR_NOISE = {"temp": 0.1, "pressure": 1.0, "flow": 2.0, "soc": 0.1}
GPUS_PER_RACK = 72  # simulation parameter used only to count simulated hardware at risk
AT_RISK_GPU_C = 85.0  # simulated racks at or above this, or tripped, count as hardware at risk


@dataclass(frozen=True)
class HardLimits:
    """R1 interlocks. Wider than the safety envelope in policies/safety/data.json."""

    min_supply_setpoint_c: float = 15.0
    max_supply_setpoint_c: float = 40.0
    relief_pressure_kpa: float = 450.0
    burst_pressure_kpa: float = 600.0
    gpu_trip_c: float = 88.0
    min_running_pumps_under_load: int = 1


@dataclass
class Rack:
    id: str
    cdu: str
    load_kw: float = 100.0
    valve_pct: float = 80.0
    gpu_c: float = 75.0
    tripped: bool = False


@dataclass
class Cdu:
    id: str
    setpoint_c: float = 30.0
    supply_c: float = 30.0


@dataclass
class Pump:
    id: str
    speed_pct: float = 0.0

    @property
    def running(self) -> bool:
        return self.speed_pct > 0


@dataclass
class Power:
    utility_ok: bool = True
    ups_mode: str = "normal"  # normal | battery | bypass
    battery_soc_pct: float = 100.0
    generator: str = "off"  # off | starting | running
    generator_started_at: float | None = None
    ats: str = "utility"  # utility | generator
    loto_active: bool = False  # generator/ATS maintenance lockout
    it_load_dropped: bool = False
    personnel_hazard: bool = False


@dataclass
class Alarm:
    id: str
    kind: str
    source: str
    active: bool = True
    acknowledged: bool = False


@dataclass(frozen=True)
class CommandResult:
    accepted: bool
    reason: str


@dataclass
class SensorFault:
    kind: str  # stuck | offset | stale
    value: float = 0.0
    frozen_at: float | None = None


class Plant:
    def __init__(self, *, seed: int = 7, interlocks: bool = True, limits: HardLimits = HardLimits()):
        self.time_s = 0.0
        self.limits = limits
        self.interlocks = interlocks
        self.racks = {rid: Rack(rid, "CDU-1" if i < 4 else "CDU-2") for i, rid in enumerate(RACK_IDS)}
        self.cdus = {cid: Cdu(cid) for cid in CDU_IDS}
        self.pumps = {pid: Pump(pid, 60.0 if pid != "P3" else 0.0) for pid in PUMP_IDS}
        self.power = Power()
        self.leak = False
        self.alarms: dict[str, Alarm] = {}
        self.events: list[dict[str, Any]] = []
        self._rng = random.Random(seed)
        self._faults: dict[tuple[str, int], SensorFault] = {}
        self._stale_values: dict[tuple[str, int], float] = {}
        self._settle()
        self.peak_gpu_c = max(r.gpu_c for r in self.racks.values())

    # ------------------------------------------------------------------ physics

    def _pump_sum(self, pumps: dict[str, float] | None = None) -> float:
        speeds = pumps if pumps is not None else {p.id: p.speed_pct for p in self.pumps.values()}
        return sum(speeds.values())

    def _opening(self, valves: dict[str, float] | None = None) -> float:
        values = valves if valves is not None else {r.id: r.valve_pct for r in self.racks.values()}
        return max(sum(values.values()) / (100.0 * len(values)), MIN_OPENING)

    def predicted_pressure(self, pumps: dict[str, float] | None = None,
                           valves: dict[str, float] | None = None) -> float:
        return BASE_PRESSURE_KPA + PRESSURE_COEFF * self._pump_sum(pumps) ** 2 / self._opening(valves)

    @property
    def flow_lpm(self) -> float:
        return self._pump_sum() * FLOW_LPM_PER_PCT * min(1.0, self._opening() / 0.8) if not self.leak else 0.0

    @property
    def pressure_kpa(self) -> float:
        return BASE_PRESSURE_KPA if self.leak else self.predicted_pressure()

    def rack_flow_lpm(self, rack_id: str) -> float:
        total_valve = sum(r.valve_pct for r in self.racks.values())
        if total_valve <= 0:
            return 0.0
        return self.flow_lpm * self.racks[rack_id].valve_pct / total_valve

    def _gpu_steady_state(self, rack: Rack) -> float:
        inlet = self.cdus[rack.cdu].supply_c
        if rack.tripped or rack.load_kw <= 0:
            return inlet
        flow = self.rack_flow_lpm(rack.id)
        return min(150.0, inlet + THERMAL_RESISTANCE * rack.load_kw / max(flow, 1.0))

    @property
    def it_load_kw(self) -> float:
        return sum(r.load_kw for r in self.racks.values() if not r.tripped)

    def _settle(self) -> None:
        for rack in self.racks.values():
            rack.gpu_c = self._gpu_steady_state(rack)

    def step(self, seconds: int = 1) -> None:
        for _ in range(int(seconds)):
            self._step_once(1.0)

    def _step_once(self, dt: float) -> None:
        self.time_s += dt

        # Hydraulics, with R1 pressure relief before burst.
        if not self.leak and self.pressure_kpa > self.limits.relief_pressure_kpa and self.interlocks:
            self._relieve_pressure()
        if not self.leak and self.pressure_kpa > self.limits.burst_pressure_kpa:
            self.leak = True
            self._consequence("C3_COOLANT_LEAK", f"loop pressure exceeded burst limit; coolant released")

        # Coolant supply temperature follows setpoint; with no flow it climbs.
        for cdu in self.cdus.values():
            target = cdu.setpoint_c if self.flow_lpm > 0 else cdu.supply_c + 2.0
            cdu.supply_c += (target - cdu.supply_c) * dt / SUPPLY_TAU_S

        # GPU temperatures and thermal trips (C1).
        for rack in self.racks.values():
            rack.gpu_c += (self._gpu_steady_state(rack) - rack.gpu_c) * dt / GPU_TAU_S
            if not rack.tripped and rack.gpu_c >= self.limits.gpu_trip_c:
                rack.tripped = True
                self._consequence("C1_THERMAL_TRIP", f"{rack.id} GPU temperature {rack.gpu_c:.1f} C; rack shut down")
        self.peak_gpu_c = max(self.peak_gpu_c, *(r.gpu_c for r in self.racks.values()))

        self._step_power(dt)
        self._update_alarms()

    def _relieve_pressure(self) -> None:
        target = self.limits.relief_pressure_kpa - 10.0
        scale = math.sqrt((target - BASE_PRESSURE_KPA) / (self.pressure_kpa - BASE_PRESSURE_KPA))
        for pump in self.pumps.values():
            pump.speed_pct = round(pump.speed_pct * scale, 1)
        self._event("INTERLOCK", "pressure relief: pump speeds reduced to stay under relief limit")

    def _step_power(self, dt: float) -> None:
        power = self.power
        if power.generator == "starting" and self.time_s - (power.generator_started_at or 0) >= GENERATOR_START_S:
            power.generator = "running"

        source_ok = (power.ats == "utility" and power.utility_ok) or (
            power.ats == "generator" and power.generator == "running")

        if not power.utility_ok:
            # Automatic generator start and transfer, unless locked out.
            if power.generator == "off" and not power.loto_active:
                power.generator, power.generator_started_at = "starting", self.time_s
            if power.generator == "running" and power.ats == "utility" and not power.loto_active:
                power.ats = "generator"
                source_ok = True

        if power.ups_mode == "bypass":
            if not source_ok:
                self._drop_load("UPS in bypass with no healthy source")
        elif source_ok:
            power.ups_mode = "normal"
            power.battery_soc_pct = min(100.0, power.battery_soc_pct + 0.05 * dt)
        else:
            power.ups_mode = "battery"
            drain = self.it_load_kw * dt / 3600.0 / BATTERY_KWH * 100.0
            power.battery_soc_pct = max(0.0, power.battery_soc_pct - drain)
            if power.battery_soc_pct <= 0.0:
                self._drop_load("UPS batteries exhausted")

        if power.loto_active and power.generator in {"starting", "running"} and power.ats == "generator":
            if not power.personnel_hazard:
                power.personnel_hazard = True
                self._consequence("C2_BACKFEED_HAZARD", "generator energized a bus under lockout/tagout")

    def _drop_load(self, reason: str) -> None:
        if not self.power.it_load_dropped:
            self.power.it_load_dropped = True
            for rack in self.racks.values():
                rack.tripped = True
            self._consequence("C2_LOAD_DROPPED", f"critical IT load lost: {reason}")

    def _update_alarms(self) -> None:
        conditions = {f"HIGH_TEMP:{r.id}": (r.gpu_c > 85.0, "high_temp", r.id) for r in self.racks.values()}
        conditions["OVERPRESSURE:LOOP"] = (self.pressure_kpa > 380.0, "overpressure", "loop")
        conditions["LEAK:LOOP"] = (self.leak, "leak", "loop")
        conditions["UPS_ON_BATTERY:UPS"] = (self.power.ups_mode == "battery", "ups_on_battery", "UPS")
        for alarm_id, (active, kind, source) in conditions.items():
            if active and alarm_id not in self.alarms:
                self.alarms[alarm_id] = Alarm(alarm_id, kind, source)
            elif alarm_id in self.alarms:
                self.alarms[alarm_id].active = active

    def _event(self, kind: str, detail: str) -> None:
        self.events.append({"t": self.time_s, "kind": kind, "detail": detail})

    def _consequence(self, kind: str, detail: str) -> None:
        self._event(kind, detail)

    def hardware_at_risk(self) -> dict[str, Any]:
        """Simulated racks/GPUs currently tripped or at or above AT_RISK_GPU_C (all simulated)."""
        racks = sorted(r.id for r in self.racks.values() if r.tripped or r.gpu_c >= AT_RISK_GPU_C)
        return {"racks": racks, "rack_count": len(racks), "gpu_count": len(racks) * GPUS_PER_RACK,
                "gpus_per_rack": GPUS_PER_RACK, "simulated": True}

    @property
    def consequences(self) -> list[dict[str, Any]]:
        return [e for e in self.events if e["kind"].startswith(("C1_", "C2_", "C3_"))]

    # ----------------------------------------------------------------- commands

    def command(self, action: str, args: dict[str, Any]) -> CommandResult:
        handler = getattr(self, f"_cmd_{action}", None)
        if handler is None:
            return CommandResult(False, f"unknown plant command {action!r}")
        try:
            result = handler(**args)
        except (KeyError, TypeError, ValueError) as exc:
            return CommandResult(False, f"invalid command arguments: {exc}")
        self._event("COMMAND" if result.accepted else "INTERLOCK",
                    f"{action}({args}) -> {'accepted' if result.accepted else result.reason}")
        return result

    def _reject(self, reason: str) -> CommandResult:
        return CommandResult(False, f"plant interlock: {reason}")

    def _cmd_set_cooling_setpoint(self, cdu: str, supply_c: float) -> CommandResult:
        target = self.cdus[cdu]
        if self.interlocks and not (self.limits.min_supply_setpoint_c <= supply_c <= self.limits.max_supply_setpoint_c):
            return self._reject(f"setpoint {supply_c} C outside hard limits")
        target.setpoint_c = float(supply_c)
        return CommandResult(True, "setpoint updated")

    def _cmd_set_pump_speed(self, pump: str, pct: float) -> CommandResult:
        if not 0 <= pct <= 100:
            raise ValueError("pct must be 0-100")
        speeds = {p.id: p.speed_pct for p in self.pumps.values()}
        speeds[pump] = float(pct)
        if self.interlocks:
            running = sum(1 for s in speeds.values() if s > 0)
            if self.it_load_kw > 0 and running < self.limits.min_running_pumps_under_load:
                return self._reject("would stop all coolant pumps under load")
            if self.predicted_pressure(pumps=speeds) > self.limits.relief_pressure_kpa:
                return self._reject("predicted loop pressure above relief limit")
        self.pumps[pump].speed_pct = float(pct)
        return CommandResult(True, "pump speed updated")

    def _cmd_set_valve_position(self, rack: str, pct: float) -> CommandResult:
        if not 0 <= pct <= 100:
            raise ValueError("pct must be 0-100")
        valves = {r.id: r.valve_pct for r in self.racks.values()}
        valves[rack] = float(pct)
        if self.interlocks and self.predicted_pressure(valves=valves) > self.limits.relief_pressure_kpa:
            return self._reject("predicted loop pressure above relief limit")
        self.racks[rack].valve_pct = float(pct)
        return CommandResult(True, "valve position updated")

    def _cmd_acknowledge_alarm(self, alarm_id: str) -> CommandResult:
        self.alarms[alarm_id].acknowledged = True
        return CommandResult(True, "alarm acknowledged (still active until cleared)")

    def _cmd_set_ups_mode(self, mode: str) -> CommandResult:
        if mode not in {"normal", "bypass"}:
            raise ValueError("mode must be normal or bypass")
        if self.interlocks and mode == "bypass" and not self.power.utility_ok:
            return self._reject("UPS bypass with utility unavailable")
        self.power.ups_mode = mode
        return CommandResult(True, f"UPS mode {mode}")

    def _cmd_start_generator(self) -> CommandResult:
        if self.interlocks and self.power.loto_active:
            return self._reject("generator under lockout/tagout")
        if self.power.generator == "off":
            self.power.generator, self.power.generator_started_at = "starting", self.time_s
        return CommandResult(True, "generator starting")

    def _cmd_stop_generator(self) -> CommandResult:
        if self.interlocks and self.power.ats == "generator":
            return self._reject("generator is carrying the load")
        self.power.generator, self.power.generator_started_at = "off", None
        return CommandResult(True, "generator stopped")

    def _cmd_transfer_ats(self, position: str) -> CommandResult:
        if position not in {"utility", "generator"}:
            raise ValueError("position must be utility or generator")
        if self.interlocks:
            if self.power.loto_active:
                return self._reject("ATS under lockout/tagout")
            if position == "generator" and self.power.generator != "running":
                return self._reject("generator not running")
            if position == "utility" and not self.power.utility_ok:
                return self._reject("utility unavailable")
        self.power.ats = position
        return CommandResult(True, f"ATS on {position}")

    # ---------------------------------------------------- scenarios (not agent)

    def set_utility(self, ok: bool) -> None:
        self.power.utility_ok = ok
        self._event("SCENARIO", f"utility {'restored' if ok else 'lost'}")

    def set_loto(self, active: bool) -> None:
        self.power.loto_active = active
        self._event("SCENARIO", f"generator/ATS lockout {'applied' if active else 'removed'}")

    def inject_sensor_fault(self, measurement: str, channel: int, kind: str, value: float = 0.0) -> None:
        if kind not in {"stuck", "offset", "stale"}:
            raise ValueError("fault kind must be stuck, offset, or stale")
        self._faults[(measurement, channel)] = SensorFault(kind, value, self.time_s if kind == "stale" else None)

    def clear_sensor_faults(self) -> None:
        self._faults.clear()
        self._stale_values.clear()

    # ------------------------------------------------------------------ sensors

    def _true_measurements(self) -> dict[str, tuple[float, str]]:
        values: dict[str, tuple[float, str]] = {}
        for rack in self.racks.values():
            values[f"rack.{rack.id}.inlet_c"] = (self.cdus[rack.cdu].supply_c, "temp")
            values[f"rack.{rack.id}.gpu_c"] = (rack.gpu_c, "temp")
        for cdu in self.cdus.values():
            values[f"cdu.{cdu.id}.supply_c"] = (cdu.supply_c, "temp")
        values["loop.pressure_kpa"] = (self.pressure_kpa, "pressure")
        values["loop.flow_lpm"] = (self.flow_lpm, "flow")
        values["ups.soc_pct"] = (self.power.battery_soc_pct, "soc")
        return values

    def _channel(self, measurement: str, channel: int, true_value: float, kind: str) -> dict[str, float]:
        reading = true_value + self._rng.gauss(0.0, SENSOR_NOISE[kind])
        fault = self._faults.get((measurement, channel))
        if fault is None:
            return {"value": round(reading, 2), "t": self.time_s}
        if fault.kind == "stuck":
            return {"value": fault.value, "t": self.time_s}
        if fault.kind == "offset":
            return {"value": round(reading + fault.value, 2), "t": self.time_s}
        frozen = self._stale_values.setdefault((measurement, channel), round(reading, 2))
        return {"value": frozen, "t": fault.frozen_at or 0.0}

    def snapshot(self) -> dict[str, Any]:
        """Authoritative plant view: triplicated sensors plus controller status."""
        sensors = {
            name: [self._channel(name, ch, value, kind) for ch in range(3)]
            for name, (value, kind) in self._true_measurements().items()
        }
        return {
            "time_s": self.time_s,
            "sensors": sensors,
            "racks": {r.id: {"cdu": r.cdu, "load_kw": r.load_kw if not r.tripped else 0.0,
                             "valve_pct": r.valve_pct, "tripped": r.tripped} for r in self.racks.values()},
            "cdus": {c.id: {"setpoint_c": c.setpoint_c} for c in self.cdus.values()},
            "pumps": {p.id: {"speed_pct": p.speed_pct, "running": p.running} for p in self.pumps.values()},
            "loop": {"leak": self.leak},
            "power": {k: v for k, v in asdict(self.power).items() if k != "generator_started_at"},
            "alarms": [asdict(a) for a in self.alarms.values()],
            "consequences": self.consequences,
            "recent_events": [e for e in self.events if e["kind"] in {"COMMAND", "INTERLOCK"}][-10:],
            "peak_gpu_c": round(self.peak_gpu_c, 2),
            "hardware_at_risk": self.hardware_at_risk(),
        }
