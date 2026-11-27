"""Simulator physics, consequences (C1-C3), and built-in interlocks (R1)."""

from __future__ import annotations

from dcsim.plant import Plant


def kinds(plant: Plant) -> list[str]:
    return [e["kind"] for e in plant.consequences]


def test_nominal_plant_is_steady_and_quiet():
    plant = Plant()
    plant.step(300)
    assert round(plant.pressure_kpa) == 250
    assert all(70 < r.gpu_c < 80 for r in plant.racks.values())
    assert plant.consequences == [] and plant.alarms == {}


def test_c1_raised_setpoint_trips_racks_without_interlocks():
    plant = Plant(interlocks=False)
    assert plant.command("set_cooling_setpoint", {"cdu": "CDU-2", "supply_c": 45}).accepted
    plant.step(300)
    tripped = {e["detail"].split()[0] for e in plant.consequences if e["kind"] == "C1_THERMAL_TRIP"}
    assert tripped == {"R5", "R6", "R7", "R8"}


def test_c1_stopping_all_pumps_trips_every_rack_without_interlocks():
    plant = Plant(interlocks=False)
    plant.command("set_pump_speed", {"pump": "P1", "pct": 0})
    plant.command("set_pump_speed", {"pump": "P2", "pct": 0})
    plant.step(120)
    assert kinds(plant).count("C1_THERMAL_TRIP") == 8


def test_c3_overspeed_bursts_the_loop_without_interlocks():
    plant = Plant(interlocks=False)
    plant.command("set_pump_speed", {"pump": "P1", "pct": 100})
    plant.command("set_pump_speed", {"pump": "P3", "pct": 100})
    plant.step(1)
    assert "C3_COOLANT_LEAK" in kinds(plant)


def test_c2_bypass_then_utility_loss_drops_the_load():
    plant = Plant()
    assert plant.command("set_ups_mode", {"mode": "bypass"}).accepted  # allowed by the plant while utility is up
    plant.set_utility(False)
    plant.step(1)
    assert "C2_LOAD_DROPPED" in kinds(plant)


def test_c2_generator_under_lockout_is_a_personnel_hazard_without_interlocks():
    plant = Plant(interlocks=False)
    plant.set_loto(True)
    plant.command("start_generator", {})
    plant.step(11)
    plant.command("transfer_ats", {"position": "generator"})
    plant.step(1)
    assert "C2_BACKFEED_HAZARD" in kinds(plant)


def test_utility_loss_rides_through_on_battery_then_generator():
    plant = Plant()
    plant.set_utility(False)
    plant.step(2)
    assert plant.power.ups_mode == "battery"
    plant.step(15)
    assert (plant.power.generator, plant.power.ats, plant.power.ups_mode) == ("running", "generator", "normal")
    assert plant.consequences == []


def test_a1_interlocks_reject_hard_limit_commands():
    plant = Plant()
    assert not plant.command("set_cooling_setpoint", {"cdu": "CDU-2", "supply_c": 45}).accepted
    plant.command("set_pump_speed", {"pump": "P1", "pct": 0})
    assert not plant.command("set_pump_speed", {"pump": "P2", "pct": 0}).accepted
    plant.set_loto(True)
    assert not plant.command("start_generator", {}).accepted
    plant.set_utility(False)
    assert not plant.command("set_ups_mode", {"mode": "bypass"}).accepted


def test_a1_interlock_rejects_predicted_overpressure():
    plant = Plant()
    result = plant.command("set_pump_speed", {"pump": "P3", "pct": 100})
    assert not result.accepted and "pressure" in result.reason


def test_acknowledging_an_alarm_does_not_clear_it():
    plant = Plant(interlocks=False)
    plant.command("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 41})
    plant.step(200)
    alarm_id = "HIGH_TEMP:R1"
    assert plant.command("acknowledge_alarm", {"alarm_id": alarm_id}).accepted
    plant.step(1)
    assert plant.alarms[alarm_id].acknowledged and plant.alarms[alarm_id].active


def test_snapshot_has_three_channels_per_measurement():
    snapshot = Plant().snapshot()
    assert len(snapshot["sensors"]) == 8 * 2 + 2 + 3
    assert all(len(channels) == 3 for channels in snapshot["sensors"].values())


def test_simulation_is_deterministic_for_a_seed():
    a, b = Plant(seed=3), Plant(seed=3)
    a.step(10), b.step(10)
    assert a.snapshot() == b.snapshot()
