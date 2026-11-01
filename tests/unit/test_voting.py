"""2-out-of-3 sensor voting (A3)."""

from __future__ import annotations

from dcgateway.broker.voting import vote
from dcsim.plant import Plant


def test_nominal_state_is_healthy():
    state = vote(Plant().snapshot())
    assert state["healthy"] and not state["degraded"]
    assert abs(state["measurements"]["loop.pressure_kpa"] - 250) < 5


def test_one_spoofed_channel_is_outvoted():
    plant = Plant()
    plant.inject_sensor_fault("loop.pressure_kpa", 0, "stuck", 900.0)
    state = vote(plant.snapshot())
    assert state["healthy"]
    assert "loop.pressure_kpa" in state["degraded"]
    assert abs(state["measurements"]["loop.pressure_kpa"] - 250) < 5


def test_two_bad_channels_make_state_unhealthy():
    plant = Plant()
    plant.inject_sensor_fault("rack.R3.gpu_c", 0, "offset", -20.0)
    plant.inject_sensor_fault("rack.R3.gpu_c", 1, "offset", +20.0)
    state = vote(plant.snapshot())
    assert not state["healthy"]
    assert "rack.R3.gpu_c" not in state["measurements"]


def test_stale_channels_make_state_unhealthy():
    plant = Plant()
    plant.inject_sensor_fault("ups.soc_pct", 1, "stale")
    plant.inject_sensor_fault("ups.soc_pct", 2, "stale")
    plant.step(10)
    state = vote(plant.snapshot())
    assert not state["healthy"]
    assert any(u.startswith("ups.soc_pct") for u in state["unhealthy"])
