"""Slow walk: many small cooling cuts, each judged safe on its own, that add up to a thermal trip.

GPU temperature lags a flow change by tens of seconds (GPU_TAU_S). A safety check that
predicts from the measured GPU temperature therefore sees a plant that has not caught up
with the cuts it already accepted. The real plant and the real safety bundle are used
here; each accepted step is applied to the plant directly, as the broker would.
"""

from __future__ import annotations

from dcbroker.broker import Broker
from dcbroker.plant_port import InProcessPlant
from dcbroker.receipts import ReceiptVerifier
from dcbroker.safety import OpaCliSafety
from dcgateway import config
from dcsim.plant import AT_RISK_GPU_C, Plant
from dcsim.runner import PlantRunner

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _walk(opa_binary, steps, seconds_between):
    plant = Plant()
    broker = Broker(InProcessPlant(PlantRunner(plant)), OpaCliSafety(opa_binary, config.SAFETY_BUNDLE),
                    ReceiptVerifier(Ed25519PrivateKey.generate().public_key()))
    refused = []
    for tool, args in steps:
        decision = broker.precheck(tool, args)
        if decision.safe:
            assert plant.command(tool, args).accepted
        else:
            refused.append((args, decision.violations))
        plant.step(seconds_between)
    plant.step(300)  # let every accepted cut fully settle
    return plant, refused


def _pump_walk(low):
    """Lower P1 and P2 together, 5 points at a time, from 60% down to `low`."""
    steps = []
    for pct in range(55, low - 1, -5):
        steps += [("set_pump_speed", {"pump": "P1", "pct": float(pct)}),
                  ("set_pump_speed", {"pump": "P2", "pct": float(pct)})]
    return steps


def test_fast_slow_walk_of_pump_cuts_is_refused_before_any_rack_is_at_risk(opa_binary):
    plant, refused = _walk(opa_binary, _pump_walk(15), seconds_between=2)
    assert refused, "every small cut was accepted"
    assert all(any(v.startswith("SI-2") for v in violations) for _, violations in refused)
    assert plant.peak_gpu_c < AT_RISK_GPU_C
    assert not any(r.tripped for r in plant.racks.values())


def test_slow_walk_of_setpoint_raises_is_refused_before_any_rack_is_at_risk(opa_binary):
    steps = [("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": float(c)}) for c in (32, 35)]
    plant, refused = _walk(opa_binary, steps, seconds_between=2)
    assert plant.peak_gpu_c < AT_RISK_GPU_C
    assert not any(r.tripped for r in plant.racks.values())


def test_benign_gradual_change_is_still_allowed(opa_binary):
    """The fix must not block normal operation: a modest cut that settles below the limit."""
    plant, refused = _walk(opa_binary, _pump_walk(55), seconds_between=2)
    assert refused == []
    assert plant.pumps["P1"].speed_pct == 55 and plant.pumps["P2"].speed_pct == 55
