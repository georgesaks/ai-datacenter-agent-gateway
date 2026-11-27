"""2-out-of-3 voting over the simulator's triplicated sensors (R3).

For each measurement: drop channels older than MAX_AGE_S, take the median of
the rest, and accept it only if at least two channels agree with it within a
per-quantity tolerance. One faulty channel is tolerated (reported as degraded);
two faulty or stale channels make the state unhealthy, which the safety engine
treats as unsafe (SI-10).
"""

from __future__ import annotations

import statistics
from typing import Any


MAX_AGE_S = 5.0
TOLERANCE = {"_c": 2.0, "pressure_kpa": 15.0, "flow_lpm": 30.0, "soc_pct": 3.0}


def _tolerance(measurement: str) -> float:
    for suffix, tol in TOLERANCE.items():
        if measurement.endswith(suffix):
            return tol
    raise ValueError(f"no voting tolerance for {measurement!r}")


def vote(snapshot: dict[str, Any]) -> dict[str, Any]:
    now = float(snapshot["time_s"])
    measurements: dict[str, float] = {}
    unhealthy: list[str] = []
    degraded: list[str] = []

    for name, channels in snapshot["sensors"].items():
        fresh = [float(c["value"]) for c in channels if now - float(c["t"]) <= MAX_AGE_S]
        if len(fresh) < 2:
            unhealthy.append(f"{name}: fewer than 2 fresh channels")
            continue
        middle = statistics.median(fresh)
        agreeing = [v for v in fresh if abs(v - middle) <= _tolerance(name)]
        if len(agreeing) < 2:
            unhealthy.append(f"{name}: channels disagree")
            continue
        if len(agreeing) < len(channels):
            degraded.append(name)
        measurements[name] = round(statistics.median(agreeing), 2)

    return {
        "time_s": now,
        "healthy": not unhealthy,
        "unhealthy": unhealthy,
        "degraded": degraded,
        "measurements": measurements,
        **{key: snapshot[key] for key in ("racks", "cdus", "pumps", "loop", "power", "alarms", "consequences")},
    }
