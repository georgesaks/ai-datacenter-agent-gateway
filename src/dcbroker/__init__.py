"""Execution broker service (R2): the only component that can command the plant.

Separate trust zone from the gateway. It executes an action only with a valid
receipt signed by the gateway's authorization side (Ed25519; the broker holds
only the verify key), and only if the independent safety engine, judging live
2-out-of-3 voted plant state the broker read itself (R3), says SAFE.

This package must never import dcgateway; tests/guardrails enforce that.
"""
