"""AI data-center agent gateway (simulation only).

Pipeline: AI agent -> MCP security gateway -> OPA/Rego authorization (reused
control plane) -> independent physical safety engine -> execution broker ->
isolated simulated data center. Never connects to real BMS, PLC, UPS, or
cooling hardware.
"""

__version__ = "0.1.0"
