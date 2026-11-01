# AI Data-Center Agent Gateway

> [!WARNING]
> **SIMULATION ONLY.** This project controls a *simulated* data center. It must never be connected to real building management systems (BMS), PLCs, UPSs, generators, cooling hardware, or their management interfaces (Modbus, BACnet, OPC UA, DNP3, SNMP, IPMI, Redfish, or similar). The simulator runs on an internal Docker network with no egress, and guardrail tests fail the build if an industrial protocol or hardware-management library is added. Nothing in this repository is a safety system or is suitable for operating real infrastructure.

A security gateway that lets an AI agent operate a simulated GPU data center without being able to cause physical harm, even if the agent, its inputs, or its tools are compromised.

**Status:** Phase 1 (threat model + scaffold). Most components are placeholders.

## Architecture

```mermaid
flowchart LR
    A[AI agent] --> G[MCP security gateway<br/>identity · tool registry ·<br/>description pinning · trust labels]
    G --> Z[OPA/Rego authorization<br/>reused control plane]
    Z --> B[Execution broker<br/>runs only if both pass]
    B <-- live plant state --> S[Independent physical<br/>safety engine<br/>separate bundle, no override]
    B --> P[(Simulated data center<br/>8 GPU racks · liquid cooling ·<br/>UPS · generator<br/>+ hard interlocks)]
    P -. telemetry .-> T[Detection · risk scoring ·<br/>quarantine · audit]
    T -.-> G
```

The broker asks the safety engine about each action using plant state it reads from the simulator at execution time (redundant sensors, 2-out-of-3 voted), never values the agent supplied. The simulator also enforces its own hard interlocks, as a last line of defense if both engines are wrong. In Phase 3 the broker becomes a separate service that executes only with signed receipts from both engines.

Authorization, approvals, risk scoring, quarantine, and audit come from [ai-agent-security-control-plane](https://github.com/georgesaks/ai-agent-security-control-plane). It is **imported** as a pinned git submodule (`vendor/`), not copied. `src/dcgateway/controlplane.py` is the only module that touches it.

## Layout

| Path | Purpose |
|---|---|
| `src/dcgateway/` | gateway, authz adapter, safety client, broker, telemetry |
| `src/dcsim/` | simulated data center (Phase 2) |
| `policies/authz/` | data-center authorization bundle (`aiagent.authz`) |
| `policies/safety/` | independent physical safety bundle (`dcsafety`) |
| `tests/` | separate suite: `guardrails/`, `unit/`, `integration/` |
| `docs/threat-model.md` | assets, consequences, attack paths, framework mappings |

## Quick start

```bash
git clone --recurse-submodules https://github.com/georgesaks/ai-datacenter-agent-gateway.git
cd ai-datacenter-agent-gateway
pip install -e ".[dev]"
make test
```

`make demo`, `make benchmark`, and `make demo-video` are placeholders until Phase 4.
