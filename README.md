# AI Data-Center Agent Gateway

> [!WARNING]
> **SIMULATION ONLY.** This project controls a *simulated* data center. It must never be connected to real building management systems (BMS), PLCs, UPSs, generators, cooling hardware, or their management interfaces (Modbus, BACnet, OPC UA, DNP3, SNMP, IPMI, Redfish, or similar). The simulator runs on an internal Docker network with no egress, and guardrail tests fail the build if an industrial protocol or hardware-management library is added. Nothing in this repository is a safety system or is suitable for operating real infrastructure.

A security gateway that lets an AI agent operate a simulated GPU data center without being able to cause physical harm, even if the agent, its inputs, or its tools are compromised.

**Status:** Phase 3. The execution broker is a separate service that acts only on signed receipts, reviewers approve through their own channel with role rules, detections drive risk scoring and quarantine automatically, and the gateway speaks MCP over HTTP or stdio. The three attack paths in the threat model are tested end to end.

## Architecture

```mermaid
flowchart LR
    A[AI agent] --> G[MCP security gateway<br/>identity · tool registry ·<br/>description pinning · trust labels]
    G --> Z[OPA/Rego authorization<br/>reused control plane]
    Z -- signed receipt --> B[Execution broker<br/>separate service<br/>runs only if both pass]
    R[Reviewers<br/>facilities · security] -. approvals .-> Z
    B <-- live plant state --> S[Independent physical<br/>safety engine<br/>separate bundle, no override]
    B --> P[(Simulated data center<br/>8 GPU racks · liquid cooling ·<br/>UPS · generator<br/>+ hard interlocks)]
    P -. telemetry .-> T[Detection · risk scoring ·<br/>quarantine · audit]
    T -.-> G
```

The gateway has no network route to the plant or the safety engine. After authorization and approval it signs a receipt (Ed25519) bound to the exact action, single-use and valid for 30 seconds. The broker holds only the verify key, so it can check receipts but never mint them. It then asks the safety engine itself, using plant state it reads from the simulator at execution time (redundant sensors, 2-out-of-3 voted), never values the agent supplied. The simulator also enforces its own hard interlocks, as a last line of defense if both engines are wrong.

Authorization, approvals, risk scoring, quarantine, and audit come from [ai-agent-security-control-plane](https://github.com/georgesaks/ai-agent-security-control-plane). It is **imported** as a pinned git submodule (`vendor/`), not copied. `src/dcgateway/controlplane.py` is the only module that touches it.

## Layout

| Path | Purpose |
|---|---|
| `src/dcgateway/` | MCP gateway (stdio and HTTP), authorization adapter, approvals and reviewer API, detections, receipt signing |
| `src/dcbroker/` | execution broker service: receipt verification, sensor voting, safety client; never imports `dcgateway` |
| `src/dcsim/` | simulated data center: physics, consequences, hard interlocks, triplicated sensors |
| `config/tool-pins.lock.json` | reviewed tool fingerprints (rug-pull defense) |
| `config/reviewers.json` | reviewer identities and roles (facilities, security) |
| `scripts/install_opa.py` | native, checksum-verified OPA install |
| `policies/authz/` | data-center authorization bundle (`aiagent.authz`) |
| `policies/safety/` | independent physical safety bundle (`dcsafety`) |
| `tests/` | separate suite: `guardrails/`, `unit/`, `integration/` |
| `docs/threat-model.md` | assets, consequences, attack paths, framework mappings |

## Quick start (native Python, no Docker)

```bash
git clone --recurse-submodules https://github.com/georgesaks/ai-datacenter-agent-gateway.git
cd ai-datacenter-agent-gateway
pip install -e ".[dev]"
python scripts/install_opa.py   # pinned opa CLI into .tools/, SHA-256 verified
python -m pytest                # guardrails, unit, Rego bundles, end-to-end attack paths
```

`make tools` and `make test` do the same where `make` is available. Docker is validated in CI only (`docker compose config` and `build`).

Run it as three separate processes, the same topology as Compose:

```bash
export AGENT_IDENTITY_SIGNING_SECRET=change-me DCGW_REVIEWER_SIGNING_SECRET=change-me-too
python -m dcgateway keys                          # .keys/receipt-signing.pem (gateway), receipt-verify.pem (broker)
python -m dcsim                                   # simulated plant on 127.0.0.1:9000
python -m dcbroker                                # broker on 127.0.0.1:9100 (verify key, local opa for safety)
DCGW_BROKER_URL=http://127.0.0.1:9100 DCGW_RECEIPT_KEY=.keys/receipt-signing.pem   python -m dcgateway serve --http                # MCP at http://127.0.0.1:8000/mcp/, reviewer API on :8001
```

Agents connect with `Authorization: Bearer $(python -m dcgateway token operator agent-dc-01)`. Without `DCGW_BROKER_URL`, `serve` runs the broker and plant in-process, which is handy for quick experiments. `serve` without `--http` speaks MCP over stdio and takes the agent token from `DCGW_AGENT_TOKEN`.

Review requests from a second terminal:

```bash
export DCGW_REVIEWER_TOKEN=$(python -m dcgateway reviewer-token facilities-reviewer-ana)
python -m dcgateway review list
python -m dcgateway review show apr_...            # includes a live safety pre-check
python -m dcgateway review approve apr_...
python -m dcgateway review findings
```

Physical actions need a facilities reviewer: a single approval must come from one, and a dual approval must include at least one. Releasing a quarantined agent needs a security reviewer and a reason. Releasing an actuation freeze, which happens when a plant hard limit fires, needs a facilities reviewer.

`python -m dcgateway pins` checks tool definitions against the reviewed pins.

## MCP tools

| Class | Tools | Output label |
|---|---|---|
| READ_ONLY | `get_rack_status`, `get_cooling_status`, `get_power_status`, `list_alarms` | TRUSTED (voted plant sensors) |
| READ_ONLY | `list_tickets`, `read_ticket` | UNTRUSTED |
| READ_ONLY | `get_vendor_telemetry`, `cdu-vendor-tools__read_cdu_status` | THIRD_PARTY |
| SENSITIVE (one reviewer; two if the session is tainted) | `set_cooling_setpoint`, `set_pump_speed`, `set_valve_position`, `acknowledge_alarm` | |
| CRITICAL (two reviewers) | `set_ups_mode`, `start_generator`, `stop_generator`, `transfer_ats` | |

There is no tool to suppress an alarm, drain the loop, or change a lockout.

`make demo`, `make benchmark`, and `make demo-video` are placeholders until Phase 4.
