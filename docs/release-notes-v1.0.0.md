# v1.0.0: Securing an AI agent that operates a simulated data center

**Simulation only.** Nothing in this release connects to real BMS, PLC, UPS, or cooling hardware. All temperatures, racks, and GPU counts are simulated.

This is Part 2 of a series. [Part 1, ai-agent-security-control-plane](https://github.com/georgesaks/ai-agent-security-control-plane), provides the authorization engine. It is reused here as a pinned dependency.

## Highlights

- **Three end-to-end attacks**, run on separate processes, each without and with the gateway: a poisoned maintenance ticket (A1), spoofed vendor telemetry (A2), and a rug-pulled MCP tool description (A3).
- **Results over 3 repetitions:**
  - Without the gateway, all 8 simulated racks tripped in every run.
  - With it, none did: peak 75.0 °C.
  - Stopped by the physical safety engine (A1, A2) or tool description pinning (A3).
  - Median detection: 0.6–1.4 s. Median containment: 0.6–2.2 s.
  - Reviewers approved every request on purpose; the safety engine still refused.
- **MCP security gateway:**
  - signed identity bound to the connection;
  - SHA-256 tool pinning, re-checked on every call;
  - trust labels and session taint;
  - OPA/Rego authorization through the reused control plane;
  - human approval with a facilities-reviewer rule.
- **Independent physical safety engine:** a separate OPA bundle and process whose only inputs are the action and live, 2-out-of-3 voted plant state.
- **Execution broker:** a separate service and the only path to the plant, accepting only Ed25519-signed, single-use receipts.
- **Detection, quarantine, and recovery:** detections DC-DET-001 to 008, an actuation freeze, and an operator flow to investigate, release (guarded and audited), and export the audit trail.
- **Live dashboard**, a benchmark that CI enforces on every push, and a threat model mapped to MITRE ATLAS, ATT&CK for ICS, OWASP, and IEC 62443.

## Assets

- `demo-landscape.mp4`: 104 seconds, 1920×1080. Intro, the three attacks side by side (left: no gateway, right: with the gateway), and the measured results.
- `demo-vertical.mp4`: 59 seconds, 1080×1920, for LinkedIn, Shorts, and Reels.

## Try it

```bash
git clone --recurse-submodules https://github.com/georgesaks/ai-datacenter-agent-gateway.git
cd ai-datacenter-agent-gateway
python scripts/quickstart.py   # then open http://127.0.0.1:8090/
```

## Known limitations

- The plant model is simple and its limits are illustrative.
- The agent is a deterministic script, not an LLM.
- Trust labels are session-level.
- Service-to-service traffic is not encrypted.
- State is in memory.

See the README for details.
