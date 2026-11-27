# Talk abstract

**Title:** I Let an AI Agent Run a Simulated Data Center. Then I Hijacked It.

**Suggested tracks:** BSides (main track), DEF CON AI Village and ICS Village, Black Hat Arsenal (tool demo)

**Format:** 30 to 40 minute talk with a live demo; Arsenal version as a 20 minute hands-on demo

---

## Abstract (300 words)

AI agents are moving from chat windows into operations: triaging alarms, handling work orders, and tuning cooling and power. They read maintenance tickets, vendor telemetry, and third-party tool descriptions, and every one of those is an instruction channel an attacker can reach. When the agent can change a pump speed, a successful prompt injection is no longer a data leak. It is a physical event.

This talk walks through an open-source lab in which an AI agent operates a simulated GPU data center. Eight racks, a liquid-cooling loop, a UPS, and a generator are modeled in software, with no real equipment involved. I attack the agent three ways: a poisoned maintenance ticket, spoofed vendor telemetry, and a rug-pulled MCP tool description. Each one makes it cut coolant flow. Without a gateway, all eight simulated racks overheat and trip in every run, even though the plant's own hard limits never fire.

I then show the defense running live. An MCP security gateway binds identity to the connection, pins tool descriptions, and labels untrusted inputs. OPA/Rego authorization and human approval decide whether the agent is allowed to act. A separate execution broker is the only path to the plant. And a physical safety engine, independent of authorization and blind to approvals, decides whether the action is safe given live, voted sensor readings.

In the benchmark, reviewers approve every request on purpose. The safety engine still refuses every unsafe command, and the agent or malicious tool server is quarantined in a median of 0.6 to 2.2 seconds. The same pattern applies wherever agents touch physical processes, from pharmaceutical and manufacturing plants to energy and healthcare.

Attendees leave with a reproducible lab, a threat model mapped to MITRE ATLAS, ATT&CK for ICS, OWASP, and IEC 62443, and a design they can adapt.

## Three takeaways

1. **Authorization is not safety.** "Is this agent allowed to change pumps?" and "is this pump change safe right now?" need different engines, and no approval should be able to override the second.
2. **Every agent input is an instruction channel.** Tickets, vendor feeds, and tool descriptions need trust labels, pinning, and stricter review when untrusted text has influenced an action.
3. **Give actions one path to the equipment.** A separate broker that verifies signed, single-use receipts and checks live plant state turns a compromised agent into a contained incident.

## Demo and materials

- One-command demo on a laptop (Python, no Docker, no API keys); live dashboard
- Code, benchmark, and threat model: https://github.com/georgesaks/ai-datacenter-agent-gateway
- Everything shown is simulated; no real industrial equipment or protocols are used

## Speaker

Saki George is a Staff AI & DevSecOps Engineer who secures AI agents that operate critical and physical systems, from cloud pipelines to data centers. Contact: https://www.linkedin.com/in/saki-george-pmp-p-eng-msc-9620ba10/
