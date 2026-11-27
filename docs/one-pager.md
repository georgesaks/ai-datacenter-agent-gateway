# AI Agent Safety Review

**[BUSINESS NAME]** · Independent security review for organizations running AI agents on critical or physical systems · https://www.linkedin.com/in/saki-george-pmp-p-eng-msc-9620ba10/

---

## The problem

AI agents are starting to act on operational systems: acknowledging alarms, raising work orders, adjusting setpoints, and coordinating vendors. They decide what to do from inputs anyone can influence: maintenance tickets, vendor portals and feeds, emails, and the descriptions of third-party tools. A single poisoned input can turn a helpful agent into one that issues an unsafe command with valid credentials.

Most security controls answer "is this agent allowed to do this?" Few answer "is this action safe for the plant right now?" Human approval helps, but people approve under time pressure. For physical systems, those two questions need separate, independent answers.

## What the review covers

1. **Agent inventory and reach.** What each agent can read, what it can change, and through which tools, integrations, and credentials.
2. **Input trust.** Which inputs are attacker-reachable (tickets, vendor data, tool descriptions, documents), and how the agent's actions change when those inputs are hostile.
3. **Authorization and approval.** Least privilege, policy enforcement outside the model, and whether human approval is bound to the exact action, single use, time-limited, and protected against self-approval.
4. **Safety independence.** Whether an independent check, separate from authorization and from the agent, can refuse a physically unsafe action using live process data.
5. **Execution path.** Whether actions reach equipment only through a controlled, verifiable path, and what the agent could reach directly.
6. **Third-party tools and MCP servers.** Registration, description pinning, change detection, and isolation of vendor tools.
7. **Detection, containment, and recovery.** Audit coverage, detections for agent misuse, quarantine, and a safe, audited path back to service.
8. **Adversarial testing.** Attack scenarios run against a test or simulated environment, never against live production equipment, to show what would happen.

## Deliverables

- A threat model for your agent deployment, mapped to MITRE ATLAS, MITRE ATT&CK for ICS, the OWASP LLM, Agentic, and MCP Top 10s, and IEC 62443 zones and conduits
- Findings ranked by physical consequence, each with a concrete fix
- A reference architecture for your environment: authorization, independent safety checks, execution path, detection, and recovery
- Adversarial test results with the scenarios, the evidence, and how to reproduce them
- A readout for engineering, operations, and security leadership

## Industries

- Data centers
- Pharmaceutical manufacturing
- Oil and gas
- Energy and utilities
- Manufacturing
- Healthcare

These are the sectors where AI agents interact with physical processes and where this pattern applies. The published case study is a simulated data center.

## Case study

**[I Let an AI Agent Run a Simulated Data Center. Then I Hijacked It.](https://github.com/georgesaks/ai-datacenter-agent-gateway)** (open source, simulation only)

Three attacks, each three times: a poisoned maintenance ticket, spoofed vendor telemetry, and a rug-pulled MCP tool. Without controls, all 8 simulated GPU racks tripped in every run. With the gateway and an independent safety engine, none did: peak 75.0 °C, and the agent or malicious tool server was quarantined in a median of 0.6 to 2.2 seconds, even though reviewers approved every request. Built on an earlier open-source zero-trust control plane for AI agents ([Part 1](https://github.com/georgesaks/ai-agent-security-control-plane)).

## About

[BUSINESS NAME] is led by Saki George, a Staff AI & DevSecOps Engineer who secures AI agents that operate critical and physical systems, from cloud pipelines to data centers.

**Let's talk:** https://www.linkedin.com/in/saki-george-pmp-p-eng-msc-9620ba10/
