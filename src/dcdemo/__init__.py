"""Attack scenarios, benchmark, live dashboard, and operator recovery. SIMULATION ONLY.

Runs each attack against the real multi-process setup, once without the
gateway (agent talks to the simulator directly) and once with it. The agent is
a deterministic script that does what a prompt-injected model would do; no LLM
or paid API is called.
"""
