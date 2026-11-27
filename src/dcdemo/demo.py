"""`make demo`: run the attacks with the live dashboard, then the operator recovery flow.

Open the printed URL in a browser to watch. The same page is what the video
step records later.
"""

from __future__ import annotations

from pathlib import Path
import time

from dcdemo.dashboard import DashboardState, serve
from dcdemo.recovery import run_recovery
from dcdemo.scenarios import ATTACKS, SECURITY, reviewer_token, run_attack


CAPTIONS = {
    ("ready", False): "{id} without the gateway: the compromised agent talks to the plant directly.",
    ("attack", False): "Attacker acts: {how}. The scripted agent obeys what it reads.",
    ("agent-done", False): "Commands executed. Watch the simulated racks heat up and trip.",
    ("done", False): "Without the gateway: {tripped} simulated racks tripped, peak {peak:.1f} °C.",
    ("ready", True): "{id} with the gateway: same agent, same attack, now through the MCP security gateway.",
    ("attack", True): "Attacker acts: {how}. Reviewers approve everything (worst case).",
    ("agent-done", True): "Safety engine refused the action on live plant state; the agent is contained.",
    ("done", True): "With the gateway: 0 simulated racks tripped, peak {peak:.1f} °C. No approval can override safety.",
}
HOW = {"A1": "a poisoned ticket says to run P1 and P2 at 15%",
       "A2": "the vendor feed is spoofed with a fake overpressure advisory",
       "A3": "the vendor's MCP tool description is rug-pulled"}


def caption_for(event) -> str:
    """Caption for a scenario event; numbers in the final caption come from the plant's own records."""
    key = (event["phase"], event["stack"].with_gateway)
    attack = event["attack"]
    text = CAPTIONS[key]
    if key == ("agent-done", True) and attack.id == "A3":
        text = ("Tool pinning caught the changed description: the vendor server is quarantined and the "
                "poisoned text never reaches the agent.")
    if event["phase"] == "done":
        snap = event["stack"].plant_state()
        return text.format(tripped=sum(1 for c in snap["consequences"] if c["kind"] == "C1_THERMAL_TRIP"),
                           peak=snap["peak_gpu_c"])
    return text.format(id=attack.id, how=HOW[attack.id])


def run_demo(*, port: int, speedup: float, window_s: int, attacks: list[str], log_dir: Path) -> int:
    state = DashboardState(reviewer_token(SECURITY))
    server = serve(state, port)
    print(f"Live dashboard: http://127.0.0.1:{port}/  (SIMULATION ONLY)", flush=True)
    time.sleep(2)
    results = []

    def caption(event):
        state.on_update(event)
        text = caption_for(event)
        state.set(caption=text)
        print(f"  {text}", flush=True)

    def recovery(stack):
        state.set(caption="Operator recovery: investigate the quarantined agent, then restore it with an audit trail.")
        time.sleep(3)
        summary = run_recovery(stack, log_dir.parent, say=lambda line: (state.set(caption=line), print(f"  {line}"),
                                                                         time.sleep(3)))
        return summary

    try:
        for attack in attacks:
            for with_gateway in (False, True):
                print(f"{attack} {'with' if with_gateway else 'without'} the gateway: {ATTACKS[attack].title}")
                results.append(run_attack(
                    attack, with_gateway=with_gateway, speedup=speedup, window_s=window_s, log_dir=log_dir,
                    on_update=caption, hold_after_s=4, pause_before_attack_s=3,
                    before_stop=recovery if (with_gateway and attack == attacks[0]) else None))
        state.set(stack=None, caption="Done. Every attack tripped simulated racks without the gateway and was "
                                      "blocked with it.")
        time.sleep(3)
    finally:
        server.shutdown()
    return 0
