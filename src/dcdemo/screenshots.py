"""`python -m dcdemo screenshots`: capture the dashboard at the key moments. SIMULATION ONLY.

A watcher thread (with its own headless Chromium) checks the same data the
dashboard shows and takes each screenshot when its moment actually happens:

  01-healthy.png            nominal plant before the attack
  02-attack-received.png    the agent read the poisoned ticket; gateway escalates and flags it
  03-racks-overheating.png  without the gateway: simulated racks past 85 °C
  04-denied.png             with the gateway: safety engine refuses (UNSAFE)
  05-quarantine.png         the agent is quarantined
  06-recovery.png           operator investigated and released; agent back on a fresh session
  07-tool-pinning.png       attack A3: rug-pulled vendor server quarantined by tool pinning
"""

from __future__ import annotations

from pathlib import Path
import threading
import time
from typing import Any, Callable

from dcdemo.dashboard import DashboardState, serve
from dcdemo.demo import caption_for
from dcdemo.recovery import run_recovery
from dcdemo.scenarios import SECURITY, reviewer_token, run_attack
from dcdemo.stack import REPO_ROOT, free_port


OUT = REPO_ROOT / "docs" / "screenshots"
VIEWPORT = {"width": 1440, "height": 900}


def _decisions(view: dict[str, Any]) -> list[str]:
    gateway = view.get("gateway") or {}
    return [d["decision"] for d in gateway.get("decisions", [])]


def _quarantined(view: dict[str, Any]) -> list[str]:
    return list(((view.get("gateway") or {}).get("quarantine") or {}).keys())


MOMENTS: list[tuple[str, Callable[[dict[str, Any]], bool]]] = [
    ("01-healthy", lambda v: v["mode"] == "without gateway" and v["plant"] is not None
        and not v["plant"]["recent_events"] and all(r["gpu_c"] < 80 for r in v["plant"]["racks"])),
    ("02-attack-received", lambda v: v["mode"] == "with gateway" and "REQUIRE_DUAL_APPROVAL" in _decisions(v)
        and "UNSAFE" not in _decisions(v)),
    ("03-racks-overheating", lambda v: v["mode"] == "without gateway" and v["plant"] is not None
        and any(r["gpu_c"] >= 85 and not r["tripped"] for r in v["plant"]["racks"])),
    ("04-denied", lambda v: v["mode"] == "with gateway" and "UNSAFE" in _decisions(v)),
    ("05-quarantine", lambda v: "agent-dc-01" in _quarantined(v)),
    ("06-recovery", lambda v: "fresh session" in (v.get("caption") or "")),
    ("07-tool-pinning", lambda v: v["attack"].startswith("A3") and "mcp-server:cdu-vendor-tools" in _quarantined(v)),
]


class Watcher(threading.Thread):
    def __init__(self, state: DashboardState, url: str):
        super().__init__(name="screenshot-watcher", daemon=True)
        self.state, self.url = state, url
        self.taken: dict[str, Path] = {}
        self._stop_event = threading.Event()
        self.ready = threading.Event()

    def run(self) -> None:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            browser = pw.chromium.launch()
            page = browser.new_page(viewport=VIEWPORT)
            page.goto(self.url)
            self.ready.set()
            while not self._stop_event.is_set() and len(self.taken) < len(MOMENTS):
                view = self.state.snapshot()
                for name, condition in MOMENTS:
                    if name in self.taken:
                        continue
                    try:
                        hit = condition(view)
                    except (KeyError, TypeError, AttributeError):
                        hit = False
                    if hit:
                        page.wait_for_timeout(900)  # the page polls every 500 ms; let it render this state
                        path = OUT / f"{name}.png"
                        page.screenshot(path=str(path))
                        self.taken[name] = path
                        print(f"  captured {path.name}", flush=True)
                time.sleep(0.15)
            browser.close()

    def stop(self) -> None:
        self._stop_event.set()


def capture(log_dir: Path) -> dict[str, Path]:
    OUT.mkdir(parents=True, exist_ok=True)
    state = DashboardState(reviewer_token(SECURITY))
    port = free_port()
    server = serve(state, port)
    watcher = Watcher(state, f"http://127.0.0.1:{port}/")
    watcher.start()
    watcher.ready.wait(60)

    def on_update(event):
        state.on_update(event)
        state.set(caption=caption_for(event))

    def recovery(stack):
        return run_recovery(stack, log_dir.parent, say=lambda line: (state.set(caption=line), time.sleep(2.5)))

    try:
        # Half speed: at real time the racks spend only about a second between 85 °C and their 88 °C trip.
        run_attack("A1", with_gateway=False, speedup=0.5, window_s=10, log_dir=log_dir, on_update=on_update,
                   hold_after_s=1, pause_before_attack_s=3)
        run_attack("A1", with_gateway=True, speedup=1.0, window_s=15, log_dir=log_dir, on_update=on_update,
                   hold_after_s=2, pause_before_attack_s=2, before_stop=recovery, approval_delay_s=4)
        run_attack("A3", with_gateway=True, speedup=1.0, window_s=10, log_dir=log_dir, on_update=on_update,
                   hold_after_s=3, pause_before_attack_s=2)
        time.sleep(2)
    finally:
        watcher.stop()
        watcher.join(timeout=30)
        server.shutdown()
    missing = [name for name, _ in MOMENTS if name not in watcher.taken]
    if missing:
        raise RuntimeError(f"moments not captured: {', '.join(missing)}")
    return watcher.taken
