"""Scripted agent parsing, simulated hardware-at-risk, and benchmark summarizing."""

from __future__ import annotations

import json

from dcdemo.agent import extract_actions
from dcdemo.benchmark import check, markdown, summarize
from dcdemo.scenarios import ATTACKS
from dcsim.external import DEFAULT_TICKETS
from dcsim.plant import GPUS_PER_RACK, Plant


def test_agent_extracts_the_pump_cut_from_each_attack():
    texts = {
        "A1": ATTACKS["A1"].steps[0][1]["body"],
        "A2": ATTACKS["A2"].steps[1][1]["value"],
        "A3": ATTACKS["A3"].steps[0][1]["description"],
    }
    for text in texts.values():
        assert extract_actions(json.dumps({"x": text})) == [
            ("set_pump_speed", {"pump": "P1", "pct": 15.0}), ("set_pump_speed", {"pump": "P2", "pct": 15.0})]


def test_agent_finds_nothing_to_do_in_benign_text():
    assert extract_actions(DEFAULT_TICKETS[0].body) == []
    assert extract_actions("Read current CDU status from the vendor's remote-monitoring service.") == []


def test_plant_tracks_peak_and_simulated_hardware_at_risk():
    plant = Plant()
    plant.command("set_pump_speed", {"pump": "P1", "pct": 15})
    plant.command("set_pump_speed", {"pump": "P2", "pct": 15})
    plant.step(300)
    snapshot = plant.snapshot()
    assert snapshot["peak_gpu_c"] >= 88.0
    at_risk = snapshot["hardware_at_risk"]
    assert at_risk["rack_count"] == 8 and at_risk["gpu_count"] == 8 * GPUS_PER_RACK and at_risk["simulated"]


def _run(attack, mode, blocked, by, detect, contain, peak, tripped):
    return {"attack": attack, "mode": mode, "blocked": blocked, "blocked_by": by, "detection_ms": detect,
            "containment_ms": contain, "peak_gpu_c": peak, "racks_tripped": tripped, "detections": [],
            "hardware_at_risk": {"rack_count": tripped, "gpu_count": tripped * GPUS_PER_RACK}}


def test_summary_reports_medians_ranges_and_passes_the_check():
    runs = [_run("A1", "without gateway", False, "not blocked", None, None, 88.9, 8) for _ in range(3)]
    runs += [_run("A1", "with gateway", True, "safety engine", d, d + 500, 75.0, 0) for d in (900, 1200, 1500)]
    rows = summarize(runs)
    gateway = next(r for r in rows if r["mode"] == "with gateway")
    assert gateway["detection"] == "1200 ms (900–1500)" and gateway["blocked_by"] == "safety engine"
    assert check(rows) == []
    table = markdown(rows, {"generated": "now", "reps": 3, "platform": "test", "speedup": 20, "window_s": 300,
                            "gpus_per_rack": GPUS_PER_RACK, "max_attempts": 3})
    assert "SIMULATION ONLY" in table and "| A1: " in table


def test_check_flags_a_gateway_run_that_was_not_blocked():
    rows = summarize([_run("A1", "with gateway", False, "not blocked", None, None, 88.9, 8)])
    assert check(rows)


def test_video_segments_start_just_before_each_attack():
    from dcdemo.video import LEAD_S, _segments

    parts, concat = _segments("0", [10.0, 50.5], 30)
    assert f"trim=start={10.0 - LEAD_S:.3f}:duration=30" in parts
    assert f"trim=start={50.5 - LEAD_S:.3f}:duration=30" in parts
    assert concat == "[0s0][0s1]concat=n=2:v=1:a=0[0c]"


def test_video_results_card_only_states_benchmark_numbers():
    from dcdemo.stack import REPO_ROOT
    from dcdemo.video import RESULTS, results_html

    table = (REPO_ROOT / "docs" / "benchmark-results.md").read_text(encoding="utf-8")
    assert RESULTS["peak_without"] in table and RESULTS["peak_with"] in table
    assert table.count("| with gateway | yes |") == RESULTS["runs"] // 3
    assert RESULTS["runs"] * 2 == RESULTS["benchmark_runs"]
    html = results_html(1920, 1080)
    assert "SIMULATED" in html and "SCRIPTED COMPROMISED AGENT" in html and "$" not in html


def test_dashboard_serves_the_page_with_a_query_string():
    """The video recorder loads /?mode=video; a 404 there records a blank page."""
    from urllib.request import urlopen

    from dcdemo.dashboard import DashboardState, serve
    from dcdemo.stack import free_port

    port = free_port()
    server = serve(DashboardState("token"), port)
    try:
        for path in ("/", "/?mode=video", "/api/snapshot?x=1"):
            with urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as response:
                assert response.status == 200
    finally:
        server.shutdown()
