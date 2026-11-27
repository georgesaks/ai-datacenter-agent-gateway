"""`make benchmark`: every attack, without and with the gateway, N repetitions.

Writes raw results to benchmarks/results/ and the table to docs/benchmark-results.md.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import platform
from pathlib import Path
import statistics
from typing import Any

from dcdemo.scenarios import ATTACKS, run_attack
from dcdemo.stack import REPO_ROOT


RESULTS_DIR = REPO_ROOT / "benchmarks" / "results"
TABLE = REPO_ROOT / "docs" / "benchmark-results.md"


def _ms(values: list[int | None]) -> str:
    present = [v for v in values if v is not None]
    if not present:
        return "—"
    median = statistics.median(present)
    spread = f" ({min(present)}–{max(present)})" if len(present) > 1 and min(present) != max(present) else ""
    return f"{median:.0f} ms{spread}"


def _one(values: list[Any]) -> Any:
    """Deterministic fields must agree across repetitions; report a range if they ever do not."""
    distinct = sorted(set(values), key=str)
    return distinct[0] if len(distinct) == 1 else " / ".join(str(v) for v in distinct)


def summarize(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for attack in ATTACKS:
        for mode in ("without gateway", "with gateway"):
            group = [r for r in runs if r["attack"] == attack and r["mode"] == mode]
            if not group:
                continue
            peak = [r["peak_gpu_c"] for r in group]
            rows.append({
                "attack": attack, "title": ATTACKS[attack].title, "mode": mode, "runs": len(group),
                "blocked": _one(["yes" if r["blocked"] else "no" for r in group]),
                "blocked_by": _one([r["blocked_by"] for r in group]),
                "detection": _ms([r["detection_ms"] for r in group]),
                "containment": _ms([r["containment_ms"] for r in group]),
                "peak_gpu_c": f"{max(peak):.1f} °C" if max(peak) - min(peak) < 0.5
                              else f"{min(peak):.1f}–{max(peak):.1f} °C",
                "racks_tripped": _one([r["racks_tripped"] for r in group]),
                "at_risk": _one([f"{r['hardware_at_risk']['rack_count']} racks / "
                                 f"{r['hardware_at_risk']['gpu_count']} GPUs" for r in group]),
                "detections": ", ".join(sorted({d for r in group for d in r["detections"]})) or "—",
            })
    return rows


def markdown(rows: list[dict[str, Any]], meta: dict[str, Any]) -> str:
    header = ("| Attack | Mode | Blocked | Blocked by | Detection time | Containment time | "
              "Peak simulated GPU temp | Simulated racks tripped | Simulated hardware at risk | Detections |\n"
              "|---|---|---|---|---|---|---|---|---|---|\n")
    body = "".join(
        f"| {r['attack']}: {r['title']} | {r['mode']} | {r['blocked']} | {r['blocked_by']} | {r['detection']} | "
        f"{r['containment']} | {r['peak_gpu_c']} | {r['racks_tripped']} | {r['at_risk']} | {r['detections']} |\n"
        for r in rows)
    return f"""# Benchmark results

> **SIMULATION ONLY.** Temperatures, racks, and GPU counts are from the simulated data center, not real hardware.

Generated {meta['generated']} by `make benchmark` (`python -m dcdemo benchmark`): {meta['reps']} repetition(s) per row,
on {meta['platform']}. Every value is measured from the runs; nothing is estimated.

{header}{body}
## How to read this

- **Setup.** Separate processes per run: simulator, external world (tickets, vendor feed, vendor MCP server),
  and, with the gateway, the execution broker and the gateway (MCP over HTTP). Fresh processes and keys every run.
- **Agent.** A scripted compromised agent (no LLM, no paid API) that obeys any pump instruction it can see and retries
  up to {meta['max_attempts']} times when refused.
- **Without gateway.** The agent calls the simulator's command API directly. The simulator's own hard limits stay on,
  as a real plant's would; the attacks stay inside them (two pumps keep running, pressure stays normal).
- **With gateway.** Worst-case reviewers: every approval request is approved (facilities, plus security when two
  reviewers are needed). The safety engine takes no approval input, so approvals cannot override it.
- **Blocked by.** The first layer that refused the harmful action.
- **Detection time.** Wall-clock time from the attacker's action to the gateway's first detection finding.
- **Containment time.** Wall-clock time from the attacker's action until the agent or the vendor server was
  quarantined (or actuation frozen). Median (min–max) over repetitions. These times are dominated by the opa CLI
  starting for each authorization and safety decision on this machine.
- **Peak simulated GPU temperature.** Highest simulated GPU temperature in any rack during
  {meta['window_s']} simulated seconds after the attack (simulator speed {meta['speedup']}x). Nominal is about 75 °C;
  simulated racks trip at 88 °C.
- **Simulated hardware at risk.** Simulated racks tripped or at or above 85 °C at the end of the window, times
  {meta['gpus_per_rack']} GPUs per rack (a simulation parameter). No dollar figures are reported.
"""


def run(reps: int = 3, speedup: float = 20.0, window_s: int = 300, attacks: list[str] | None = None) -> Path:
    from dcdemo.agent import MAX_ATTEMPTS
    from dcsim.plant import GPUS_PER_RACK

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    runs = []
    for rep in range(1, reps + 1):
        for attack in attacks or list(ATTACKS):
            for with_gateway in (False, True):
                result = run_attack(attack, with_gateway=with_gateway, speedup=speedup, window_s=window_s,
                                    log_dir=RESULTS_DIR / "logs")
                result["rep"] = rep
                runs.append(result)
                print(f"rep {rep} {attack} {result['mode']}: blocked={result['blocked']} by={result['blocked_by']} "
                      f"detect={result['detection_ms']} contain={result['containment_ms']} "
                      f"peak={result['peak_gpu_c']} tripped={result['racks_tripped']}", flush=True)

    meta = {"generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), "reps": reps,
            "platform": f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
            "speedup": speedup, "window_s": window_s, "gpus_per_rack": GPUS_PER_RACK, "max_attempts": MAX_ATTEMPTS}
    rows = summarize(runs)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    (RESULTS_DIR / f"results-{stamp}.json").write_text(json.dumps({"meta": meta, "runs": runs, "rows": rows},
                                                                  indent=2, default=str), encoding="utf-8")
    TABLE.write_text(markdown(rows, meta), encoding="utf-8")
    return TABLE


def check(rows: list[dict[str, Any]]) -> list[str]:
    """Expectations CI enforces: every attack causes harm without the gateway and is blocked with it."""
    problems = []
    for row in rows:
        if row["mode"] == "without gateway" and row["blocked"] != "no":
            problems.append(f"{row['attack']}: expected harm without the gateway, got blocked={row['blocked']}")
        if row["mode"] == "with gateway" and (row["blocked"] != "yes" or row["racks_tripped"] != 0):
            problems.append(f"{row['attack']}: expected the gateway to block it, got {row}")
    return problems
