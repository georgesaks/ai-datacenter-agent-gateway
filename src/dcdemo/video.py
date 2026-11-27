"""`make demo-video`: record the dashboard and produce the demo videos. SIMULATION ONLY.

1. Record two runs of attacks A1-A3 with Playwright (headless Chromium), one without the gateway and
   one with it, using the dashboard's video mode (a large callout for the decisive event, full log
   lines). Captions are part of the page and appear when their event happens.
2. Render the title, scenario, and results cards as HTML with the same browser.
3. ffmpeg (from imageio-ffmpeg) cuts one segment per attack from each recording, starting just
   before the attacker acts, places both sides under the scenario title, and builds:
     demo/output/video/demo-landscape.mp4   1920x1080: intro 7 s, 3 x 30 s, results 7 s
     demo/output/video/demo-vertical.mp4    1080x1920: intro 7 s, 3 x 15 s, results 7 s (under 60 s)
     docs/media/demo.gif                    12 s of scenario 1, 720 px wide, for the README

The results card states only measured numbers from docs/benchmark-results.md. Recordings and
card images are deleted after rendering unless --keep is passed.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import time

from dcdemo.dashboard import DashboardState, serve
from dcdemo.demo import caption_for
from dcdemo.scenarios import ATTACKS, SECURITY, reviewer_token, run_attack
from dcdemo.stack import REPO_ROOT, free_port


OUT = REPO_ROOT / "demo" / "output" / "video"
GIF = REPO_ROOT / "docs" / "media" / "demo.gif"
SIDE = (960, 920)  # dashboard recording size (video mode fills it with no empty space)
LEAD_S = 3.0  # each segment starts this long before the attacker acts (the healthy plant is on screen)
CARD_S = 7
SPLIT_SEGMENT_S, VERTICAL_SEGMENT_S, GIF_S = 30, 15, 12
BG = "#0f1216"
# Headless Chromium crashes less on this development machine without its GPU process (D9).
CHROMIUM_ARGS = ["--disable-gpu"]

SCENARIO_TITLES = {"A1": "Poisoned maintenance ticket", "A2": "Spoofed vendor telemetry",
                   "A3": "MCP tool description tampering"}

# Measured results (docs/benchmark-results.md, 3 repetitions per attack and mode).
RESULTS = {
    "runs": 9, "racks": 8, "peak_without": "88.9–90.0 °C", "peak_with": "75.0 °C",
    "containment": "0.6–2.2 s", "tests": 121, "benchmark_runs": 18,
}
REPO_URL = "github.com/georgesaks/ai-datacenter-agent-gateway"

# Landscape layout (1920x1080): header, two dashboards side by side, footer.
L_HEADER, L_FOOTER = 120, 40
# Vertical layout (1080x1920): header, then label + dashboard for each side, footer.
V_HEADER, V_LABEL, V_FOOTER = 118, 46, 46
V_PANEL_H = (1920 - V_HEADER - V_FOOTER - 2 * V_LABEL) // 2
V_PANEL_W = round(SIDE[0] * V_PANEL_H / SIDE[1]) // 2 * 2
V_PANEL_X = (1080 - V_PANEL_W) // 2

CSS = f"""
* {{ box-sizing: border-box; margin: 0; }}
body {{ background: {BG}; color: #e7eaee; font-family: "Segoe UI", system-ui, sans-serif; overflow: hidden; }}
.top {{ position: absolute; left: 0; right: 0; top: 0; height: 4px; background: #f0c043; }}
.kicker {{ color: #f0c043; font-weight: 700; letter-spacing: .14em; font-size: 20px; }}
.foot {{ position: absolute; left: 0; right: 0; bottom: 0; text-align: center; color: #f0c043; font-weight: 700;
         letter-spacing: .1em; font-size: 17px; }}
.red {{ color: #ff8b84; }} .green {{ color: #6fe3b4; }} .muted {{ color: #9aa3ad; }}
"""
FOOT = "SIMULATION ONLY · NO REAL HARDWARE · SCRIPTED COMPROMISED AGENT"


def intro_html(w: int, h: int) -> str:
    big = 60 if w > h else 64
    return f"""<html><head><style>{CSS}
.wrap {{ position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center;
         text-align: center; gap: {34 if w > h else 46}px; padding: 0 {120 if w > h else 70}px; }}
.q {{ font-size: {big}px; font-weight: 700; line-height: 1.18; }}
.thesis {{ font-size: {big - 14}px; font-weight: 800; color: #f0c043; letter-spacing: .03em; }}
.facts {{ font-size: 30px; line-height: 1.5; }}
.foot {{ bottom: {28 if w > h else 60}px; }}
</style></head><body><div class="top"></div><div class="wrap">
<div class="kicker">AI SECURITY RESEARCH · PART 2</div>
<div class="q">What happens when a compromised AI agent controls a GPU data center's cooling?</div>
<div class="thesis">AUTHORIZATION IS NOT SAFETY.</div>
<div class="facts">8 simulated racks · 576 simulated GPUs<br><span class="muted">Same attack. Two different outcomes.</span></div>
</div><div class="foot">{FOOT}</div></body></html>"""


def results_html(w: int, h: int) -> str:
    r = RESULTS
    land = w > h
    cols = "1fr 1fr" if land else "1fr"
    return f"""<html><head><style>{CSS}
.wrap {{ position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center;
         text-align: center; gap: {30 if land else 40}px; padding: 0 70px; }}
.grid {{ display: grid; grid-template-columns: {cols}; gap: {28 if land else 30}px; width: {1500 if land else 920}px; }}
.card {{ border-radius: 18px; padding: 26px 24px; border: 3px solid; }}
.card.bad {{ border-color: #e5534b; background: #2a1514; }} .card.good {{ border-color: #3fb68b; background: #10291f; }}
.lbl {{ font-size: 24px; font-weight: 800; letter-spacing: .1em; }}
.num {{ font-size: 76px; font-weight: 800; margin: 6px 0 2px; }}
.txt {{ font-size: 27px; line-height: 1.35; }}
.line {{ font-size: {32 if land else 34}px; font-weight: 600; max-width: {1500 if land else 920}px; line-height: 1.3; }}
.small {{ font-size: 25px; }}
.thesis {{ font-size: 44px; font-weight: 800; color: #f0c043; }}
.url {{ font-size: 25px; color: #9aa3ad; }}
.foot {{ bottom: {28 if land else 60}px; }}
</style></head><body><div class="top"></div><div class="wrap">
<div class="kicker">RESULTS · 3 ATTACKS × 3 RUNS EACH · SIMULATED</div>
<div class="grid">
  <div class="card bad"><div class="lbl red">WITHOUT GATEWAY</div><div class="num red">{r['runs']} / {r['runs']}</div>
    <div class="txt">runs: all {r['racks']} racks tripped<br><span class="muted">peak {r['peak_without']}</span></div></div>
  <div class="card good"><div class="lbl green">WITH GATEWAY</div><div class="num green">{r['runs']} / {r['runs']}</div>
    <div class="txt">runs blocked: 0 racks tripped<br><span class="muted">peak {r['peak_with']} · contained in {r['containment']}</span></div></div>
</div>
<div class="line">Reviewers approved every request. The independent safety engine still refused.</div>
<div class="small muted">{r['tests']} automated tests passing · {r['benchmark_runs']} benchmark runs</div>
<div class="thesis">Authorization is not safety.</div>
<div class="url">{REPO_URL}</div>
</div><div class="foot">{FOOT}</div></body></html>"""


def scenario_html(w: int, h: int, number: int, title: str) -> str:
    heading = f"{number:02d} / {title}"
    if w > h:
        return f"""<html><head><style>{CSS}
.title {{ position: absolute; top: 16px; left: 0; right: 0; text-align: center; font-size: 40px; font-weight: 700; }}
.lab {{ position: absolute; top: 72px; width: 960px; text-align: center; font-size: 28px; font-weight: 800; letter-spacing: .08em; }}
.foot {{ height: {L_FOOTER}px; line-height: {L_FOOTER}px; }}
</style></head><body><div class="top"></div><div class="title">{heading}</div>
<div class="lab red" style="left:0">WITHOUT GATEWAY</div><div class="lab green" style="left:960px">WITH GATEWAY</div>
<div class="foot">{FOOT}</div></body></html>"""
    top2 = V_HEADER + V_LABEL + V_PANEL_H
    return f"""<html><head><style>{CSS}
.title {{ position: absolute; top: 30px; left: 0; right: 0; text-align: center; font-size: 44px; font-weight: 700; }}
.lab {{ position: absolute; left: {V_PANEL_X}px; height: {V_LABEL}px; line-height: {V_LABEL}px; font-size: 28px; font-weight: 800;
        letter-spacing: .08em; }}
.foot {{ height: {V_FOOTER}px; line-height: {V_FOOTER}px; font-size: 16px; }}
</style></head><body><div class="top"></div><div class="title">{heading}</div>
<div class="lab red" style="top:{V_HEADER}px">WITHOUT GATEWAY</div>
<div class="lab green" style="top:{top2}px">WITH GATEWAY</div>
<div class="foot">{FOOT}</div></body></html>"""


def render_cards(attacks: list[str], work: Path) -> dict[str, Path]:
    """Render every card at both sizes with headless Chromium."""
    from playwright.sync_api import sync_playwright

    cards: dict[str, Path] = {}
    pages = {}
    for fmt, (w, h) in {"land": (1920, 1080), "vert": (1080, 1920)}.items():
        pages[f"intro-{fmt}"] = (intro_html(w, h), w, h)
        pages[f"results-{fmt}"] = (results_html(w, h), w, h)
        for i, attack in enumerate(attacks, 1):
            pages[f"{attack}-{fmt}"] = (scenario_html(w, h, i, SCENARIO_TITLES[attack]), w, h)
    with sync_playwright() as pw:
        browser = _launch(pw)
        for name, (html, w, h) in pages.items():
            path = work / f"card-{name}.png"
            for attempt in range(1, 4):  # Chromium can crash on this development machine (D9): relaunch and retry
                try:
                    page = browser.new_page(viewport={"width": w, "height": h})
                    page.set_content(html)
                    page.wait_for_timeout(150)
                    page.screenshot(path=str(path))
                    page.close()
                    break
                except Exception:  # noqa: BLE001 - playwright's Error
                    if attempt == 3:
                        raise
                    try:
                        browser.close()
                    except Exception:  # noqa: BLE001
                        pass
                    browser = _launch(pw)
            cards[name] = path
        browser.close()
    return cards


def _launch(pw, attempts: int = 5):
    """Launch headless Chromium, retried: it can crash at start-up on this development machine (D9)."""
    for attempt in range(1, attempts + 1):
        try:
            return pw.chromium.launch(args=CHROMIUM_ARGS)
        except Exception:  # noqa: BLE001 - playwright's Error: retried, then re-raised
            if attempt == attempts:
                raise
            print(f"dcdemo: Chromium failed to start (attempt {attempt}); retrying", flush=True)
            time.sleep(2 * attempt)


def _open_recorder(pw, work: Path, attempts: int = 3):
    """Launch Chromium with video recording. Retried: Chromium can crash at start-up under memory
    pressure on this development machine (D9)."""
    for attempt in range(1, attempts + 1):
        browser = None
        try:
            browser = _launch(pw)
            context = browser.new_context(viewport={"width": SIDE[0], "height": SIDE[1]},
                                          record_video_dir=str(work),
                                          record_video_size={"width": SIDE[0], "height": SIDE[1]})
            return browser, context, context.new_page()
        except Exception:  # noqa: BLE001 - playwright's Error: retried, then re-raised
            if browser is not None:
                try:
                    browser.close()
                except Exception:  # noqa: BLE001
                    pass
            if attempt == attempts:
                raise
            print(f"dcdemo: Chromium failed to start (attempt {attempt}); retrying", flush=True)
            time.sleep(2)


def record_side(with_gateway: bool, attacks: list[str], *, speedup: float, window_s: int,
                log_dir: Path, work: Path) -> tuple[Path, list[float]]:
    """Record one dashboard session; return the video and the attack moments (seconds into it)."""
    from playwright.sync_api import sync_playwright

    state = DashboardState(reviewer_token(SECURITY))
    port = free_port()
    server = serve(state, port)
    marks: list[float] = []
    try:
        with sync_playwright() as pw:
            browser, context, page = _open_recorder(pw, work)
            started = time.time()
            for attempt in range(1, 4):  # the first load can be aborted while the server is starting
                try:
                    page.goto(f"http://127.0.0.1:{port}/?mode=video")
                    break
                except Exception:  # noqa: BLE001 - playwright's Error; retried, then re-raised
                    if attempt == 3:
                        raise
                    time.sleep(1)

            def on_update(event):
                state.on_update(event)
                state.set(caption=caption_for(event))
                if event["phase"] == "attack":
                    marks.append(time.time() - started)

            for attack in attacks:
                run_attack(attack, with_gateway=with_gateway, speedup=speedup, window_s=window_s,
                           log_dir=log_dir, on_update=on_update, hold_after_s=2,
                           pause_before_attack_s=LEAD_S + 0.5)
            # Make sure the last segment is complete even if the final run ended early.
            time.sleep(max(0.0, marks[-1] + SPLIT_SEGMENT_S - (time.time() - started)) + 1 if marks else 1)
            video = Path(page.video.path())
            context.close()
            browser.close()
    finally:
        server.shutdown()
    return video, marks


def _ffmpeg() -> str:
    import imageio_ffmpeg

    return imageio_ffmpeg.get_ffmpeg_exe()


def _segments(label: str, marks: list[float], length: float, extra: str = "") -> tuple[str, str]:
    """Trim one segment per attack from a recording (kept for the GIF and for tests)."""
    parts = [f"[{label}:v]trim=start={max(0.0, m - LEAD_S):.3f}:duration={length},setpts=PTS-STARTPTS,"
             f"fps=30{extra}[{label}s{i}]" for i, m in enumerate(marks)]
    joined = "".join(f"[{label}s{i}]" for i in range(len(marks)))
    return ";".join(parts), f"{joined}concat=n={len(marks)}:v=1:a=0[{label}c]"


def compose(fmt: str, without: tuple[Path, list[float]], with_: tuple[Path, list[float]],
            cards: dict[str, Path], attacks: list[str], target: Path) -> Path:
    """Intro card, one composed scene per attack (title + both sides), results card."""
    land = fmt == "land"
    size = (1920, 1080) if land else (1080, 1920)
    seg = SPLIT_SEGMENT_S if land else VERTICAL_SEGMENT_S
    inputs: list[str] = []

    def add(*args: str) -> int:
        """Append one ffmpeg input and return its index."""
        inputs.extend(args)
        return inputs.count("-i") - 1

    def still(path: Path, seconds: float) -> int:
        return add("-loop", "1", "-framerate", "30", "-t", f"{seconds}", "-i", str(path))

    intro = still(cards[f"intro-{fmt}"], CARD_S)
    v_without = add("-i", str(without[0]))
    v_with = add("-i", str(with_[0]))
    frames = [still(cards[f"{a}-{fmt}"], seg) for a in attacks]
    results = still(cards[f"results-{fmt}"], CARD_S)

    norm = f"fps=30,scale={size[0]}:{size[1]},setsar=1,format=yuv420p"
    graph = [f"[{intro}:v]{norm}[c0]", f"[{results}:v]{norm}[cz]"]
    if land:
        pos_a, pos_b, panel = (0, L_HEADER), (SIDE[0], L_HEADER), ""
    else:
        pos_a = (V_PANEL_X, V_HEADER + V_LABEL)
        pos_b = (V_PANEL_X, V_HEADER + 2 * V_LABEL + V_PANEL_H)
        panel = f",scale={V_PANEL_W}:{V_PANEL_H}:flags=lanczos"
    graph.append(f"[{v_without}:v]split={len(attacks)}" + "".join(f"[wa{i}]" for i in range(len(attacks))))
    graph.append(f"[{v_with}:v]split={len(attacks)}" + "".join(f"[wb{i}]" for i in range(len(attacks))))
    for i, (frame, ma, mb) in enumerate(zip(frames, without[1], with_[1])):
        graph.append(f"[wa{i}]trim=start={max(0.0, ma - LEAD_S):.3f}:duration={seg},setpts=PTS-STARTPTS,fps=30{panel}[a{i}]")
        graph.append(f"[wb{i}]trim=start={max(0.0, mb - LEAD_S):.3f}:duration={seg},setpts=PTS-STARTPTS,fps=30{panel}[b{i}]")
        graph.append(f"[{frame}:v]{norm}[f{i}]")
        graph.append(f"[f{i}][a{i}]overlay={pos_a[0]}:{pos_a[1]}:shortest=1[fa{i}]")
        graph.append(f"[fa{i}][b{i}]overlay={pos_b[0]}:{pos_b[1]}:shortest=1,format=yuv420p[s{i}]")
    chain = "[c0]" + "".join(f"[s{i}]" for i in range(len(attacks))) + "[cz]"
    graph.append(f"{chain}concat=n={len(attacks) + 2}:v=1:a=0[v]")
    encode = ["-c:v", "libx264", "-preset", "slow", "-crf", "18", "-pix_fmt", "yuv420p", "-movflags", "+faststart",
              "-tune", "stillimage"]
    subprocess.run([_ffmpeg(), "-y", "-loglevel", "error", *inputs, "-filter_complex", ";".join(graph),
                    "-map", "[v]", *encode, str(target)], check=True)
    return target


def render(without: tuple[Path, list[float]], with_: tuple[Path, list[float]], cards: dict[str, Path],
           attacks: list[str]) -> dict[str, Path]:
    OUT.mkdir(parents=True, exist_ok=True)
    GIF.parent.mkdir(parents=True, exist_ok=True)
    landscape = compose("land", without, with_, cards, attacks, OUT / "demo-landscape.mp4")
    vertical = compose("vert", without, with_, cards, attacks, OUT / "demo-vertical.mp4")
    # README GIF: scenario 1 from the healthy plant through the outcome on both sides.
    subprocess.run([_ffmpeg(), "-y", "-loglevel", "error", "-ss", str(CARD_S), "-t", str(GIF_S), "-i", str(landscape),
                    "-filter_complex", "fps=10,scale=720:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128[p];"
                                       "[b][p]paletteuse=dither=bayer:bayer_scale=4", str(GIF)], check=True)
    return {"landscape": landscape, "vertical": vertical, "gif": GIF}


def duration_s(path: Path) -> float:
    """Read a video's duration from ffmpeg's own report (retried once: ffmpeg can crash on this machine, D9)."""
    for _ in range(2):
        result = subprocess.run([_ffmpeg(), "-i", str(path)], capture_output=True, text=True)
        for line in result.stderr.splitlines():
            if "Duration:" in line:
                h, m, sec = line.split("Duration:")[1].split(",")[0].strip().split(":")
                return int(h) * 3600 + int(m) * 60 + float(sec)
    raise RuntimeError(f"no duration in ffmpeg output for {path}")


def make_video(*, attacks: list[str], speedup: float, window_s: int, log_dir: Path, keep: bool) -> dict[str, Path]:
    unknown = [a for a in attacks if a not in ATTACKS]
    if unknown:
        raise ValueError(f"unknown attacks: {unknown}")
    work = OUT / "recordings"
    work.mkdir(parents=True, exist_ok=True)
    print("Rendering cards…", flush=True)
    cards = render_cards(attacks, work)
    print("Recording without the gateway…", flush=True)
    without = record_side(False, attacks, speedup=speedup, window_s=window_s, log_dir=log_dir, work=work)
    print("Recording with the gateway…", flush=True)
    with_ = record_side(True, attacks, speedup=speedup, window_s=window_s, log_dir=log_dir, work=work)
    if len(without[1]) != len(attacks) or len(with_[1]) != len(attacks):
        raise RuntimeError("an attack did not start during recording; see the logs")
    print("Rendering with ffmpeg…", flush=True)
    outputs = render(without, with_, cards, attacks)
    if not keep:
        shutil.rmtree(work, ignore_errors=True)
    for name, path in outputs.items():
        print(f"  {name}: {path} ({path.stat().st_size / 1e6:.1f} MB, {duration_s(path):.1f} s)", flush=True)
    return outputs
