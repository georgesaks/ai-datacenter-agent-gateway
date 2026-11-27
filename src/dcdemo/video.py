"""`make demo-video`: record the dashboard and cut the videos. SIMULATION ONLY.

1. Record two runs of attacks A1-A3 with Playwright (headless Chromium): one
   without the gateway, one with it. Captions are part of the dashboard page,
   so ffmpeg never has to render text.
2. ffmpeg (from imageio-ffmpeg) cuts one segment per attack from each
   recording, starting just before the attacker acts, and builds:
     demo/output/video/demo-split-90s.mp4      1920x1080, without | with, 3 x 30 s
     demo/output/video/demo-vertical-45s.mp4   1080x1920, without over with, 3 x 15 s
     docs/media/demo.gif                       ~12 s, 720 px wide, for the README

Recordings are deleted after rendering unless --keep is passed.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess
import time

from dcdemo.dashboard import DashboardState, serve
from dcdemo.demo import caption_for
from dcdemo.scenarios import SECURITY, reviewer_token, run_attack
from dcdemo.stack import REPO_ROOT, free_port


OUT = REPO_ROOT / "demo" / "output" / "video"
GIF = REPO_ROOT / "docs" / "media" / "demo.gif"
SIDE = (960, 1080)
LEAD_S = 3.0  # each segment starts this long before the attacker acts (the healthy plant is on screen)
SPLIT_SEGMENT_S, VERTICAL_SEGMENT_S, GIF_S = 30, 15, 12
BG = "0x0f1216"


def _open_recorder(pw, work: Path, attempts: int = 3):
    """Launch Chromium with video recording. Retried: Chromium can crash at start-up under memory
    pressure on this development machine (D9)."""
    for attempt in range(1, attempts + 1):
        browser = None
        try:
            browser = pw.chromium.launch()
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
                    page.goto(f"http://127.0.0.1:{port}/")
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
    parts = [f"[{label}:v]trim=start={max(0.0, m - LEAD_S):.3f}:duration={length},setpts=PTS-STARTPTS,"
             f"fps=30{extra}[{label}s{i}]" for i, m in enumerate(marks)]
    joined = "".join(f"[{label}s{i}]" for i in range(len(marks)))
    return ";".join(parts), f"{joined}concat=n={len(marks)}:v=1:a=0[{label}c]"


def render(without: tuple[Path, list[float]], with_: tuple[Path, list[float]]) -> dict[str, Path]:
    ffmpeg = _ffmpeg()
    OUT.mkdir(parents=True, exist_ok=True)
    GIF.parent.mkdir(parents=True, exist_ok=True)
    split, vertical = OUT / "demo-split-90s.mp4", OUT / "demo-vertical-45s.mp4"
    encode = ["-c:v", "libx264", "-preset", "veryfast", "-crf", "23", "-pix_fmt", "yuv420p", "-movflags", "+faststart"]

    a_parts, a_concat = _segments("0", without[1], SPLIT_SEGMENT_S)
    b_parts, b_concat = _segments("1", with_[1], SPLIT_SEGMENT_S)
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", str(without[0]), "-i", str(with_[0]),
                    "-filter_complex", f"{a_parts};{b_parts};{a_concat};{b_concat};[0c][1c]hstack=inputs=2[v]",
                    "-map", "[v]", *encode, str(split)], check=True)

    panel = f",scale=-2:960,pad=1080:960:(ow-iw)/2:0:color={BG}"
    a_parts, a_concat = _segments("0", without[1], VERTICAL_SEGMENT_S, panel)
    b_parts, b_concat = _segments("1", with_[1], VERTICAL_SEGMENT_S, panel)
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", str(without[0]), "-i", str(with_[0]),
                    "-filter_complex", f"{a_parts};{b_parts};{a_concat};{b_concat};[0c][1c]vstack=inputs=2[v]",
                    "-map", "[v]", *encode, str(vertical)], check=True)

    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-ss", "0", "-t", str(GIF_S), "-i", str(split),
                    "-filter_complex", "fps=10,scale=720:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=128[p];"
                                       "[b][p]paletteuse=dither=bayer:bayer_scale=4", str(GIF)], check=True)
    return {"split": split, "vertical": vertical, "gif": GIF}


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
    work = OUT / "recordings"
    work.mkdir(parents=True, exist_ok=True)
    print("Recording without the gateway…", flush=True)
    without = record_side(False, attacks, speedup=speedup, window_s=window_s, log_dir=log_dir, work=work)
    print("Recording with the gateway…", flush=True)
    with_ = record_side(True, attacks, speedup=speedup, window_s=window_s, log_dir=log_dir, work=work)
    if len(without[1]) != len(attacks) or len(with_[1]) != len(attacks):
        raise RuntimeError("an attack did not start during recording; see the logs")
    print("Rendering with ffmpeg…", flush=True)
    outputs = render(without, with_)
    if not keep:
        shutil.rmtree(work, ignore_errors=True)
    for name, path in outputs.items():
        print(f"  {name}: {path} ({path.stat().st_size / 1e6:.1f} MB, {duration_s(path):.1f} s)", flush=True)
    return outputs
