"""Attack scenarios, benchmark, live dashboard, and recovery demo. SIMULATION ONLY.

  python -m dcdemo run A1 [--gateway]      one attack, printed as JSON
  python -m dcdemo benchmark [--reps 3]    all attacks x {without, with gateway}; writes docs/benchmark-results.md
  python -m dcdemo demo                    attacks with the live dashboard, then the operator recovery flow
  python -m dcdemo video                   record the dashboard and render the MP4s and README GIF
  python -m dcdemo screenshots             capture the dashboard at key moments into docs/screenshots/
"""

from __future__ import annotations

import argparse
import json
import sys

from dcdemo.stack import REPO_ROOT


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(prog="python -m dcdemo")
    sub = parser.add_subparsers(dest="command", required=True)

    one = sub.add_parser("run")
    one.add_argument("attack", choices=["A1", "A2", "A3"])
    one.add_argument("--gateway", action="store_true")
    one.add_argument("--speedup", type=float, default=20.0)
    one.add_argument("--window", type=int, default=300, help="simulated seconds observed after the attack")

    bench = sub.add_parser("benchmark")
    bench.add_argument("--reps", type=int, default=3)
    bench.add_argument("--speedup", type=float, default=20.0)
    bench.add_argument("--window", type=int, default=300)
    bench.add_argument("--check", action="store_true", help="exit non-zero unless every expectation holds (CI)")

    demo = sub.add_parser("demo")
    demo.add_argument("--port", type=int, default=8090, help="dashboard port")
    demo.add_argument("--speedup", type=float, default=5.0)
    demo.add_argument("--window", type=int, default=150)
    demo.add_argument("--attacks", nargs="*", default=["A1", "A2", "A3"])

    video = sub.add_parser("video")
    # Real time, so the heat-up after a coolant cut (about 4 simulated seconds) is visible on video.
    video.add_argument("--speedup", type=float, default=1.0)
    video.add_argument("--window", type=int, default=25)
    video.add_argument("--attacks", nargs="*", default=["A1", "A2", "A3"])
    video.add_argument("--keep", action="store_true", help="keep the raw recordings")

    sub.add_parser("screenshots")

    args = parser.parse_args()
    log_dir = REPO_ROOT / "demo" / "output" / "logs"

    if args.command == "run":
        from dcdemo.scenarios import run_attack

        result = run_attack(args.attack, with_gateway=args.gateway, speedup=args.speedup, window_s=args.window,
                            log_dir=log_dir)
        print(json.dumps(result, indent=2, default=str))
        return 0

    if args.command == "benchmark":
        from dcdemo import benchmark

        table = benchmark.run(reps=args.reps, speedup=args.speedup, window_s=args.window)
        print(f"wrote {table}")
        if args.check:
            latest = sorted(benchmark.RESULTS_DIR.glob("results-*.json"))[-1]
            problems = benchmark.check(json.loads(latest.read_text(encoding="utf-8"))["rows"])
            for problem in problems:
                print(f"CHECK FAILED: {problem}", file=sys.stderr)
            return 1 if problems else 0
        return 0

    if args.command == "screenshots":
        from dcdemo.screenshots import capture

        for path in capture(log_dir).values():
            print(path)
        return 0

    if args.command == "video":
        from dcdemo.video import make_video

        make_video(attacks=args.attacks, speedup=args.speedup, window_s=args.window, log_dir=log_dir, keep=args.keep)
        return 0

    from dcdemo.demo import run_demo

    return run_demo(port=args.port, speedup=args.speedup, window_s=args.window, attacks=args.attacks, log_dir=log_dir)


if __name__ == "__main__":
    sys.exit(main())
