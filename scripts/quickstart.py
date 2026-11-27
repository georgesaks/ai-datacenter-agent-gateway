"""One-command quickstart: install, fetch the pinned OPA CLI, and run the demo. SIMULATION ONLY.

Usage (from the repository root): python scripts/quickstart.py
Then open http://127.0.0.1:8090/ to watch the dashboard.
"""

from __future__ import annotations

from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def run(*args: str) -> None:
    print(f"\n$ {' '.join(args)}", flush=True)
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> int:
    if sys.version_info < (3, 12):
        print("Python 3.12 or newer is required.", file=sys.stderr)
        return 1
    if not (ROOT / "vendor" / "ai-agent-security-control-plane" / "policy" / "opa_engine.py").exists():
        run("git", "submodule", "update", "--init")
    run(sys.executable, "-m", "pip", "install", "--quiet", "-e", ".[dev]")
    run(sys.executable, "scripts/install_opa.py")
    print("\nStarting the demo. Open http://127.0.0.1:8090/ to watch (Ctrl+C to stop).", flush=True)
    run(sys.executable, "-m", "dcdemo", "demo")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as exc:
        print(f"\nStep failed: {' '.join(exc.cmd)}", file=sys.stderr)
        sys.exit(exc.returncode)
