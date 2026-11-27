"""Run the external world (tickets, vendor feed, vendor MCP server). SIMULATION ONLY."""

from __future__ import annotations

import argparse
import os

import uvicorn

from dcworld.server import build_app


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m dcworld")
    parser.add_argument("--host", default=os.environ.get("DCWORLD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DCWORLD_PORT", "9400")))
    parser.add_argument("--telemetry-url", default=os.environ.get("DCWORLD_TELEMETRY_URL", "http://127.0.0.1:9001"),
                        help="the simulator's read-only telemetry port")
    args = parser.parse_args()
    print(f"dcworld: external world on http://{args.host}:{args.port} (SIMULATION ONLY)", flush=True)
    uvicorn.run(build_app(args.telemetry_url), host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
