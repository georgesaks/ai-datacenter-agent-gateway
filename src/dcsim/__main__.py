"""Run the simulated data center as a local HTTP service. SIMULATION ONLY."""

import argparse
import os

from dcsim.runner import serve


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m dcsim")
    parser.add_argument("--host", default=os.environ.get("DCSIM_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DCSIM_PORT", "9000")))
    parser.add_argument("--speedup", type=float, default=1.0, help="simulated seconds per wall-clock second")
    parser.add_argument("--enable-faults", action="store_true", help="expose POST /faults for scenarios")
    parser.add_argument("--telemetry-port", type=int, default=None,
                        help="also serve a read-only GET /state for the vendor feed")
    args = parser.parse_args()
    serve(args.host, args.port, speedup=args.speedup, enable_faults=args.enable_faults,
          telemetry_port=args.telemetry_port, command_token=os.environ.get("DCSIM_COMMAND_TOKEN") or None)


if __name__ == "__main__":
    main()
