"""Run the execution broker as a local HTTP service. SIMULATION ONLY."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil

from dcbroker.broker import Broker
from dcbroker.plant_port import HttpPlant
from dcbroker.receipts import ReceiptVerifier, load_public_key
from dcbroker.safety import OpaCliSafety, OpaHttpSafety
from dcbroker.server import make_server


REPO_ROOT = Path(__file__).resolve().parents[2]


def _find_opa() -> str | None:
    explicit = os.environ.get("DCBROKER_OPA_BIN")
    if explicit:
        return explicit
    for name in ("opa.exe", "opa"):
        candidate = REPO_ROOT / ".tools" / name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("opa")


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m dcbroker")
    parser.add_argument("--host", default=os.environ.get("DCBROKER_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("DCBROKER_PORT", "9100")))
    parser.add_argument("--simulator-url", default=os.environ.get("DCBROKER_SIMULATOR_URL", "http://127.0.0.1:9000"))
    parser.add_argument("--safety-url", default=os.environ.get("DCBROKER_SAFETY_URL"),
                        help="opa-safety server; default evaluates policies/safety with the local opa CLI")
    parser.add_argument("--safety-bundle", default=os.environ.get("DCBROKER_SAFETY_BUNDLE",
                                                                   str(REPO_ROOT / "policies" / "safety")))
    parser.add_argument("--verify-key", default=os.environ.get("DCBROKER_VERIFY_KEY",
                                                                str(REPO_ROOT / ".keys" / "receipt-verify.pem")))
    args = parser.parse_args()

    safety = OpaHttpSafety(args.safety_url) if args.safety_url else OpaCliSafety(_find_opa(), Path(args.safety_bundle))
    verifier = ReceiptVerifier(load_public_key(Path(args.verify_key)))
    plant = HttpPlant(args.simulator_url, command_token=os.environ.get("DCBROKER_SIMULATOR_TOKEN") or None)
    broker = Broker(plant, safety, verifier)
    server = make_server(broker, args.host, args.port)
    print(f"dcbroker: execution broker on http://{args.host}:{args.port} -> {args.simulator_url} (SIMULATION ONLY)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
