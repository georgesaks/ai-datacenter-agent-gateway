"""Download the pinned OPA CLI into .tools/ and verify its SHA-256.

Native alternative to the Docker image: the gateway's authorization adapter
and the safety engine both evaluate Rego with `opa eval`, and the test suite
runs `opa test`. Usage: python scripts/install_opa.py
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import platform
import sys
import urllib.request


OPA_VERSION = "1.21.1"
ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / ".tools"


def _asset() -> str:
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "darwin"}[platform.system()]
    machine = platform.machine().lower()
    arch = "arm64" if machine in {"arm64", "aarch64"} else "amd64"
    if system == "linux":
        arch += "_static"
    return f"opa_{system}_{arch}" + (".exe" if system == "windows" else "")


def main() -> int:
    asset = _asset()
    target = TOOLS / ("opa.exe" if asset.endswith(".exe") else "opa")
    base = f"https://github.com/open-policy-agent/opa/releases/download/v{OPA_VERSION}/{asset}"

    with urllib.request.urlopen(base + ".sha256", timeout=30) as response:
        expected = response.read().decode("utf-8").split()[0].lower()

    if target.exists() and hashlib.sha256(target.read_bytes()).hexdigest() == expected:
        print(f"opa {OPA_VERSION} already installed at {target}")
        return 0

    with urllib.request.urlopen(base, timeout=300) as response:
        binary = response.read()

    actual = hashlib.sha256(binary).hexdigest()
    if actual != expected:
        print(f"checksum mismatch for {asset}: expected {expected}, got {actual}", file=sys.stderr)
        return 1

    TOOLS.mkdir(exist_ok=True)
    target.write_bytes(binary)
    target.chmod(0o755)
    print(f"installed opa {OPA_VERSION} at {target} (sha256 {actual})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
