"""Paths and environment-driven settings shared by gateway components."""

from __future__ import annotations

import os
from pathlib import Path
import shutil


REPO_ROOT = Path(__file__).resolve().parents[2]
POLICY_DIR = Path(os.environ.get("DCGW_POLICY_DIR", REPO_ROOT / "policies"))
AUTHZ_BUNDLE = POLICY_DIR / "authz"
SAFETY_BUNDLE = POLICY_DIR / "safety"
TOOL_PINS = Path(os.environ.get("DCGW_TOOL_PINS", REPO_ROOT / "config" / "tool-pins.lock.json"))
REVIEWERS = Path(os.environ.get("DCGW_REVIEWERS", REPO_ROOT / "config" / "reviewers.json"))
KEYS_DIR = Path(os.environ.get("DCGW_KEYS_DIR", REPO_ROOT / ".keys"))
ENVIRONMENT = "simulation"


def find_opa() -> str | None:
    """Locate the opa CLI: $DCGW_OPA_BIN, then .tools/ (scripts/install_opa.py), then PATH."""
    explicit = os.environ.get("DCGW_OPA_BIN")
    if explicit:
        return explicit
    for name in ("opa.exe", "opa"):
        candidate = REPO_ROOT / ".tools" / name
        if candidate.is_file():
            return str(candidate)
    return shutil.which("opa")
