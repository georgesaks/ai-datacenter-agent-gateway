"""Pinned images and policy-bundle separation."""

from __future__ import annotations

from pathlib import Path
import re

import yaml


ROOT = Path(__file__).resolve().parents[2]
EXACT_TAG = re.compile(r"^[\w./-]+:\d+\.\d+\.\d+([-\w.]*)?(@sha256:[0-9a-f]{64})?$")


def _images() -> list[str]:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    images = [s["image"] for s in compose["services"].values() if "image" in s]
    for dockerfile in (ROOT / "docker").glob("*Dockerfile"):
        images += re.findall(r"^FROM\s+(\S+)", dockerfile.read_text(encoding="utf-8"), re.MULTILINE)
    return images


def test_opa_images_are_pinned_to_an_exact_version():
    opa = [i for i in _images() if "openpolicyagent/opa" in i]
    assert opa, "expected at least one OPA image"
    assert all(EXACT_TAG.match(i) for i in opa), f"unpinned OPA image: {opa}"


def test_no_latest_tags():
    assert not [i for i in _images() if i.endswith(":latest") or ":" not in i]


def test_authz_and_safety_bundles_use_separate_packages():
    authz = [f for f in (ROOT / "policies/authz").glob("*.rego") if not f.stem.endswith("_test")]
    safety = [f for f in (ROOT / "policies/safety").glob("*.rego") if not f.stem.endswith("_test")]

    def packages(files):
        return {re.search(r"^package\s+(\S+)", f.read_text(encoding="utf-8"), re.MULTILINE).group(1)
                for f in files}

    authz_pkgs, safety_pkgs = packages(authz), packages(safety)
    assert authz_pkgs == {"aiagent.authz"}, "authz bundle must match the control-plane adapter contract"
    assert safety_pkgs == {"dcsafety"}
    assert authz_pkgs.isdisjoint(safety_pkgs)


def test_safety_bundle_does_not_reference_approval_or_authorization():
    for rego in (ROOT / "policies/safety").glob("*.rego"):
        text = rego.read_text(encoding="utf-8")
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        for forbidden in ("approval", "approved", "input.role", "aiagent.authz", "risk"):
            assert forbidden not in code, f"{rego.name} must not depend on {forbidden!r}"
