"""The control plane is imported from the pinned submodule, not copied."""

from __future__ import annotations

from pathlib import Path
import sys

from dcgateway import controlplane


ROOT = Path(__file__).resolve().parents[2]


def test_control_plane_resolves_from_the_submodule():
    assert controlplane.CONTROL_PLANE_ROOT == (ROOT / "vendor" / "ai-agent-security-control-plane").resolve()
    for name in ("identity.agent_identity", "policy.opa_engine", "approval.dual_workflow",
                 "risk.adaptive_risk", "response.containment", "telemetry.audit"):
        assert Path(sys.modules[name].__file__).resolve().is_relative_to(controlplane.CONTROL_PLANE_ROOT)


def test_control_plane_is_not_copied_into_this_repo():
    for marker in ("opa_engine.py", "dual_workflow.py", "adaptive_risk.py", "containment.py"):
        copies = [p for p in ROOT.rglob(marker) if "vendor" not in p.relative_to(ROOT).parts]
        assert copies == [], f"control-plane code copied outside vendor/: {copies}"


def test_dispatch_tool_is_not_exposed():
    # dispatch_tool runs the handler straight after approval, bypassing the safety engine.
    assert not hasattr(controlplane, "dispatch_tool")


def test_identity_round_trip_uses_control_plane():
    token = controlplane.issue_token(actor="agent-dc-01", role="operator", signing_secret="test-only")
    identity = controlplane.verify_token(token, signing_secret="test-only")
    assert (identity.actor, identity.role) == ("agent-dc-01", "operator")


def test_authorization_fails_closed_without_opa(tmp_path):
    decision = controlplane.evaluate_opa(
        controlplane.PolicyContext("agent-dc-01", "operator", "simulation", "set_cooling_setpoint"),
        opa_binary=str(tmp_path / "missing-opa"),
        policy_path=ROOT / "policies" / "authz" / "authz.rego",
    )
    assert decision.allowed is False
    assert decision.action_classification == controlplane.UNKNOWN


def test_retry_marker_matches_the_pinned_control_plane():
    # The gateway retries authorization once only when the adapter reports a
    # crashed evaluator; that relies on this exact reason string.
    from dcgateway.gateway.core import OPA_EVALUATION_FAILED

    source = (controlplane.CONTROL_PLANE_ROOT / "policy" / "opa_engine.py").read_text(encoding="utf-8")
    assert f'"{OPA_EVALUATION_FAILED}"' in source
