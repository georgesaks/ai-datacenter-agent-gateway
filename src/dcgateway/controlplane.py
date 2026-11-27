"""Single import boundary for the reused AI Agent Security Control Plane.

The control plane is vendored as a pinned git submodule, not copied. It is not
an installable package and uses generic top-level module names (``policy``,
``identity``, ``risk``...), so this module is the only place that puts it on
``sys.path``. Every other dcgateway module imports control-plane symbols from
here, never from the generic names directly.

Import fails loudly rather than falling back: if the submodule is missing, or
a same-named module from somewhere else shadows it, the gateway must not start
with an authorization engine of unknown origin.

Note: ``dispatch_tool`` is deliberately NOT re-exported. It executes the tool
handler directly after approval, which would let an approved action bypass the
independent physical safety engine. The gateway composes the primitives below
instead (see docs/threat-model.md, finding D2).
"""

from __future__ import annotations

import importlib
import os
from pathlib import Path
import sys
from types import ModuleType


CONTROL_PLANE_ROOT = Path(
    os.environ.get(
        "DCGW_CONTROL_PLANE_ROOT",
        Path(__file__).resolve().parents[2] / "vendor" / "ai-agent-security-control-plane",
    )
).resolve()

_MODULES = (
    "approval.reviewers",
    "identity.agent_identity",
    "policy.engine",
    "policy.opa_engine",
    "approval.workflow",
    "approval.dual_workflow",
    "risk.adaptive_risk",
    "response.containment",
    "telemetry.audit",
    "telemetry.detection",
)


class ControlPlaneImportError(ImportError):
    """Raised when the pinned control plane cannot be imported from the submodule."""


def _load(name: str) -> ModuleType:
    module = importlib.import_module(name)
    origin = Path(module.__file__ or "").resolve()
    if not origin.is_relative_to(CONTROL_PLANE_ROOT):
        raise ControlPlaneImportError(
            f"control-plane module {name!r} resolved outside the submodule ({origin}); refusing to start"
        )
    return module


if not (CONTROL_PLANE_ROOT / "policy" / "opa_engine.py").is_file():
    raise ControlPlaneImportError(
        f"control plane not found at {CONTROL_PLANE_ROOT}; run `git submodule update --init`"
    )

if str(CONTROL_PLANE_ROOT) not in sys.path:
    sys.path.insert(0, str(CONTROL_PLANE_ROOT))

_reviewers, _identity, _engine, _opa, _approval, _dual, _risk, _containment, _audit, _detection = (
    _load(name) for name in _MODULES
)

# Identity
IdentityError = _identity.IdentityError
VerifiedIdentity = _identity.VerifiedIdentity
issue_token = _identity.issue_token
verify_token = _identity.verify_token

# Authorization (OPA/Rego). The gateway passes its own policy_path; the bundle
# must define data.aiagent.authz.decision with {allowed, reason, classification}.
READ_ONLY = _engine.READ_ONLY
SENSITIVE = _engine.SENSITIVE
CRITICAL = _engine.CRITICAL
UNKNOWN = _engine.UNKNOWN
PolicyContext = _engine.PolicyContext
PolicyDecision = _engine.PolicyDecision
evaluate_opa = _opa.evaluate_opa

# Human approvals (single and four-eyes). The reviewer allowlist is the
# control plane's shared registry (upstream PR #2, finding D8).
configure_reviewers = _reviewers.configure_reviewers
authorized_reviewers = _reviewers.authorized_reviewers
arguments_digest = _approval.arguments_digest
create_approval_request = _approval.create_approval_request
review_approval = _approval.review_approval
consume_approval = _approval.consume_approval
create_dual_approval_request = _dual.create_dual_approval_request
approve_dual_request = _dual.approve_dual_request
consume_dual_approval = _dual.consume_dual_approval

# Risk, containment, audit, detection
get_risk = _risk.get_risk
add_risk = _risk.add_risk
reduce_risk = _risk.reduce_risk
quarantine_actor = _containment.quarantine_actor
clear_containment = _containment.clear_containment
is_quarantined = _containment.is_quarantined
get_containment = _containment.get_containment
AuditEvent = _audit.AuditEvent
build_audit_event = _audit.build_audit_event
Detection = _detection.Detection
detect_repeated_denials = _detection.detect_repeated_denials


def risk_scores() -> dict[str, int]:
    """Current adaptive risk scores as {principal: score} (read-only view)."""
    return dict(_risk._SCORES)


def quarantined() -> dict[str, str]:
    """Current quarantine records as {principal: reason} (read-only view)."""
    return {actor: record.reason for actor, record in _containment._QUARANTINED.items()}


def reset_state() -> None:
    """Clear the control plane's in-memory approvals, risk, and quarantine (tests and demos only)."""
    _approval.clear_approvals()
    _dual.clear_dual_approvals()
    _risk._SCORES.clear()
    _containment._QUARANTINED.clear()
    _reviewers.reset_reviewers()
