from __future__ import annotations

from dcgateway import controlplane


SECRET = "test-only-signing-secret"
REVIEWER_SECRET = "test-only-reviewer-secret"

FACILITIES_A = "facilities-reviewer-ana"
FACILITIES_B = "facilities-reviewer-ben"
SECURITY_A = "security-reviewer-primary"
SECURITY_B = "security-reviewer-secondary"
ROLES = {FACILITIES_A: "facilities", FACILITIES_B: "facilities", SECURITY_A: "security", SECURITY_B: "security"}


def token(role: str = "operator", actor: str = "agent-dc-01") -> str:
    return controlplane.issue_token(actor=actor, role=role, signing_secret=SECRET)


def reviewer_token(name: str) -> str:
    return controlplane.issue_token(actor=name, role=f"reviewer:{ROLES[name]}", signing_secret=REVIEWER_SECRET)


def approve(stack, request_id: str) -> None:
    """Approve the way the facilities rule expects: facilities first, then security for dual."""
    pending = stack.approvals.get(request_id)
    stack.approvals.approve(request_id, reviewer_token(FACILITIES_A))
    if pending.kind == "dual":
        stack.approvals.approve(request_id, reviewer_token(SECURITY_A))
