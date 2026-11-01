from __future__ import annotations

from dcgateway import controlplane


SECRET = "test-only-signing-secret"


def token(role: str = "operator", actor: str = "agent-dc-01") -> str:
    return controlplane.issue_token(actor=actor, role=role, signing_secret=SECRET)
