"""Reviewer desk: data-center reviewer roles on top of the control plane's approvals.

Approval state, binding, expiry, single use, and separation of duties all live
in the reused control plane. This desk adds:

* reviewer identity: signed reviewer tokens (a secret separate from agents')
  checked against config/reviewers.json, which also configures the control
  plane's reviewer registry;
* the role rule: every approval of a physical action needs a facilities
  reviewer (single approval: the reviewer; dual approval: at least one of the
  two), and nobody approves their own request;
* what a reviewer sees: the exact action, why review is required, untrusted
  inputs the agent read first, argument-echo warnings, and a live safety
  pre-check from the broker.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
from typing import Any, Callable

from dcgateway.controlplane import (
    IdentityError, approve_dual_request, configure_reviewers, review_approval, verify_token,
)


FACILITIES = "facilities"
SECURITY = "security"
ROLES = {FACILITIES, SECURITY}


def load_reviewers(path: Path) -> dict[str, str]:
    reviewers = dict(json.loads(path.read_text(encoding="utf-8"))["reviewers"])
    unknown = {role for role in reviewers.values() if role not in ROLES}
    if unknown:
        raise ValueError(f"unknown reviewer roles: {sorted(unknown)}")
    return reviewers


@dataclass(frozen=True)
class PendingApproval:
    request_id: str
    kind: str  # single | dual
    actor: str
    tool_id: str
    arguments: dict[str, Any]
    escalated_by_taint: bool
    provenance: tuple[dict[str, str], ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Reviewer:
    name: str
    role: str


class ApprovalDesk:
    def __init__(self, reviewers: dict[str, str], signing_secret: str | None,
                 precheck: Callable[[str, dict[str, Any]], Any] | None = None):
        self._reviewers = dict(reviewers)
        self._secret = signing_secret
        self._precheck = precheck
        self._pending: dict[str, PendingApproval] = {}
        self._approvers: dict[str, list[Reviewer]] = {}
        configure_reviewers(self._reviewers)

    # ------------------------------------------------------------ identity

    def authenticate(self, token: str) -> Reviewer:
        if not self._secret:
            raise PermissionError("reviewer verifier is not configured; failing closed")
        try:
            identity = verify_token(token, signing_secret=self._secret)
        except IdentityError as exc:
            raise PermissionError(f"untrusted reviewer identity ({exc})") from exc
        role = self._reviewers.get(identity.actor)
        if role is None or identity.role != f"reviewer:{role}":
            raise PermissionError("reviewer is not registered with that role")
        return Reviewer(identity.actor, role)

    # ------------------------------------------------------------- records

    def record(self, pending: PendingApproval) -> None:
        self._pending[pending.request_id] = pending
        self._approvers[pending.request_id] = []

    def pending(self) -> list[PendingApproval]:
        return list(self._pending.values())

    def get(self, request_id: str) -> PendingApproval:
        return self._pending[request_id]

    def show(self, request_id: str) -> dict[str, Any]:
        pending = self._pending[request_id]
        view = {**asdict(pending), "approved_by": [asdict(r) for r in self._approvers[request_id]]}
        if self._precheck is not None:
            decision = self._precheck(pending.tool_id.split("/", 1)[1], pending.arguments)
            view["safety_precheck"] = {"safe": decision.safe, "violations": list(decision.violations)}
        return view

    def satisfies_role_rule(self, request_id: str) -> bool:
        approvers = self._approvers.get(request_id, [])
        return any(r.role == FACILITIES for r in approvers)

    # ------------------------------------------------------------- actions

    def approve(self, request_id: str, token: str) -> Reviewer:
        reviewer = self.authenticate(token)
        pending = self._pending[request_id]
        approvers = self._approvers[request_id]
        if reviewer.name == pending.actor:
            raise PermissionError("requesting actor cannot approve its own action")
        if pending.kind == "single" and reviewer.role != FACILITIES:
            raise PermissionError("physical actions need a facilities reviewer")
        if pending.kind == "dual" and approvers and FACILITIES not in {reviewer.role, approvers[0].role}:
            raise PermissionError("dual approval needs at least one facilities reviewer")

        if pending.kind == "dual":
            approve_dual_request(request_id, reviewer=reviewer.name)
        else:
            review_approval(request_id, reviewer=reviewer.name, approve=True)
        approvers.append(reviewer)
        return reviewer

    def reject(self, request_id: str, token: str) -> Reviewer:
        reviewer = self.authenticate(token)
        if self._pending[request_id].kind != "single":
            raise ValueError("dual approvals expire if not approved; the control plane has no reject for them")
        review_approval(request_id, reviewer=reviewer.name, approve=False)
        return reviewer
