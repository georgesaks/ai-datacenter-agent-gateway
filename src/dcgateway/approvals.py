"""Reviewer-facing view of pending approvals, with provenance.

Approval state, binding, expiry, and separation of duties all live in the
reused control plane. This desk adds what a data-center reviewer needs to see:
the exact action, whether it was escalated by session taint, and which
untrusted or third-party inputs the agent had read before asking.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from dcgateway.controlplane import approve_dual_request, review_approval


@dataclass(frozen=True)
class PendingApproval:
    request_id: str
    kind: str  # single | dual
    actor: str
    tool_id: str
    arguments: dict[str, Any]
    escalated_by_taint: bool
    provenance: tuple[dict[str, str], ...] = field(default_factory=tuple)


class ApprovalDesk:
    def __init__(self) -> None:
        self._pending: dict[str, PendingApproval] = {}

    def record(self, pending: PendingApproval) -> None:
        self._pending[pending.request_id] = pending

    def pending(self) -> list[PendingApproval]:
        return list(self._pending.values())

    def get(self, request_id: str) -> PendingApproval:
        return self._pending[request_id]

    def approve(self, request_id: str, *, reviewer: str) -> None:
        if self._pending[request_id].kind == "dual":
            approve_dual_request(request_id, reviewer=reviewer)
        else:
            review_approval(request_id, reviewer=reviewer, approve=True)

    def reject(self, request_id: str, *, reviewer: str) -> None:
        if self._pending[request_id].kind != "single":
            raise ValueError("dual approvals expire if not approved; the control plane has no reject for them")
        review_approval(request_id, reviewer=reviewer, approve=False)
