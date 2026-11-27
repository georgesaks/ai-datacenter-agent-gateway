"""Reviewer channel: identity, the facilities rule, pre-check, quarantine release, HTTP API."""

from __future__ import annotations

import json
import threading
from urllib import error, request

import pytest

from dcgateway.app import build_stack
from dcgateway.controlplane import get_risk, quarantine_actor
from dcgateway.review import make_review_server
from dcsim.plant import Plant
from tests.helpers import (
    FACILITIES_A, FACILITIES_B, REVIEWER_SECRET, SECRET, SECURITY_A, SECURITY_B, reviewer_token, token,
)


@pytest.fixture
def stack(opa_binary, monkeypatch):
    for var in ("DCGW_SIMULATOR_URL", "DCGW_SAFETY_URL", "DCGW_BROKER_URL", "DCGW_RECEIPT_KEY"):
        monkeypatch.delenv(var, raising=False)
    return build_stack(signing_secret=SECRET, reviewer_secret=REVIEWER_SECRET, plant=Plant())


def request_approval(stack, args=None, *, tainted=False):
    if tainted:
        stack.gateway.call_tool(token(), "s1", "read_ticket", {"ticket_id": "T-1002"})
    response = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint", args or {"cdu": "CDU-1", "supply_c": 28})
    return response.request_id


def test_single_approval_needs_a_facilities_reviewer(stack):
    rid = request_approval(stack)
    with pytest.raises(PermissionError, match="facilities"):
        stack.approvals.approve(rid, reviewer_token(SECURITY_A))
    stack.approvals.approve(rid, reviewer_token(FACILITIES_A))
    done = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint",
                                   {"cdu": "CDU-1", "supply_c": 28, "approval_id": rid})
    assert done.status == "ALLOWED"


def test_dual_approval_needs_at_least_one_facilities_reviewer(stack):
    rid = request_approval(stack, tainted=True)
    stack.approvals.approve(rid, reviewer_token(SECURITY_A))
    with pytest.raises(PermissionError, match="facilities"):
        stack.approvals.approve(rid, reviewer_token(SECURITY_B))
    stack.approvals.approve(rid, reviewer_token(FACILITIES_B))
    assert stack.approvals.satisfies_role_rule(rid)


def test_agents_and_forged_tokens_cannot_review(stack):
    rid = request_approval(stack)
    for bad in (token(), "forged.token", token("operator", FACILITIES_A)):
        with pytest.raises(PermissionError):
            stack.approvals.approve(rid, bad)


def test_reviewer_sees_provenance_warnings_and_a_live_safety_precheck(stack):
    rid = request_approval(stack, {"cdu": "CDU-2", "supply_c": 45}, tainted=True)
    view = stack.review.show(reviewer_token(FACILITIES_A), rid)
    assert view["kind"] == "dual" and view["escalated_by_taint"]
    assert view["provenance"][0]["reference"] == "T-1002"
    assert view["warnings"] and "supply_c=45" in view["warnings"][0]
    assert view["safety_precheck"]["safe"] is False
    assert any(v.startswith("SI-1") for v in view["safety_precheck"]["violations"])


def test_rejected_request_cannot_execute(stack):
    rid = request_approval(stack)
    stack.review.reject(reviewer_token(FACILITIES_A), rid)
    done = stack.gateway.call_tool(token(), "s1", "set_cooling_setpoint",
                                   {"cdu": "CDU-1", "supply_c": 28, "approval_id": rid})
    assert done.status == "DENIED"


def test_quarantine_release_needs_security_and_a_reason_and_is_audited(stack):
    quarantine_actor("agent-dc-01", reason="test")
    from dcgateway.controlplane import add_risk
    add_risk("agent-dc-01", 90)
    with pytest.raises(PermissionError):
        stack.review.release_quarantine(reviewer_token(FACILITIES_A), "agent-dc-01", "no")
    with pytest.raises(ValueError):
        stack.review.release_quarantine(reviewer_token(SECURITY_A), "agent-dc-01", " ")
    stack.review.release_quarantine(reviewer_token(SECURITY_A), "agent-dc-01", "investigated")
    assert get_risk("agent-dc-01").score == 40
    assert stack.audit.records[-1]["decision"] == "QUARANTINE_RELEASE"
    assert stack.audit.records[-1]["actor"] == SECURITY_A


def _http(base: str, method: str, path: str, reviewer: str | None, body=None):
    req = request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                          headers={"Authorization": f"Bearer {reviewer_token(reviewer)}" if reviewer else "",
                                   "Content-Type": "application/json"})
    try:
        with request.urlopen(req, timeout=10) as response:
            return response.status, json.loads(response.read())
    except error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


def test_review_http_api_round_trip(stack):
    server = make_review_server(stack.review, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        rid = request_approval(stack)
        assert _http(base, "GET", "/approvals", None)[0] == 403
        status, listing = _http(base, "GET", "/approvals", FACILITIES_A)
        assert status == 200 and listing[0]["request_id"] == rid
        assert _http(base, "POST", f"/approvals/{rid}/approve", SECURITY_A)[0] == 403
        assert _http(base, "POST", f"/approvals/{rid}/approve", FACILITIES_A) == (200, {"approved": rid, "by": FACILITIES_A})
        assert _http(base, "GET", "/approvals/apr_missing", FACILITIES_A)[0] == 404
        assert _http(base, "GET", "/freeze", SECURITY_A) == (200, {"frozen": False, "reason": None})
    finally:
        server.shutdown()
        server.server_close()
