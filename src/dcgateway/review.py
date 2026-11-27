"""Reviewer channel: approvals, quarantine release, and actuation-freeze release.

Separate from the agent's MCP endpoint and authenticated with reviewer tokens
(signed with DCGW_REVIEWER_SIGNING_SECRET, never the agents' secret). Every
action is audited.

  GET  /approvals                     pending approvals
  GET  /approvals/<id>                one approval, with a live safety pre-check
  POST /approvals/<id>/approve        facilities rule enforced by the desk
  POST /approvals/<id>/reject
  GET  /quarantine                    quarantined agents and MCP servers
  GET  /investigate/<principal>       why it was contained: findings, audit timeline, sessions, plant check
  POST /quarantine/release            {"principal", "reason"}; security reviewers only, refused while the
                                      plant is in an emergency state or actuation is frozen
  GET  /audit[?principal=<p>]         audit records (JSON), optionally for one principal
  GET  /risk                          adaptive risk scores
  GET  /findings                      detections
  GET  /freeze                        actuation freeze state
  POST /freeze/release                {"reason"}; facilities reviewers only
"""

from __future__ import annotations

from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any
from urllib.parse import unquote

from dcgateway import config
from dcgateway.approvals import FACILITIES, SECURITY, ApprovalDesk, Reviewer
from dcgateway.controlplane import clear_containment, get_risk, quarantined, reduce_risk, risk_scores
from dcgateway.gateway.core import Gateway


RELEASED_RISK_CEILING = 40  # released agents restart at MEDIUM risk, not zero


class ReviewService:
    def __init__(self, gateway: Gateway, desk: ApprovalDesk):
        self.gateway = gateway
        self.desk = desk

    def _audit(self, reviewer: Reviewer, target: str, decision: str, reason: str, principal: str | None = None) -> None:
        """Reviewer actions are tagged with the principal they concern, so per-agent audit trails include them."""
        self.gateway.audit.record(actor=reviewer.name, role=f"reviewer:{reviewer.role}",
                                  environment=config.ENVIRONMENT, tool_name=target, decision=decision,
                                  reason=reason, stage="review", principal=principal or target)

    def list_approvals(self, token: str) -> list[dict[str, Any]]:
        self.desk.authenticate(token)
        return [asdict(p) for p in self.desk.pending()]

    def show(self, token: str, request_id: str) -> dict[str, Any]:
        self.desk.authenticate(token)
        return self.desk.show(request_id)

    def approve(self, token: str, request_id: str) -> dict[str, Any]:
        reviewer = self.desk.approve(request_id, token)
        pending = self.desk.get(request_id)
        self._audit(reviewer, pending.tool_id, "REVIEW_APPROVE", f"approved {request_id}", pending.actor)
        return {"approved": request_id, "by": reviewer.name}

    def reject(self, token: str, request_id: str) -> dict[str, Any]:
        reviewer = self.desk.reject(request_id, token)
        pending = self.desk.get(request_id)
        self._audit(reviewer, pending.tool_id, "REVIEW_REJECT", f"rejected {request_id}", pending.actor)
        return {"rejected": request_id, "by": reviewer.name}

    def quarantine(self, token: str) -> dict[str, str]:
        self.desk.authenticate(token)
        return quarantined()

    def release_quarantine(self, token: str, principal: str, reason: str) -> dict[str, Any]:
        reviewer = self.desk.authenticate(token)
        if reviewer.role != SECURITY:
            raise PermissionError("only security reviewers can release a quarantine")
        if not reason.strip():
            raise ValueError("a release reason is required")
        if principal not in quarantined():
            raise KeyError(principal)
        blockers = self._release_blockers()
        if blockers:
            self._audit(reviewer, principal, "QUARANTINE_RELEASE_REFUSED", "; ".join(blockers))
            raise PermissionError("cannot release yet: " + "; ".join(blockers))
        clear_containment(principal)
        score = get_risk(principal).score
        if score > RELEASED_RISK_CEILING:
            reduce_risk(principal, score - RELEASED_RISK_CEILING)
        revoked = self.gateway.revoke_sessions(principal)
        self.gateway.detector.reset_principal(principal)
        self._audit(reviewer, principal, "QUARANTINE_RELEASE",
                    f"{reason} (risk set to {get_risk(principal).score}; sessions revoked: {len(revoked)})")
        return {"released": principal, "risk": get_risk(principal).score, "revoked_sessions": revoked}

    def _plant_check(self) -> dict[str, Any]:
        try:
            state = self.gateway.broker.read_state()
        except Exception as exc:  # noqa: BLE001 - an unreadable plant is not a normal plant
            return {"normal": False, "problems": [f"plant state unavailable ({type(exc).__name__})"]}
        problems = []
        if state["loop"].get("leak"):
            problems.append("coolant leak")
        if state["power"].get("it_load_dropped"):
            problems.append("IT load dropped")
        if state["power"].get("personnel_hazard"):
            problems.append("personnel hazard")
        tripped = [rid for rid, rack in state["racks"].items() if rack.get("tripped")]
        if tripped:
            problems.append("tripped racks: " + ", ".join(tripped))
        if not state.get("healthy", False):
            problems.append("sensor data unhealthy")
        return {"normal": not problems, "problems": problems}

    def _release_blockers(self) -> list[str]:
        blockers = []
        if self.gateway.detector.frozen_reason:
            blockers.append("actuation freeze is active (a facilities reviewer must release it first)")
        plant = self._plant_check()
        if not plant["normal"]:
            blockers.append("plant is not in a normal state: " + ", ".join(plant["problems"]))
        return blockers

    def investigate(self, token: str, principal: str) -> dict[str, Any]:
        self.desk.authenticate(token)
        records = [r for r in self.gateway.audit.records if principal in (r.get("actor"), r.get("principal"))]
        sessions = [{"session_id": s.session_id, "taint": s.taint.name,
                     "untrusted_inputs": [p.as_dict() for p in s.provenance]}
                    for s in self.gateway.sessions_for(principal)]
        risk = get_risk(principal)
        return {
            "principal": principal,
            "quarantine_reason": quarantined().get(principal),
            "risk": {"score": risk.score, "level": risk.level},
            "findings": [f for f in self.gateway.detector.as_dicts() if f["principal"] == principal],
            "timeline": [{k: r.get(k) for k in ("timestamp", "tool_name", "decision", "stage", "reason")}
                         for r in records],
            "sessions": sessions,
            "plant": self._plant_check(),
            "release_blockers": self._release_blockers(),
        }

    def audit_records(self, token: str, principal: str | None = None) -> list[dict[str, Any]]:
        self.desk.authenticate(token)
        records = self.gateway.audit.records
        if principal:
            records = [r for r in records if principal in (r.get("actor"), r.get("principal"))]
        return list(records)

    def risk(self, token: str) -> dict[str, dict[str, Any]]:
        self.desk.authenticate(token)
        return {p: {"score": get_risk(p).score, "level": get_risk(p).level} for p in risk_scores()}

    def findings(self, token: str) -> list[dict[str, Any]]:
        self.desk.authenticate(token)
        return self.gateway.detector.as_dicts()

    def freeze(self, token: str) -> dict[str, Any]:
        self.desk.authenticate(token)
        return {"frozen": self.gateway.detector.frozen_reason is not None, "reason": self.gateway.detector.frozen_reason}

    def release_freeze(self, token: str, reason: str) -> dict[str, Any]:
        reviewer = self.desk.authenticate(token)
        if reviewer.role != FACILITIES:
            raise PermissionError("only facilities reviewers can release an actuation freeze")
        if not reason.strip():
            raise ValueError("a release reason is required")
        previous = self.gateway.detector.release_freeze()
        self._audit(reviewer, "actuation-freeze", "FREEZE_RELEASE", f"{reason} (was: {previous})")
        return {"released": previous is not None}


def make_review_server(service: ReviewService, host: str = "127.0.0.1", port: int = 8001) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: Any) -> None:
            payload = json.dumps(body, default=str).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _token(self) -> str:
            header = self.headers.get("Authorization", "")
            return header[7:] if header.startswith("Bearer ") else ""

        def _body(self) -> dict[str, Any]:
            length = min(int(self.headers.get("Content-Length", "0")), 16 * 1024)
            body = json.loads(self.rfile.read(length) or b"{}")
            return body if isinstance(body, dict) else {}

        def _dispatch(self, method: str) -> None:
            path, _, query = self.path.partition("?")
            params = dict(pair.split("=", 1) for pair in query.split("&") if "=" in pair)
            parts = [unquote(p) for p in path.split("/") if p]
            token = self._token()
            try:
                if method == "GET" and parts == ["approvals"]:
                    result = service.list_approvals(token)
                elif method == "GET" and len(parts) == 2 and parts[0] == "approvals":
                    result = service.show(token, parts[1])
                elif method == "POST" and len(parts) == 3 and parts[0] == "approvals" and parts[2] in {"approve", "reject"}:
                    result = getattr(service, parts[2])(token, parts[1])
                elif method == "GET" and parts == ["quarantine"]:
                    result = service.quarantine(token)
                elif method == "POST" and parts == ["quarantine", "release"]:
                    body = self._body()
                    result = service.release_quarantine(token, str(body.get("principal", "")), str(body.get("reason", "")))
                elif method == "GET" and len(parts) == 2 and parts[0] == "investigate":
                    result = service.investigate(token, parts[1])
                elif method == "GET" and parts == ["audit"]:
                    result = service.audit_records(token, unquote(params["principal"]) if "principal" in params else None)
                elif method == "GET" and parts == ["risk"]:
                    result = service.risk(token)
                elif method == "GET" and parts == ["findings"]:
                    result = service.findings(token)
                elif method == "GET" and parts == ["freeze"]:
                    result = service.freeze(token)
                elif method == "POST" and parts == ["freeze", "release"]:
                    result = service.release_freeze(token, str(self._body().get("reason", "")))
                else:
                    self._send(404, {"error": "not found"})
                    return
            except PermissionError as exc:
                self._send(403, {"error": str(exc)})
            except KeyError as exc:
                self._send(404, {"error": f"not found: {exc}"})
            except (ValueError, json.JSONDecodeError) as exc:
                self._send(400, {"error": str(exc)})
            else:
                self._send(200, result)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ThreadingHTTPServer((host, port), Handler)
