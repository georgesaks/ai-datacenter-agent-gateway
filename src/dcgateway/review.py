"""Reviewer channel: approvals, quarantine release, and actuation-freeze release.

Separate from the agent's MCP endpoint and authenticated with reviewer tokens
(signed with DCGW_REVIEWER_SIGNING_SECRET, never the agents' secret). Every
action is audited.

  GET  /approvals                     pending approvals
  GET  /approvals/<id>                one approval, with a live safety pre-check
  POST /approvals/<id>/approve        facilities rule enforced by the desk
  POST /approvals/<id>/reject
  GET  /quarantine                    quarantined agents and MCP servers
  POST /quarantine/release            {"principal", "reason"}; security reviewers only
  GET  /findings                      detections
  GET  /freeze                        actuation freeze state
  POST /freeze/release                {"reason"}; facilities reviewers only
"""

from __future__ import annotations

from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from typing import Any

from dcgateway import config
from dcgateway.approvals import FACILITIES, SECURITY, ApprovalDesk, Reviewer
from dcgateway.controlplane import clear_containment, get_risk, quarantined, reduce_risk
from dcgateway.gateway.core import Gateway


RELEASED_RISK_CEILING = 40  # released agents restart at MEDIUM risk, not zero


class ReviewService:
    def __init__(self, gateway: Gateway, desk: ApprovalDesk):
        self.gateway = gateway
        self.desk = desk

    def _audit(self, reviewer: Reviewer, target: str, decision: str, reason: str) -> None:
        self.gateway.audit.record(actor=reviewer.name, role=f"reviewer:{reviewer.role}",
                                  environment=config.ENVIRONMENT, tool_name=target, decision=decision,
                                  reason=reason, stage="review")

    def list_approvals(self, token: str) -> list[dict[str, Any]]:
        self.desk.authenticate(token)
        return [asdict(p) for p in self.desk.pending()]

    def show(self, token: str, request_id: str) -> dict[str, Any]:
        self.desk.authenticate(token)
        return self.desk.show(request_id)

    def approve(self, token: str, request_id: str) -> dict[str, Any]:
        reviewer = self.desk.approve(request_id, token)
        self._audit(reviewer, self.desk.get(request_id).tool_id, "REVIEW_APPROVE", f"approved {request_id}")
        return {"approved": request_id, "by": reviewer.name}

    def reject(self, token: str, request_id: str) -> dict[str, Any]:
        reviewer = self.desk.reject(request_id, token)
        self._audit(reviewer, self.desk.get(request_id).tool_id, "REVIEW_REJECT", f"rejected {request_id}")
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
        clear_containment(principal)
        score = get_risk(principal).score
        if score > RELEASED_RISK_CEILING:
            reduce_risk(principal, score - RELEASED_RISK_CEILING)
        self._audit(reviewer, principal, "QUARANTINE_RELEASE", reason)
        return {"released": principal, "risk": get_risk(principal).score}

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
            parts = [p for p in self.path.split("/") if p]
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
