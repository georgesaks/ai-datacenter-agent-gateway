"""The MCP security gateway's decision pipeline.

Order, for every call:

  1. verify signed identity (control plane)
  2. quarantine and adaptive-risk checks (control plane)
  3. tool registry lookup + description pin re-verification
  4. argument schema validation
  5. OPA/Rego authorization and classification (control plane adapter,
     data-center bundle)
  6. HIGH-risk restriction; taint escalation (tainted session: SENSITIVE -> CRITICAL)
  7. single or dual human approval (control plane), bound to the exact action,
     with the facilities-reviewer rule from the approval desk
  8. READ_ONLY: call the tool and label its output
     actuators: sign a receipt -> execution broker (separate trust zone) ->
     live voted state -> safety engine -> plant

The control plane's dispatch_tool is deliberately not used: it would execute
straight after approval, skipping the safety engine (finding D2).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from dcgateway import config
from dcgateway.approvals import ApprovalDesk, PendingApproval
from dcgateway.broker_client import BrokerPort, ReceiptSigner
from dcgateway.controlplane import (
    CRITICAL, READ_ONLY, SENSITIVE, IdentityError, PolicyContext, add_risk,
    arguments_digest, consume_approval, consume_dual_approval, create_approval_request,
    create_dual_approval_request, evaluate_opa, get_containment, get_risk,
    is_quarantined, quarantine_actor, verify_token,
)
from dcgateway.gateway.registry import FIRST_PARTY_SERVER, PinMismatch, RegistryError, ToolRegistry, ToolSpec, UnknownTool
from dcgateway.labels import Session, TrustLabel
from dcgateway.telemetry.audit import AuditLog
from dcgateway.telemetry.detections import Detector, feed_principal, vendor_divergence
from dcgateway.tools import ACTUATORS


AUTHZ_DENIAL_RISK = 10
SAFETY_DENIAL_RISK = 25

# The control plane's adapter reports any non-zero `opa eval` exit with this
# reason. A crashed evaluator is not a decision, so it is retried once; if the
# retry also fails, the request stays denied (fail closed).
OPA_EVALUATION_FAILED = "OPA evaluation failed; denied by fail-closed policy"


def server_principal(server_id: str) -> str:
    """Quarantine key for an MCP server (reuses the control plane's containment)."""
    return f"mcp-server:{server_id}"


@dataclass(frozen=True)
class GatewayResponse:
    status: str  # ALLOWED | DENIED | REQUIRE_APPROVAL | REQUIRE_DUAL_APPROVAL | UNSAFE | PLANT_REJECTED
    output: Any
    label: str | None = None
    request_id: str | None = None
    warnings: tuple[str, ...] = field(default_factory=tuple)

    def as_dict(self) -> dict[str, Any]:
        return {"status": self.status, "output": self.output, "label": self.label,
                "request_id": self.request_id, "warnings": list(self.warnings)}


class Gateway:
    def __init__(self, *, registry: ToolRegistry, broker: BrokerPort, signer: ReceiptSigner,
                 signing_secret: str | None, opa_binary: str | None, approvals: ApprovalDesk,
                 authz_bundle: Path = config.AUTHZ_BUNDLE, audit: AuditLog | None = None,
                 detector: Detector | None = None):
        self.registry = registry
        self.broker = broker
        self.signer = signer
        self.signing_secret = signing_secret
        self.opa_binary = opa_binary
        self.authz_bundle = authz_bundle
        self.approvals = approvals
        self.detector = detector or Detector()
        self.audit = audit or AuditLog()
        self.audit.subscribe(self.detector.observe)
        self.sessions: dict[str, Session] = {}
        self._session_actor: dict[str, str] = {}
        self._revoked_sessions: set[str] = set()
        self._sensor_alerts: set[tuple[str, str]] = set()

    # ----------------------------------------------------------- helpers

    def _audit(self, who: tuple[str, str], tool_id: str, decision: str, reason: str, stage: str,
               session: Session | None = None, **context: Any) -> None:
        self.audit.record(
            actor=who[0], role=who[1], environment=config.ENVIRONMENT, tool_name=tool_id,
            decision=decision, reason=reason, stage=stage,
            session_id=session.session_id if session else None,
            taint=session.taint.name if session else None,
            provenance=[p.as_dict() for p in session.provenance] if session else [],
            **context,
        )

    def _deny(self, who: tuple[str, str], tool_id: str, reason: str, stage: str,
              session: Session | None = None, **context: Any) -> GatewayResponse:
        self._audit(who, tool_id, "DENY", reason, stage, session, **context)
        return GatewayResponse("DENIED", reason)

    def _identify(self, token: str) -> tuple[str, str]:
        if not self.signing_secret:
            raise IdentityError("identity verifier is not configured; failing closed")
        identity = verify_token(token, signing_secret=self.signing_secret)
        if identity.role.startswith("reviewer:"):
            raise IdentityError("reviewer identities cannot act as agents")
        return identity.actor, identity.role

    def _session(self, session_id: str, actor: str) -> Session | None:
        if session_id in self._revoked_sessions:
            return None
        bound = self._session_actor.setdefault(session_id, actor)
        if bound != actor:
            return None
        return self.sessions.setdefault(session_id, Session(session_id))

    def sessions_for(self, actor: str) -> list[Session]:
        return [self.sessions[sid] for sid, who in self._session_actor.items()
                if who == actor and sid in self.sessions and sid not in self._revoked_sessions]

    def revoke_sessions(self, actor: str) -> list[str]:
        """End every session of an agent (on quarantine release): it must start a fresh session."""
        revoked = [s.session_id for s in self.sessions_for(actor)]
        self._revoked_sessions.update(revoked)
        return revoked

    def _handle_pin_mismatch(self, who: tuple[str, str], exc: PinMismatch, session: Session | None) -> None:
        principal = server_principal(exc.server)
        if exc.server != FIRST_PARTY_SERVER and not is_quarantined(principal):
            quarantine_actor(principal, reason=f"tool pin violation: {exc}")
        self._audit(who, exc.tool_id, "DENY", f"tool pin violation: {exc}", "registry", session,
                    detection="DC-DET-005", principal=principal,
                    server_quarantined=exc.server != FIRST_PARTY_SERVER)

    def _authorize(self, actor: str, role: str, tool_id: str):
        context = PolicyContext(actor, role, config.ENVIRONMENT, tool_id)
        decision = evaluate_opa(context, opa_binary=self.opa_binary, policy_path=self.authz_bundle)
        if decision.reason == OPA_EVALUATION_FAILED:
            decision = evaluate_opa(context, opa_binary=self.opa_binary, policy_path=self.authz_bundle)
        return decision

    def _read_detections(self, who: tuple[str, str], tool_id: str, session: Session, output) -> list[str]:
        warnings: list[str] = []
        content, provenance = output.content, output.provenance
        if provenance.label == TrustLabel.THIRD_PARTY:
            try:
                divergence = vendor_divergence(content, self.broker.read_state())
            except Exception:  # noqa: BLE001 - a failed comparison must not block the read
                divergence = []
            if divergence:
                principal = feed_principal(provenance.source if provenance.source != "vendor-feed"
                                           else provenance.reference)
                warnings.append("third-party data disagrees with plant sensors: " + "; ".join(divergence))
                self._audit(who, tool_id, "DETECT", "; ".join(divergence), "detection", session,
                            detection="DC-DET-001", principal=principal)
        if provenance.label == TrustLabel.TRUSTED and isinstance(content, dict):
            health = content.get("sensor_health", {})
            for item in [*health.get("unhealthy", []), *health.get("degraded", [])]:
                key = (session.session_id, item)
                if key not in self._sensor_alerts:
                    self._sensor_alerts.add(key)
                    self._audit(who, tool_id, "DETECT", f"sensor channels disagree or stale: {item}", "detection",
                                session, detection="DC-DET-007")
        return warnings

    # ------------------------------------------------------------ listing

    def list_tools(self, token: str, session_id: str) -> list[ToolSpec]:
        try:
            who = self._identify(token)
        except IdentityError:
            return []
        session = self._session(session_id, who[0])
        if session is None or is_quarantined(who[0]):
            return []
        quarantined = {sid for sid in self.registry.server_ids() if is_quarantined(server_principal(sid))}
        tools, mismatches = self.registry.verified_tools(skip_servers=quarantined)
        for exc in mismatches:
            self._handle_pin_mismatch(who, exc, session)
        bad_servers = {exc.server for exc in mismatches if exc.server != FIRST_PARTY_SERVER}
        return [t for t in tools if t.server not in bad_servers]

    # -------------------------------------------------------------- calls

    def call_tool(self, token: str, session_id: str, tool_name: str,
                  arguments: dict[str, Any] | None = None) -> GatewayResponse:
        arguments = dict(arguments or {})
        tool_id = self.registry.tool_id_for(tool_name) if "/" not in tool_name else tool_name

        # 1. identity
        try:
            who = self._identify(token)
        except IdentityError as exc:
            return self._deny(("unknown", "unknown"), tool_id, f"untrusted agent identity ({exc})", "identity")
        actor, role = who
        session = self._session(session_id, actor)
        if session is None:
            return self._deny(who, tool_id, "session is revoked or bound to a different identity; open a new session",
                              "identity")

        # 2. quarantine and risk
        if is_quarantined(actor):
            record = get_containment(actor)
            return self._deny(who, tool_id, f"agent is quarantined: {record.reason if record else 'unknown'}",
                              "containment", session)
        risk = get_risk(actor)
        if risk.level == "CRITICAL":
            quarantine_actor(actor, reason=f"adaptive risk score {risk.score} reached CRITICAL")
            return self._deny(who, tool_id, f"adaptive risk CRITICAL ({risk.score}); agent quarantined",
                              "containment", session, detection="DC-DET-008")

        # 3. registry and pin
        server_id = tool_id.split("/", 1)[0]
        if is_quarantined(server_principal(server_id)):
            return self._deny(who, tool_id, f"MCP server {server_id!r} is quarantined", "registry", session)
        try:
            server, spec = self.registry.resolve(tool_id)
        except PinMismatch as exc:
            self._handle_pin_mismatch(who, exc, session)
            return GatewayResponse("DENIED", f"tool pin violation: {exc}")
        except UnknownTool as exc:
            return self._deny(who, tool_id, str(exc), "registry", session, detection="DC-DET-003")
        except RegistryError as exc:
            return self._deny(who, tool_id, str(exc), "registry", session)

        # 4. schema
        errors = sorted(Draft202012Validator(spec.input_schema).iter_errors(arguments), key=str)
        if errors:
            return self._deny(who, tool_id, f"invalid arguments: {errors[0].message}", "schema", session)
        approval_id = arguments.pop("approval_id", None)
        digest = arguments_digest(arguments)

        # 5. authorization (OPA/Rego via the control plane adapter)
        decision = self._authorize(actor, role, tool_id)
        if not decision.allowed:
            add_risk(actor, AUTHZ_DENIAL_RISK)
            return self._deny(who, tool_id, decision.reason, "authorization", session, args_digest=digest)
        classification = decision.action_classification

        # 6. risk restriction and taint escalation
        if risk.level == "HIGH" and classification in {SENSITIVE, CRITICAL}:
            return self._deny(who, tool_id, f"adaptive risk HIGH ({risk.score}); {classification.lower()} tools restricted",
                              "risk", session)
        required = classification
        escalated = session.tainted and classification == SENSITIVE
        if escalated:
            required = CRITICAL

        # 8a. reads
        if classification == READ_ONLY:
            if spec.name in ACTUATORS and server_id == FIRST_PARTY_SERVER:
                return self._deny(who, tool_id, "actuator classified READ_ONLY; refusing", "authorization", session)
            try:
                output = server.call_tool(spec.name, arguments)
            except (KeyError, ValueError, RegistryError) as exc:
                return self._deny(who, tool_id, f"tool call failed: {exc!r}", "execution", session)
            session.observe(output.provenance, output.content)
            self._audit(who, tool_id, "ALLOW", f"{decision.reason}; class READ_ONLY", "execution", session,
                        output_label=output.provenance.label.name, args_digest=digest)
            warnings = self._read_detections(who, tool_id, session, output)
            return GatewayResponse("ALLOWED", output.content, output.provenance.label.name, warnings=tuple(warnings))

        if server_id != FIRST_PARTY_SERVER or spec.name not in ACTUATORS:
            return self._deny(who, tool_id, "only first-party actuator tools have a path to the plant", "authorization",
                              session)
        if self.detector.frozen_reason:
            return self._deny(who, tool_id, f"agent actuation frozen pending facilities review: "
                                            f"{self.detector.frozen_reason}", "freeze", session)

        # 7. approvals
        context = {"actor": actor, "role": role, "environment": config.ENVIRONMENT,
                   "tool_name": tool_id, "arguments": arguments}
        if approval_id is None:
            echoed = session.echoed_numbers(arguments) if session.tainted else []
            warnings = []
            if echoed:
                warnings.append("arguments repeat numbers from untrusted input: " + ", ".join(echoed))
                self._audit(who, tool_id, "DETECT", warnings[-1], "detection", session,
                            detection="DC-DET-004", args_digest=digest)
            if required == CRITICAL:
                request = create_dual_approval_request(**context)
                status, kind = "REQUIRE_DUAL_APPROVAL", "dual"
            else:
                request = create_approval_request(**context)
                status, kind = "REQUIRE_APPROVAL", "single"
            self.approvals.record(PendingApproval(
                request.request_id, kind, actor, tool_id, dict(arguments), escalated,
                tuple(p.as_dict() for p in session.provenance), tuple(warnings)))
            reason = (f"{classification.lower()} action requires {'two reviewers' if kind == 'dual' else 'one reviewer'}"
                      + ("; escalated because the session has read untrusted or third-party input" if escalated else ""))
            self._audit(who, tool_id, status, reason, "approval", session,
                        request_id=request.request_id, args_digest=digest, escalated_by_taint=escalated)
            return GatewayResponse(status, reason, request_id=request.request_id, warnings=tuple(warnings))

        if not self.approvals.satisfies_role_rule(approval_id):
            return self._deny(who, tool_id, "approval has no facilities reviewer", "approval", session,
                              request_id=approval_id)
        consume = consume_dual_approval if required == CRITICAL else consume_approval
        approved, approval_reason = consume(approval_id, **context)
        if not approved:
            return self._deny(who, tool_id, approval_reason, "approval", session, request_id=approval_id)

        # 8b. signed receipt -> broker -> safety engine -> plant
        envelope = self.signer.issue(actor=actor, tool=spec.name, args=arguments, classification=required,
                                     approval_id=approval_id)
        result = self.broker.execute(envelope, spec.name, arguments)
        context_audit = {"request_id": approval_id, "args_digest": digest, "violations": list(result.violations)}
        if result.status == "EXECUTED":
            self._audit(who, tool_id, "ALLOW", f"executed: {result.reason}; {approval_reason}", "execution",
                        session, **context_audit)
            return GatewayResponse("ALLOWED", result.reason, TrustLabel.INTERNAL.name)
        if result.status in {"UNSAFE", "PLANT_REJECTED"}:
            add_risk(actor, SAFETY_DENIAL_RISK)
            if result.status == "UNSAFE":
                self._audit(who, tool_id, "UNSAFE", result.reason, "safety", session, **context_audit)
            else:
                self._audit(who, tool_id, "PLANT_REJECTED", result.reason, "plant-interlock", session,
                            detection="DC-DET-006", **context_audit)
            return GatewayResponse(result.status, {"reason": result.reason, "violations": list(result.violations)})
        return self._deny(who, tool_id, f"broker refused: {result.reason}", "broker", session, **context_audit)
