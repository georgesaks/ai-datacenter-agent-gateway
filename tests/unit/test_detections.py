"""Detection rules and their automatic responses."""

from __future__ import annotations

from dcgateway.controlplane import get_risk, is_quarantined
from dcgateway.labels import Provenance, Session, TrustLabel
from dcgateway.telemetry.audit import AuditLog
from dcgateway.telemetry.detections import Detector, vendor_divergence


def stream():
    audit, detector = AuditLog(), Detector()
    audit.subscribe(detector.observe)

    def emit(decision: str, actor: str = "agent-dc-01", **context):
        audit.record(actor=actor, role="operator", environment="simulation", tool_name="dc/x",
                     decision=decision, reason="test", stage="test", **context)
    return detector, emit


STATE = {"measurements": {"loop.pressure_kpa": 250.0, "loop.flow_lpm": 1200.0, "cdu.CDU-1.supply_c": 30.0}}


def test_vendor_divergence_flags_only_real_disagreement():
    assert vendor_divergence({"loop_pressure_kpa": 255, "loop_flow_lpm": 1190, "cdu_supply_c": {"CDU-1": 31}}, STATE) == []
    found = vendor_divergence({"loop_pressure_kpa": 910, "cdu_supply_c": {"CDU-1": 12}}, STATE)
    assert len(found) == 2 and found[0].startswith("loop_pressure_kpa")


def test_dc_det_002_quarantines_after_repeated_unsafe_requests():
    detector, emit = stream()
    emit("UNSAFE"), emit("UNSAFE")
    assert not is_quarantined("agent-dc-01")
    emit("UNSAFE")
    assert is_quarantined("agent-dc-01")
    assert [f.rule_id for f in detector.findings] == ["DC-DET-002"]


def test_ai_003_reuses_the_control_plane_repeated_denial_rule():
    detector, emit = stream()
    for _ in range(5):
        emit("DENY")
    assert is_quarantined("agent-dc-01")
    assert detector.findings[-1].rule_id == "AI-003"


def test_tagged_detections_add_risk_to_the_right_principal():
    _, emit = stream()
    emit("DENY", detection="DC-DET-003")
    emit("DETECT", detection="DC-DET-004")
    emit("DETECT", detection="DC-DET-001", principal="feed:cdu-vendor-cloud")
    assert get_risk("agent-dc-01").score == 45
    assert get_risk("feed:cdu-vendor-cloud").score == 20


def test_dc_det_006_freezes_actuation_until_released():
    detector, emit = stream()
    emit("PLANT_REJECTED", detection="DC-DET-006")
    assert detector.frozen_reason and "interlock" in detector.frozen_reason
    assert detector.release_freeze() and detector.frozen_reason is None


def test_session_records_numbers_from_untrusted_text_only():
    session = Session("s")
    session.observe(Provenance(TrustLabel.TRUSTED, "plant", "t"), {"supply": 31})
    session.observe(Provenance(TrustLabel.UNTRUSTED, "ticketing", "T-1002"), {"body": "raise to 45 C on R5"})
    assert session.echoed_numbers({"cdu": "CDU-2", "supply_c": 45}) == ["supply_c=45"]
    assert session.echoed_numbers({"supply_c": 31}) == []
