"""Signed execution receipts (R2): what the broker will and will not honor."""

from __future__ import annotations

from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from dcbroker.receipts import Receipt, ReceiptError, ReceiptVerifier, action_digest, sign
from dcgateway.broker_client import ReceiptSigner
from dcgateway.controlplane import arguments_digest


ARGS = {"cdu": "CDU-1", "supply_c": 28}


class Clock:
    def __init__(self, now: float = 1_000_000.0):
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def key():
    return Ed25519PrivateKey.generate()


def receipt(**overrides) -> Receipt:
    base = Receipt(actor="agent-dc-01", tool="set_cooling_setpoint", args_digest=action_digest(ARGS),
                   classification="SENSITIVE", approval_id="apr_0123456789abcdef", nonce="n-1",
                   issued_at=1_000_000.0, expires_at=1_000_030.0)
    return replace(base, **overrides)


def test_digest_matches_the_control_plane_binding():
    assert action_digest(ARGS) == arguments_digest(ARGS)


def test_valid_receipt_is_honored_once(key):
    verifier = ReceiptVerifier(key.public_key(), clock=Clock())
    envelope = sign(receipt(), key)
    assert verifier.verify(envelope, "set_cooling_setpoint", ARGS).nonce == "n-1"
    with pytest.raises(ReceiptError, match="already been used"):
        verifier.verify(envelope, "set_cooling_setpoint", ARGS)


def test_receipt_signed_by_another_key_is_rejected(key):
    verifier = ReceiptVerifier(key.public_key(), clock=Clock())
    with pytest.raises(ReceiptError, match="signature"):
        verifier.verify(sign(receipt(), Ed25519PrivateKey.generate()), "set_cooling_setpoint", ARGS)


def test_edited_receipt_body_breaks_the_signature(key):
    verifier = ReceiptVerifier(key.public_key(), clock=Clock())
    envelope = sign(receipt(), key)
    envelope["receipt"]["classification"] = "READ_ONLY"
    with pytest.raises(ReceiptError, match="signature"):
        verifier.verify(envelope, "set_cooling_setpoint", ARGS)


@pytest.mark.parametrize("tool,args", [
    ("set_cooling_setpoint", {"cdu": "CDU-1", "supply_c": 45}),
    ("set_pump_speed", ARGS),
])
def test_receipt_is_bound_to_the_exact_action(key, tool, args):
    verifier = ReceiptVerifier(key.public_key(), clock=Clock())
    with pytest.raises(ReceiptError, match="does not match"):
        verifier.verify(sign(receipt(), key), tool, args)


def test_expired_future_and_long_lived_receipts_are_rejected(key):
    clock = Clock(1_000_031.0)
    verifier = ReceiptVerifier(key.public_key(), clock=clock)
    with pytest.raises(ReceiptError, match="expired"):
        verifier.verify(sign(receipt(nonce="a"), key), "set_cooling_setpoint", ARGS)
    clock.now = 999_000.0
    with pytest.raises(ReceiptError, match="future"):
        verifier.verify(sign(receipt(nonce="b"), key), "set_cooling_setpoint", ARGS)
    clock.now = 1_000_000.0
    with pytest.raises(ReceiptError, match="lifetime"):
        verifier.verify(sign(receipt(nonce="c", expires_at=1_003_600.0), key), "set_cooling_setpoint", ARGS)


@pytest.mark.parametrize("envelope", [None, {}, {"receipt": {}}, {"receipt": {"actor": "x"}, "signature": "AA"},
                                      {"receipt": {}, "signature": "AA", "extra": 1}])
def test_malformed_envelopes_are_rejected(key, envelope):
    with pytest.raises(ReceiptError):
        ReceiptVerifier(key.public_key(), clock=Clock()).verify(envelope, "set_cooling_setpoint", ARGS)


def test_gateway_signer_produces_receipts_the_broker_accepts(key):
    envelope = ReceiptSigner(key).issue(actor="agent-dc-01", tool="set_cooling_setpoint", args=ARGS,
                                        classification="SENSITIVE", approval_id="apr_0123456789abcdef")
    verified = ReceiptVerifier(key.public_key()).verify(envelope, "set_cooling_setpoint", ARGS)
    assert verified.expires_at - verified.issued_at == 30
