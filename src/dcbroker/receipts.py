"""Signed execution receipts: the contract between gateway and broker.

The gateway signs a receipt after authorization and approval. The broker
verifies it with the public key only, so it can check receipts but never mint
them. A receipt binds one exact action (tool + argument digest), is
short-lived, and is single-use (nonce).
"""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, fields
import hashlib
import json
from pathlib import Path
import threading
import time
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


RECEIPT_VERSION = 1
MAX_TTL_SECONDS = 60
CLOCK_SKEW_SECONDS = 5


class ReceiptError(Exception):
    """The receipt must not be honored."""


def action_digest(arguments: dict[str, Any]) -> str:
    """SHA-256 over canonical JSON; identical to the control plane's arguments_digest."""
    canonical = json.dumps(arguments, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Receipt:
    actor: str
    tool: str
    args_digest: str
    classification: str
    approval_id: str
    nonce: str
    issued_at: float
    expires_at: float
    version: int = RECEIPT_VERSION

    def canonical(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":")).encode("utf-8")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _unb64(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def sign(receipt: Receipt, key: Ed25519PrivateKey) -> dict[str, Any]:
    return {"receipt": asdict(receipt), "signature": _b64(key.sign(receipt.canonical()))}


def load_private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{path} is not an Ed25519 private key")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError(f"{path} is not an Ed25519 public key")
    return key


def write_key_pair(directory: Path) -> tuple[Path, Path]:
    """Generate a signing key (gateway) and verify key (broker)."""
    directory.mkdir(parents=True, exist_ok=True)
    private = Ed25519PrivateKey.generate()
    signing, verify = directory / "receipt-signing.pem", directory / "receipt-verify.pem"
    signing.write_bytes(private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
    signing.chmod(0o600)
    verify.write_bytes(private.public_key().public_bytes(serialization.Encoding.PEM,
                                                         serialization.PublicFormat.SubjectPublicKeyInfo))
    return signing, verify


class ReceiptVerifier:
    def __init__(self, public_key: Ed25519PublicKey, *, clock: Callable[[], float] = time.time):
        self._key = public_key
        self._clock = clock
        self._used: dict[str, float] = {}
        self._lock = threading.Lock()

    def verify(self, envelope: Any, tool: str, arguments: dict[str, Any]) -> Receipt:
        receipt = self._parse(envelope)
        try:
            self._key.verify(_unb64(str(envelope["signature"])), receipt.canonical())
        except (InvalidSignature, ValueError, TypeError) as exc:
            raise ReceiptError("receipt signature is invalid") from exc

        now = self._clock()
        if receipt.version != RECEIPT_VERSION:
            raise ReceiptError("unsupported receipt version")
        if receipt.expires_at - receipt.issued_at > MAX_TTL_SECONDS:
            raise ReceiptError("receipt lifetime exceeds the maximum")
        if receipt.issued_at > now + CLOCK_SKEW_SECONDS:
            raise ReceiptError("receipt is issued in the future")
        if now > receipt.expires_at:
            raise ReceiptError("receipt has expired")
        if receipt.tool != tool or receipt.args_digest != action_digest(arguments):
            raise ReceiptError("receipt does not match the requested action")

        with self._lock:
            self._used = {n: exp for n, exp in self._used.items() if exp >= now}
            if receipt.nonce in self._used:
                raise ReceiptError("receipt has already been used")
            self._used[receipt.nonce] = receipt.expires_at
        return receipt

    @staticmethod
    def _parse(envelope: Any) -> Receipt:
        if not isinstance(envelope, dict) or set(envelope) != {"receipt", "signature"}:
            raise ReceiptError("malformed receipt envelope")
        body = envelope["receipt"]
        expected = {f.name for f in fields(Receipt)}
        if not isinstance(body, dict) or set(body) != expected:
            raise ReceiptError("malformed receipt")
        try:
            return Receipt(
                actor=str(body["actor"]), tool=str(body["tool"]), args_digest=str(body["args_digest"]),
                classification=str(body["classification"]), approval_id=str(body["approval_id"]),
                nonce=str(body["nonce"]), issued_at=float(body["issued_at"]),
                expires_at=float(body["expires_at"]), version=int(body["version"]),
            )
        except (TypeError, ValueError) as exc:
            raise ReceiptError("malformed receipt") from exc
