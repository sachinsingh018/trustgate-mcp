"""Ed25519 execution receipts, their SQLite store, and Rekor anchor checks."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import sqlite3
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import Field

from core.audit import canonical_json
from core.models import StrictModel

CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS receipts (
    receipt_id TEXT PRIMARY KEY,
    record_json TEXT NOT NULL,
    created_at TEXT NOT NULL
)
"""

OFFLINE_REASON = "rekor anchor not yet available"

WELLKNOWN_RECEIPT_VERSION = "1"
WELLKNOWN_CAPABILITY = "security.mcp-firewall"
WELLKNOWN_AGENT_ID_ENV = "WELLKNOWN_AGENT_ID"
DEFAULT_WELLKNOWN_AGENT_ID = "ag_trustgate_unclaimed"
WellknownOutcome = Literal["completed", "failed", "cancelled", "disputed"]
# TrustGate verdict -> Wellknown task outcome. Anything unknown is "failed".
_WELLKNOWN_OUTCOMES: dict[str, WellknownOutcome] = {
    "allow": "completed",
    "block": "cancelled",
    "pause_for_review": "disputed",
}
_SHA256_PREFIXED = re.compile(r"^sha256:[0-9a-f]{64}$")
_NONCE = re.compile(r"^[0-9a-f]{8,}$")
_B64URL_NOPAD = re.compile(r"^[A-Za-z0-9_-]+$")


class ReceiptRecord(StrictModel):
    receipt_id: str
    input_hash: str
    output_hash: str
    outcome: str
    signature_b64: str
    public_key_b64: str
    wellknown_receipt_id: str | None = None
    rekor_verified: bool = False
    created_at: str


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _b64decode(value: str, what: str) -> bytes:
    """Base64 decode that accepts standard and unpadded input, rejects junk."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} must be base64 encoded")
    text = value.strip()
    text += "=" * (-len(text) % 4)
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{what} must be base64 encoded") from exc


def _load_private_key(private_key_b64: str) -> Ed25519PrivateKey:
    raw = _b64decode(private_key_b64, "private key")
    if len(raw) != 32:
        raise ValueError("private key must be 32 raw bytes")
    return Ed25519PrivateKey.from_private_bytes(raw)


def sha256_prefixed(obj: Any) -> str:
    """`sha256:` plus the hex digest of the canonical JSON encoding of `obj`."""
    return "sha256:" + hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def canonical_receipt_v1(record: ReceiptRecord) -> bytes:
    """Canonical v1 receipt bytes signed by Ed25519 (camelCase keys, sorted)."""
    body = {
        "v": 1,
        "receiptId": record.receipt_id,
        "inputHash": record.input_hash,
        "outputHash": record.output_hash,
        "outcome": record.outcome,
        "createdAt": record.created_at,
        "publicKey": record.public_key_b64,
    }
    return canonical_json(body).encode("utf-8")


def verify_receipt_record(record: ReceiptRecord) -> bool:
    """Verify the record signature with the embedded public key; never raises."""
    try:
        public_key = Ed25519PublicKey.from_public_bytes(
            _b64decode(record.public_key_b64, "public key")
        )
        signature = _b64decode(record.signature_b64, "signature")
        public_key.verify(signature, canonical_receipt_v1(record))
        return True
    except Exception:
        return False


class WellknownTask(StrictModel):
    description: str = Field(min_length=1, max_length=500)
    capability: str = Field(min_length=1, max_length=128)
    inputHash: str = Field(pattern=_SHA256_PREFIXED.pattern)
    outputHash: str = Field(pattern=_SHA256_PREFIXED.pattern)


class WellknownParty(StrictModel):
    agentId: str = Field(min_length=1, max_length=128)


class WellknownTimeline(StrictModel):
    requestedAt: str
    acceptedAt: str
    completedAt: str


class WellknownReceiptBody(StrictModel):
    """Wellknown signed task receipt body, spec version 1."""

    version: Literal["1"]
    nonce: str = Field(pattern=_NONCE.pattern)
    task: WellknownTask
    requester: WellknownParty
    provider: WellknownParty
    timeline: WellknownTimeline
    outcome: WellknownOutcome


class WellknownReceiptEnvelope(StrictModel):
    body: WellknownReceiptBody
    requesterSignature: str = Field(pattern=_B64URL_NOPAD.pattern)


def b64url_nopad(data: bytes) -> str:
    """Base64url without `=` padding (RFC 4648 section 5)."""

    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or not _B64URL_NOPAD.fullmatch(value):
        raise ValueError("signature must be unpadded base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def wellknown_v1_digest_hex(body: dict[str, Any]) -> str:
    """SHA-256 hex digest of the canonical JSON body (recursively sorted keys, `,`/`:`)."""

    return hashlib.sha256(canonical_json(body).encode("utf-8")).hexdigest()


def wellknown_outcome(trustgate_outcome: str) -> WellknownOutcome:
    return _WELLKNOWN_OUTCOMES.get(trustgate_outcome, "failed")


def _wellknown_ag_id(raw: str) -> str:
    """Normalize an agent identifier to Wellknown's required `ag_` prefix."""

    cleaned = raw.strip()
    if not cleaned:
        return DEFAULT_WELLKNOWN_AGENT_ID
    if cleaned.startswith("ag_"):
        return cleaned
    sanitized = re.sub(r"[^A-Za-z0-9_]", "_", cleaned)
    return f"ag_{sanitized}"


def wellknown_agent_id() -> str:
    """Requester agent id from `WELLKNOWN_AGENT_ID`, or the TrustGate fallback."""

    raw = os.environ.get(WELLKNOWN_AGENT_ID_ENV, "").strip()
    return _wellknown_ag_id(raw) if raw else DEFAULT_WELLKNOWN_AGENT_ID


def verify_wellknown_v1_envelope(envelope: dict[str, Any], public_key_b64: str) -> bool:
    """Verify a v1 envelope: Ed25519 over the ASCII hex digest of the canonical body; never raises."""

    try:
        parsed = WellknownReceiptEnvelope.model_validate(envelope)
        public_key = Ed25519PublicKey.from_public_bytes(_b64decode(public_key_b64, "public key"))
        signature = _b64url_decode(parsed.requesterSignature)
        digest_hex = wellknown_v1_digest_hex(parsed.body.model_dump(mode="json"))
        public_key.verify(signature, digest_hex.encode("ascii"))
        return True
    except Exception:
        return False


class ReceiptSigner:
    """Signs canonical v1 receipts; ephemeral key when no key is provided."""

    def __init__(self, private_key_b64: str | None = None) -> None:
        self._private_key = (
            Ed25519PrivateKey.generate() if private_key_b64 is None else _load_private_key(private_key_b64)
        )
        self._private_key_b64: str = base64.b64encode(
            self._private_key.private_bytes_raw()
        ).decode("ascii")
        self.public_key_b64: str = base64.b64encode(
            self._private_key.public_key().public_bytes_raw()
        ).decode("ascii")

    def private_key_b64(self) -> str:
        """Return the raw 32-byte Ed25519 seed as base64 for host-side redaction.

        This is key material. Callers must register it as a host-only secret and
        must never expose it to a sandbox, log, or API response.
        """

        return self._private_key_b64

    def sign(self, input_obj: Any, output_obj: Any, outcome: str) -> ReceiptRecord:
        record = ReceiptRecord(
            receipt_id="rcpt_" + uuid.uuid4().hex,
            input_hash=sha256_prefixed(input_obj),
            output_hash=sha256_prefixed(output_obj),
            outcome=outcome,
            signature_b64="",
            public_key_b64=self.public_key_b64,
            wellknown_receipt_id=None,
            rekor_verified=False,
            created_at=_utc_now(),
        )
        signature = self._private_key.sign(canonical_receipt_v1(record))
        return record.model_copy(update={"signature_b64": base64.b64encode(signature).decode("ascii")})

    @staticmethod
    def verify(record: ReceiptRecord) -> bool:
        return verify_receipt_record(record)

    def to_wellknown_v1_envelope(
        self,
        record: ReceiptRecord,
        *,
        description: str,
        provider_agent_id: str,
        requester_agent_id: str | None = None,
        requested_at: str | None = None,
        accepted_at: str | None = None,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        """Build a signed Wellknown v1 task receipt envelope for `record`.

        The local `ReceiptRecord` signature is untouched; this signs a separate
        Wellknown body: Ed25519 over `sha256(canonical_json(body)).hexdigest()`
        as ASCII bytes, encoded as unpadded base64url.
        """

        if record.public_key_b64 != self.public_key_b64:
            raise ValueError("record was not signed by this signer")
        completed_at = record.created_at
        body = WellknownReceiptBody(
            version=WELLKNOWN_RECEIPT_VERSION,
            nonce=nonce if nonce is not None else uuid.uuid4().hex,
            task=WellknownTask(
                description=description,
                capability=WELLKNOWN_CAPABILITY,
                inputHash=record.input_hash,
                outputHash=record.output_hash,
            ),
            requester=WellknownParty(agentId=_wellknown_ag_id(requester_agent_id) if requester_agent_id else wellknown_agent_id()),
            provider=WellknownParty(agentId=_wellknown_ag_id(provider_agent_id)),
            timeline=WellknownTimeline(
                requestedAt=requested_at or completed_at,
                acceptedAt=accepted_at or requested_at or completed_at,
                completedAt=completed_at,
            ),
            outcome=wellknown_outcome(record.outcome),
        ).model_dump(mode="json")
        digest_hex = wellknown_v1_digest_hex(body)
        signature = self._private_key.sign(digest_hex.encode("ascii"))
        return {"body": body, "requesterSignature": b64url_nopad(signature)}


class ReceiptStore:
    """SQLite persistence for signed receipt records."""

    def __init__(self, db_path: str | Path) -> None:
        raw = str(db_path)
        if raw != ":memory:":
            path = Path(db_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            raw = str(path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(raw, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute(CREATE_TABLE_SQL)

    def save(self, record: ReceiptRecord) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO receipts (receipt_id, record_json, created_at)"
                " VALUES (?, ?, ?)",
                (record.receipt_id, record.model_dump_json(), record.created_at),
            )

    def get(self, receipt_id: str) -> ReceiptRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT record_json FROM receipts WHERE receipt_id = ?", (receipt_id,)
            ).fetchone()
        if row is None:
            return None
        return ReceiptRecord.model_validate_json(str(row["record_json"]))

    def update_wellknown(self, receipt_id: str, wellknown_receipt_id: str) -> None:
        record = self.get(receipt_id)
        if record is None:
            raise KeyError(receipt_id)
        self.save(record.model_copy(update={"wellknown_receipt_id": wellknown_receipt_id}))

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class RekorVerifier:
    """Anchors receipts against a Sigstore Rekor / Wellknown transparent log.

    The live Rekor/Wellknown lookup is not wired up yet, so the verifier fails
    closed unless an `anchor_lookup` callable confirms the Wellknown receipt id.
    `verify` never raises.
    """

    def __init__(
        self,
        transport: httpx.BaseTransport | None = None,
        offline: bool = False,
        *,
        anchor_lookup: Callable[[str], bool] | None = None,
    ) -> None:
        self.transport = transport
        self.offline = offline
        self.anchor_lookup = anchor_lookup

    def verify(self, record: ReceiptRecord) -> tuple[bool, str]:
        try:
            if self.offline:
                return (False, OFFLINE_REASON)
            anchor_id = getattr(record, "wellknown_receipt_id", None)
            lookup = self.anchor_lookup
            if not anchor_id or lookup is None:
                return (False, OFFLINE_REASON)
            if lookup(anchor_id):
                return (True, "rekor anchor verified")
            return (False, "rekor anchor not found")
        except Exception:
            return (False, "rekor anchor lookup failed")
