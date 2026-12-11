"""Ed25519 execution receipts, their SQLite store, and Rekor anchor checks."""

from __future__ import annotations

import base64
import binascii
import hashlib
import sqlite3
import threading
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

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
