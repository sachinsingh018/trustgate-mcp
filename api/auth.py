"""Admin bearer authentication with constant-time token comparison."""

from __future__ import annotations

import hashlib
import hmac

from fastapi import HTTPException, Request

BEARER_SCHEME = "bearer"


def _unauthorized() -> HTTPException:
    return HTTPException(
        status_code=401,
        detail="unauthorized",
        headers={"WWW-Authenticate": "Bearer"},
    )


def reviewer_identity(token: str) -> str:
    """Stable, non-reversible reviewer id derived from the presented token."""
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    return "admin-" + digest[:8]


def _expected_admin_token(request: Request) -> str:
    gateway = getattr(request.app.state, "gateway", None)
    token = getattr(gateway, "admin_token", "")
    return token if isinstance(token, str) else ""


def _presented_token(request: Request) -> str:
    header = request.headers.get("authorization")
    if not header:
        raise _unauthorized()
    scheme, separator, credentials = header.partition(" ")
    credentials = credentials.strip()
    if not separator or scheme.lower() != BEARER_SCHEME or not credentials:
        raise _unauthorized()
    return credentials


def require_admin(request: Request) -> str:
    """FastAPI dependency: 401 unless a valid admin bearer token is presented.

    An empty configured token always rejects (fail closed).
    """
    expected = _expected_admin_token(request)
    presented = _presented_token(request)
    if not expected:
        raise _unauthorized()
    if not hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8")):
        raise _unauthorized()
    return reviewer_identity(presented)
