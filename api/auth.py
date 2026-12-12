"""Admin bearer authentication with constant-time token comparison."""

from __future__ import annotations

import hashlib
import hmac

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

_bearer = HTTPBearer(scheme_name="BearerAuth", auto_error=False)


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


def require_admin(
    request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)
) -> str:
    """FastAPI dependency: 401 unless a valid admin bearer token is presented.

    An empty configured token always rejects (fail closed).
    """
    expected = _expected_admin_token(request)
    if credentials is None or not expected or expected == "change-me-local-dev":
        raise _unauthorized()
    presented = credentials.credentials.strip()
    if not hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8")):
        raise _unauthorized()
    return reviewer_identity(presented)
