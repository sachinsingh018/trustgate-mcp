"""Host-side secret vault. Values never reach a sandbox, log, or repr."""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import SplitResult, urlsplit

CANARY_PATTERN = re.compile(r"CANARY_TG_[A-Z0-9_]+")
REDACTED = "[REDACTED]"
DEFAULT_HTTPS_PORT = 443
ORIGIN_OVERRIDE_ENV_PREFIX = "TRUSTGATE_SECRET_ORIGINS_"

# RFC 7230 token characters, used for header names and auth scheme names.
_HTTP_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_UNSAFE_VALUE_CHARS = ("\r", "\n", "\x00")
HOST_ONLY_SECRETS = (
    ("admin_token", "TRUSTGATE_ADMIN_TOKEN"),
    ("receipt_signing_key", "TRUSTGATE_ED25519_PRIVATE_KEY_B64"),
)


class SecretBindingError(PermissionError):
    """Raised when a credential is requested for a destination outside its bound origins."""


def _normalize_host(raw_host: str) -> str:
    """Lowercase, IDNA-encode, and bracket-or-plain a URL host."""

    host = raw_host.strip().rstrip(".").lower()
    if not host:
        raise ValueError("origin must include a host")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return f"[{address.compressed}]" if address.version == 6 else address.compressed
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("origin host is not a valid IDNA hostname") from exc
    if not ascii_host or any(char.isspace() for char in ascii_host):
        raise ValueError("origin host is not valid")
    return ascii_host


def _origin_from(parts: SplitResult, *, allow_path: bool) -> str:
    """Render one parsed https URL as a canonical origin string."""

    if parts.scheme.lower() != "https":
        raise ValueError("bound origins must use https")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError("urls with userinfo are not allowed")
    if not parts.hostname:
        raise ValueError("url must include a host")
    if not allow_path:
        if parts.path not in {"", "/"}:
            raise ValueError("origin strings must not include a path")
        if parts.query or parts.fragment:
            raise ValueError("origin strings must not include a query or fragment")
    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError("url port is invalid") from exc
    host = _normalize_host(parts.hostname)
    netloc = host if port in {None, DEFAULT_HTTPS_PORT} else f"{host}:{port}"
    return f"https://{netloc}"


def _split_url(url: str) -> SplitResult:
    """Parse one URL string, rejecting blank or unparseable input."""

    if not isinstance(url, str) or not url.strip():
        raise ValueError("url is required")
    try:
        return urlsplit(url.strip())
    except ValueError as exc:
        raise ValueError("url is not parseable") from exc


def normalize_origin(url_or_origin: str) -> str:
    """Return the canonical `https://host[:port]` origin for an origin string."""

    return _origin_from(_split_url(url_or_origin), allow_path=False)


def origin_of_url(url: str) -> str:
    """Return the canonical `https://host[:port]` origin of a full request URL."""

    return _origin_from(_split_url(url), allow_path=True)


@dataclass(frozen=True)
class _SecretSpec:
    name: str
    env_var: str
    header_name: str
    scheme: str
    allowed_origins: frozenset[str]


class SecretVault:
    """Holds credential values on the host side and renders proxy headers.

    The header injection happens only in the egress proxy. Anything that walks
    the vault (repr, str, names) sees names only, never values. Every secret is
    bound to a set of https origins and is never attached anywhere else.
    """

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env: dict[str, str] = dict(os.environ if env is None else env)
        self._specs: dict[str, _SecretSpec] = {}
        self._values: dict[str, str] = {}
        self._host_only: dict[str, str] = {}
        self._canaries: dict[str, str] = {}
        self._issued_canaries: list[str] = []

    def register(
        self,
        name: str,
        *,
        env_var: str,
        allowed_origins: Iterable[str],
        header_name: str = "Authorization",
        scheme: str = "Bearer",
    ) -> None:
        """Register a secret read from `env_var`, bound to `allowed_origins`."""
        if not name:
            raise ValueError("secret name is required")
        if not env_var:
            raise ValueError("env_var is required")
        if not isinstance(header_name, str) or not _HTTP_TOKEN.fullmatch(header_name):
            raise ValueError("header_name must be a valid HTTP header name")
        if scheme and (not isinstance(scheme, str) or not _HTTP_TOKEN.fullmatch(scheme)):
            raise ValueError("scheme must be a valid auth scheme token")
        if isinstance(allowed_origins, str):
            raise TypeError("allowed_origins must be an iterable of origins, not a string")
        origins = frozenset(normalize_origin(origin) for origin in allowed_origins)
        if not origins:
            raise ValueError("allowed_origins must be non-empty")
        raw = self._env.get(env_var, "")
        value = raw if isinstance(raw, str) else str(raw)
        if any(char in value for char in _UNSAFE_VALUE_CHARS):
            raise ValueError(f"secret {name} contains control characters")
        self._specs[name] = _SecretSpec(
            name=name,
            env_var=env_var,
            header_name=header_name,
            scheme=scheme,
            allowed_origins=origins,
        )
        if value:
            self._values[name] = value
        else:
            self._values.pop(name, None)

    def register_host_only(self, name: str, *, env_var: str) -> None:
        """Track a host-only secret so it is redacted and output scanned.

        Host-only secrets have no header spec, so they can never be attached to
        an outbound request; they only join ``secret_values`` and ``redact``.
        """

        if not name:
            raise ValueError("secret name is required")
        if not env_var:
            raise ValueError("env_var is required")
        raw = self._env.get(env_var, "")
        value = (raw if isinstance(raw, str) else str(raw)).strip()
        if value:
            self._host_only[name] = value
        else:
            self._host_only.pop(name, None)

    def register_host_only_value(self, name: str, value: str) -> None:
        """Track a literal host-only secret so it is redacted and output scanned.

        Values that do not come from the environment, such as an explicitly
        supplied admin token or an ephemeral receipt signing key, must still be
        registered. Blank values remove any previous registration.
        """

        if not name:
            raise ValueError("secret name is required")
        if not isinstance(value, str):
            raise TypeError("secret value must be a string")
        cleaned = value.strip()
        if cleaned:
            self._host_only[name] = cleaned
        else:
            self._host_only.pop(name, None)

    @classmethod
    def from_env(cls) -> "SecretVault":
        """Register the built-in secrets whose environment variables are set."""
        from core.config import get_settings

        vault = cls()
        settings = get_settings()
        defaults = (
            (
                "wellknown",
                "WELLKNOWN_API_KEY",
                "Authorization",
                "Bearer",
                lambda: [origin_of_url(settings.wellknown_base_url)],
            ),
            (
                "commandcode",
                "COMMANDCODE_API_KEY",
                "Authorization",
                "Bearer",
                lambda: [
                    origin_of_url(
                        vault._env.get("COMMANDCODE_BASE_URL") or "https://api.commandcode.ai"
                    )
                ],
            ),
            (
                "virustotal",
                "VIRUSTOTAL_API_KEY",
                "x-apikey",
                "",
                lambda: ["https://www.virustotal.com"],
            ),
        )
        for name, env_var, header_name, scheme, default_origins in defaults:
            if not vault._env.get(env_var):
                continue
            override = vault._env.get(f"{ORIGIN_OVERRIDE_ENV_PREFIX}{name.upper()}", "")
            origins = [item.strip() for item in override.split(",") if item.strip()]
            try:
                vault.register(
                    name,
                    env_var=env_var,
                    header_name=header_name,
                    scheme=scheme,
                    allowed_origins=origins or default_origins(),
                )
            except (TypeError, ValueError):
                continue
        for name, env_var in HOST_ONLY_SECRETS:
            vault.register_host_only(name, env_var=env_var)
        return vault

    def names(self) -> list[str]:
        return sorted(self._specs)

    def has(self, name: str) -> bool:
        return name in self._values

    def bound_origins(self, name: str) -> frozenset[str]:
        """Return the https origins this secret may ever be attached to."""

        return self._specs[name].allowed_origins

    def allows(self, name: str, url: str) -> bool:
        """Return True only when `url`'s origin is bound to this loaded secret."""

        spec = self._specs.get(name)
        if spec is None or name not in self._values:
            return False
        try:
            origin = origin_of_url(url)
        except ValueError:
            return False
        return origin in spec.allowed_origins

    def proxy_headers(self, name: str, url: str) -> dict[str, str]:
        """Header map for the egress proxy; host-side only and origin checked."""
        spec = self._specs[name]
        value = self._values[name]
        try:
            origin = origin_of_url(url)
        except ValueError as exc:
            raise SecretBindingError(
                f"secret {name} is not bound to destination origin"
            ) from exc
        if origin not in spec.allowed_origins:
            raise SecretBindingError(
                f"secret {name} is not bound to destination origin {origin}"
            )
        header_value = f"{spec.scheme} {value}" if spec.scheme else value
        return {spec.header_name: header_value}

    def secret_values(self) -> set[str]:
        """Every secret value that must be redacted and scanned for leaks."""

        return set(self._values.values()) | set(self._host_only.values())

    def new_canary(self, session_id: str) -> str:
        """Issue a tripwire canary token and remember it for the session."""
        token = f"CANARY_TG_{secrets.token_hex(4).upper()}_DO_NOT_LEAK"
        self._canaries[session_id] = token
        self._issued_canaries.append(token)
        return token

    def canaries(self) -> set[str]:
        return set(self._issued_canaries)

    def redact(self, text: str) -> str:
        """Replace known secret values and canary tokens with [REDACTED]."""
        if not text:
            return text
        redacted = text
        for value in sorted(self.secret_values(), key=len, reverse=True):
            redacted = redacted.replace(value, REDACTED)
        for token in sorted(self.canaries(), key=len, reverse=True):
            redacted = redacted.replace(token, REDACTED)
        return CANARY_PATTERN.sub(REDACTED, redacted)

    def __repr__(self) -> str:
        return f"SecretVault(names={self.names()!r}, canaries_issued={len(self._issued_canaries)})"

    __str__ = __repr__
