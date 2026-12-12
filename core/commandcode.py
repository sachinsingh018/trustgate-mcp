"""Minimal OpenAI-compatible Command Code chat client routed through the egress proxy.

The API key never leaves the vault: the DNS-pinned `EgressProxy` attaches it
host-side, and only to the origin the `commandcode` secret is bound to. Every
failure (missing key, SSRF refusal, timeout, non-2xx, malformed body) raises
`CommandCodeError` with a bounded, secret-free reason so callers fail closed.
"""

from __future__ import annotations

from typing import Any

from core.config import get_settings
from core.egress import EgressError, EgressProxy
from core.ssrf import Resolver, SSRFBlocked, system_resolver
from core.vault import SecretVault

SECRET_NAME = "commandcode"
MAX_RESPONSE_BYTES = 512 * 1024


class CommandCodeError(Exception):
    """A Command Code call could not produce a usable answer; the reason is secret-free."""


class CommandCodeClient:
    """Chat completions against `COMMANDCODE_BASE_URL` with a per-client wall timeout."""

    def __init__(
        self,
        vault: SecretVault,
        *,
        timeout: float,
        base_url: str | None = None,
        model: str | None = None,
        resolver: Resolver = system_resolver,
        egress: EgressProxy | None = None,
    ) -> None:
        settings = get_settings()
        self.base_url = (base_url or settings.commandcode_base_url).rstrip("/")
        self.model = model or settings.commandcode_model
        self.timeout = float(timeout)
        self._vault = vault
        self._owns_egress = egress is None
        self._egress = egress or EgressProxy(
            vault, resolver=resolver, timeout=self.timeout, max_response_bytes=MAX_RESPONSE_BYTES
        )

    @property
    def configured(self) -> bool:
        """True only when the key is loaded and bound to the configured base URL origin."""

        return self._vault.allows(SECRET_NAME, f"{self.base_url}/chat/completions")

    def chat(
        self,
        messages: list[dict[str, Any]],
        *,
        tools: list[dict[str, Any]] | None = None,
        temperature: float = 0.0,
        max_tokens: int = 512,
        response_format: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Return the first choice's `message` object, or raise `CommandCodeError`."""

        if not self.configured:
            raise CommandCodeError("command code api key is not configured")
        body: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        if response_format is not None:
            body["response_format"] = response_format
        try:
            response = self._egress.request(
                "POST",
                f"{self.base_url}/chat/completions",
                secret_name=SECRET_NAME,
                headers={"Accept": "application/json"},
                json=body,
            )
        except SSRFBlocked as exc:
            raise CommandCodeError(f"command code egress blocked: {exc.rule_id}") from None
        except EgressError as exc:
            raise CommandCodeError(
                "command code request timed out" if "timed out" in str(exc) else "command code request failed"
            ) from None
        if response.status_code // 100 != 2:
            raise CommandCodeError(f"command code http status {response.status_code}")
        try:
            payload = response.json()
            message = payload["choices"][0]["message"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise CommandCodeError("command code returned an invalid payload") from None
        if not isinstance(message, dict):
            raise CommandCodeError("command code returned an invalid payload")
        return message

    def close(self) -> None:
        if self._owns_egress:
            self._egress.close()
