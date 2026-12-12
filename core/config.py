"""Environment-driven settings. Never logs or returns secret values."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VERSION = "0.1.0"

def load_host_environment() -> None:
    """Load deployment defaults at host startup, never on a sandbox module import."""
    load_dotenv(PROJECT_ROOT / ".env", override=False)


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _port() -> int:
    """PORT as a TCP port; empty, non-numeric, or out-of-range values fall back to 8000."""
    try:
        value = int(_env("PORT"))
    except ValueError:
        return 8000
    return value if 1 <= value <= 65535 else 8000


DEFAULT_COMMANDCODE_BASE_URL = "https://api.commandcode.ai/provider/v1"
DEFAULT_COMMANDCODE_MODEL = "deepseek/deepseek-v4.1-flash-fast"
_TRUE = {"1", "true", "yes", "on"}


def _llm_checker_explicit() -> bool:
    """True only when LLM_CHECKER_ENABLED is set to a truthy value."""
    return _env("LLM_CHECKER_ENABLED").lower() in _TRUE


def _llm_checker_enabled() -> bool:
    """Explicit LLM_CHECKER_ENABLED wins; otherwise on exactly when a Command Code key is configured."""
    explicit = _env("LLM_CHECKER_ENABLED").lower()
    if explicit:
        return explicit in _TRUE
    return bool(_env("COMMANDCODE_API_KEY"))


@dataclass(frozen=True)
class Settings:
    sandbox_backend: str = field(default_factory=lambda: (_env("SANDBOX_BACKEND") or "local").lower())
    port: int = field(default_factory=_port)
    admin_token: str = field(default_factory=lambda: _env("TRUSTGATE_ADMIN_TOKEN"))
    ed25519_private_key_b64: str = field(default_factory=lambda: _env("TRUSTGATE_ED25519_PRIVATE_KEY_B64"))
    wellknown_base_url: str = field(
        default_factory=lambda: _env("WELLKNOWN_BASE_URL", "https://wellknown.network/api/v1")
    )
    wellknown_agent_id: str = field(default_factory=lambda: _env("WELLKNOWN_AGENT_ID"))
    data_dir: Path = field(
        default_factory=lambda: Path(_env("TRUSTGATE_DATA_DIR") or (PROJECT_ROOT / "var"))
    )
    offline: bool = field(default_factory=lambda: _env("TRUSTGATE_OFFLINE", "0") in {"1", "true", "yes"})
    commandcode_base_url: str = field(
        default_factory=lambda: (_env("COMMANDCODE_BASE_URL") or DEFAULT_COMMANDCODE_BASE_URL).rstrip("/")
    )
    commandcode_model: str = field(
        default_factory=lambda: _env("COMMANDCODE_MODEL") or DEFAULT_COMMANDCODE_MODEL
    )
    commandcode_configured: bool = field(default_factory=lambda: bool(_env("COMMANDCODE_API_KEY")))
    llm_checker_enabled: bool = field(default_factory=_llm_checker_enabled)
    llm_checker_explicit: bool = field(default_factory=_llm_checker_explicit)


def get_settings() -> Settings:
    return Settings()
