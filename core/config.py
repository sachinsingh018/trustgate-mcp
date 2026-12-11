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


@dataclass(frozen=True)
class Settings:
    sandbox_backend: str = field(default_factory=lambda: _env("SANDBOX_BACKEND", "local") or "local")
    admin_token: str = field(default_factory=lambda: _env("TRUSTGATE_ADMIN_TOKEN"))
    ed25519_private_key_b64: str = field(default_factory=lambda: _env("TRUSTGATE_ED25519_PRIVATE_KEY_B64"))
    wellknown_base_url: str = field(
        default_factory=lambda: _env("WELLKNOWN_BASE_URL", "https://wellknown.network/api/v1")
    )
    data_dir: Path = field(
        default_factory=lambda: Path(_env("TRUSTGATE_DATA_DIR") or (PROJECT_ROOT / "var"))
    )
    offline: bool = field(default_factory=lambda: _env("TRUSTGATE_OFFLINE", "0") in {"1", "true", "yes"})


def get_settings() -> Settings:
    return Settings()
