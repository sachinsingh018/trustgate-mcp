"""Shared pytest setup: offline mode and an isolated data dir for every test session."""

from __future__ import annotations

import os
import tempfile

_SESSION_DATA_DIR = tempfile.mkdtemp(prefix="trustgate-test-")
os.environ["TRUSTGATE_OFFLINE"] = "1"
os.environ["TRUSTGATE_DATA_DIR"] = _SESSION_DATA_DIR
os.environ["SANDBOX_BACKEND"] = "local"
os.environ.setdefault("TRUSTGATE_ADMIN_TOKEN", "test-admin-token")
# Keep every test offline from Command Code: an empty value also stops `.env` from supplying a real key.
os.environ["COMMANDCODE_API_KEY"] = ""
os.environ["LLM_CHECKER_ENABLED"] = "0"
