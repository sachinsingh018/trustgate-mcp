"""Intel lane error types."""

from __future__ import annotations


class IntelUnavailable(Exception):
    """Raised when a threat intel source cannot produce an answer."""
