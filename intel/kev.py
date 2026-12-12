"""CISA Known Exploited Vulnerabilities catalog with on-disk cache and seed fallback."""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any

import httpx

from core.config import get_settings
from intel import public_feed

_log = logging.getLogger(__name__)
# The CISA feed is ~1.6 MB and growing; the default 1 MiB egress cap rejected it.
_FEED_MAX_BYTES = 8 * 1024 * 1024
_FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_SEED_PATH = Path(__file__).resolve().parent / "fixtures" / "kev_seed.json"
_CACHE_MAX_AGE_SECONDS = 24 * 60 * 60
_TIMEOUT_SECONDS = 5.0


def _extract_ids(data: Any) -> frozenset[str]:
    if isinstance(data, dict):
        items = data.get("vulnerabilities")
    elif isinstance(data, list):
        items = data
    else:
        items = None
    if not isinstance(items, list):
        return frozenset()
    ids: set[str] = set()
    for item in items:
        if isinstance(item, dict):
            value = item.get("cveID") or item.get("cve_id") or item.get("cve")
        elif isinstance(item, str):
            value = item
        else:
            value = None
        if isinstance(value, str) and value.strip():
            ids.add(value.strip().upper())
    return frozenset(ids)


class KevCatalog:
    """Known exploited CVE ids loaded from cache, the CISA feed, or the bundled seed."""

    def __init__(
        self,
        cache_path: Path | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        offline: bool = False,
    ) -> None:
        settings = get_settings()
        if cache_path is None:
            self.cache_path = settings.data_dir / "kev_cache.json"
        else:
            self.cache_path = Path(cache_path)
        self._transport = transport
        self._offline = offline or settings.offline
        self.loaded = False
        self.source = "seed"
        self._ids: frozenset[str] = frozenset()

    @property
    def count(self) -> int:
        return len(self._ids)

    @property
    def ids(self) -> frozenset[str]:
        return self._ids

    def load(self) -> None:
        """Populate the catalog, preferring a fresh cache, then the network, then stale cache, then seed."""

        if self.loaded:
            return
        cache_ids, cache_fresh = self._read_cache()
        if cache_ids and cache_fresh:
            self._apply(cache_ids, "cache")
            return
        if not self._offline:
            try:
                downloaded = self._download()
            except Exception as exc:
                _log.warning("CISA KEV download failed: %s: %s", type(exc).__name__, exc)
                downloaded = frozenset()
            if downloaded:
                self._apply(downloaded, "network")
                return
        if cache_ids:
            self._apply(cache_ids, "cache")
            return
        self._apply(self._load_seed(), "seed")

    def contains(self, cve_id: str) -> bool:
        """Return True when the CVE appears in the known exploited catalog."""

        if not self.loaded:
            self.load()
        if not isinstance(cve_id, str):
            return False
        return cve_id.strip().upper() in self._ids

    def _apply(self, ids: frozenset[str], source: str) -> None:
        self._ids = ids
        self.source = source
        self.loaded = True

    def _read_cache(self) -> tuple[frozenset[str], bool]:
        try:
            stat = self.cache_path.stat()
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return frozenset(), False
        ids = _extract_ids(data)
        if not ids:
            return frozenset(), False
        fresh = (time.time() - stat.st_mtime) < _CACHE_MAX_AGE_SECONDS
        return ids, fresh

    def _download(self) -> frozenset[str]:
        response = public_feed.request(
            "GET",
            _FEED_URL,
            transport=self._transport,
            timeout=_TIMEOUT_SECONDS,
            max_response_bytes=_FEED_MAX_BYTES,
        )
        response.raise_for_status()
        data = response.json()
        ids = _extract_ids(data)
        if not ids:
            return frozenset()
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(data), encoding="utf-8")
        except OSError:
            pass
        return ids

    def _load_seed(self) -> frozenset[str]:
        try:
            return _extract_ids(json.loads(_SEED_PATH.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            return frozenset()
