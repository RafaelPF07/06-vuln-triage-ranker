"""On-disk cache for API responses. PLUMBING.

Layout:  <cache_dir>/<namespace>/<sha256(key)[:2]>/<sha256(key)>.json
Each file stores {"key": ..., "stored_at": epoch_seconds, "value": ...}.

Why a file cache and not sqlite: entries are independent, write-once, and humans want to open
them in an editor while debugging. The KEV feed and EPSS CSV are cached as single large entries.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any


class DiskCache:
    def __init__(self, root: Path, clock: Callable[[], float] = time.time) -> None:
        self.root = Path(root)
        self._clock = clock

    def now(self) -> float:
        return self._clock()

    def _path(self, namespace: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.root / namespace / digest[:2] / f"{digest}.json"

    def get(self, namespace: str, key: str, ttl: float | None) -> Any | None:
        """Return the cached value, or None if missing, unreadable, or older than ttl seconds.

        ttl=None means "never expires" (used in offline mode and for recorded evaluation runs).
        """
        path = self._path(namespace, key)
        try:
            with path.open("r", encoding="utf-8") as fh:
                payload = json.load(fh)
        except (OSError, ValueError):
            return None
        if ttl is not None and self._clock() - float(payload.get("stored_at", 0)) > ttl:
            return None
        return payload.get("value")

    def set(self, namespace: str, key: str, value: Any) -> None:
        path = self._path(namespace, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"key": key, "stored_at": self._clock(), "value": value}
        # Write to a temp file then rename, so a crash never leaves half a JSON file behind.
        fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh)
            os.replace(tmp, path)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def get_or_fetch(
        self, namespace: str, key: str, ttl: float | None, fetch: Callable[[], Any]
    ) -> Any:
        cached = self.get(namespace, key, ttl)
        if cached is not None:
            return cached
        value = fetch()
        self.set(namespace, key, value)
        return value

    def clear(self, namespace: str | None = None) -> int:
        """Delete cached files. Returns the number of files removed."""
        target = self.root / namespace if namespace else self.root
        if not target.exists():
            return 0
        removed = 0
        for p in sorted(target.rglob("*.json")):
            p.unlink()
            removed += 1
        return removed
