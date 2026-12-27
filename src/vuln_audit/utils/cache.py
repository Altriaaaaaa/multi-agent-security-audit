"""Safe JSON disk cache with SHA-256 keys and TTL expiration.

Replaces legacy pickle caching to eliminate unsafe deserialization risks.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from vuln_audit.utils.logger import setup_logger

logger = setup_logger()


class CacheManager:
    """File-based JSON cache with TTL."""

    def __init__(
        self,
        cache_dir: str | Path = "./.cache/vuln_audit",
        *,
        enabled: bool = True,
        ttl_hours: float = 24.0,
    ) -> None:
        self.enabled = enabled
        self.ttl_seconds = max(0.0, float(ttl_hours)) * 3600.0
        self.cache_dir = Path(cache_dir)
        if self.enabled:
            self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _key_to_path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.json"

    def get(self, key: str) -> Any | None:
        if not self.enabled:
            return None
        path = self._key_to_path(key)
        if not path.is_file():
            return None

        age = time.time() - path.stat().st_mtime
        if self.ttl_seconds > 0 and age > self.ttl_seconds:
            path.unlink(missing_ok=True)
            return None

        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("Cache read failed for key %s: %s", key[:32], exc)
            path.unlink(missing_ok=True)
            return None

    def set(self, key: str, value: Any) -> None:
        if not self.enabled:
            return
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        path = self._key_to_path(key)
        try:
            payload = json.dumps(value, ensure_ascii=False, default=str)
            tmp_path = path.with_suffix(".tmp")
            tmp_path.write_text(payload, encoding="utf-8")
            tmp_path.replace(path)
        except Exception as exc:
            logger.warning("Cache write failed for key %s: %s", key[:32], exc)

    def clear(self) -> int:
        if not self.cache_dir.exists():
            return 0
        count = 0
        for p in self.cache_dir.glob("*.json"):
            p.unlink(missing_ok=True)
            count += 1
        return count
