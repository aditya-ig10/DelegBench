"""Bounded, TTL nonce cache for VDAP replay protection with optional persistence."""

from __future__ import annotations

import json
import math
import os
import tempfile
import threading
from pathlib import Path

from delegbench.adapters.vdap._codec import canonical_json


class ReplayCache:
    """nonce -> expiry map, bounded by entry count and TTL.

    Persistence (``state_path``) stores only nonce strings and expiry times;
    it never contains key material or proof contents.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float,
        max_entries: int,
        state_path: str | os.PathLike[str] | None = None,
    ) -> None:
        if not math.isfinite(ttl_seconds) or ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be finite and > 0")
        if max_entries < 1:
            raise ValueError("max_entries must be >= 1")
        self.ttl_seconds = float(ttl_seconds)
        self.max_entries = int(max_entries)
        self.state_path = Path(state_path) if state_path is not None else None
        self._entries: dict[str, float] = {}
        self._lock = threading.Lock()
        if self.state_path is not None and self.state_path.exists():
            self._load()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def entries_snapshot(self) -> dict[str, float]:
        with self._lock:
            return dict(self._entries)

    def _prune(self, now: float) -> None:
        expired = [nonce for nonce, expires in self._entries.items() if expires <= now]
        for nonce in expired:
            del self._entries[nonce]

    def contains(self, nonce: str, now: float) -> bool:
        """Return whether ``nonce`` was seen and has not expired at ``now``."""

        with self._lock:
            self._prune(now)
            return nonce in self._entries

    def record(self, nonce: str, now: float) -> None:
        """Record a nonce expiring ``ttl_seconds`` after ``now``; persist if configured."""

        with self._lock:
            self._prune(now)
            self._entries[nonce] = now + self.ttl_seconds
            while len(self._entries) > self.max_entries:
                oldest = min(self._entries, key=lambda key: self._entries[key])
                del self._entries[oldest]
            self._persist_locked()

    def restart(self) -> None:
        """Clear in-memory state and reload persisted state (gateway restart sim)."""

        with self._lock:
            self._entries = {}
            if self.state_path is not None and self.state_path.exists():
                self._load()
            else:
                self._entries = {}

    def _load(self) -> None:
        assert self.state_path is not None
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._entries = {}
            return
        if not isinstance(raw, dict) or raw.get("v") != 1:
            self._entries = {}
            return
        entries = raw.get("entries")
        if not isinstance(entries, dict):
            self._entries = {}
            return
        loaded: dict[str, float] = {}
        for nonce, expires in entries.items():
            if not isinstance(nonce, str):
                continue
            if isinstance(expires, bool) or not isinstance(expires, (int, float)):
                continue
            expires_f = float(expires)
            if not math.isfinite(expires_f):
                continue
            loaded[nonce] = expires_f
        self._entries = loaded

    def _persist_locked(self) -> None:
        path = self.state_path
        if path is None:
            return
        payload = {"v": 1, "entries": dict(self._entries)}
        data = canonical_json(payload)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".vdap-replay-", dir=str(path.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
