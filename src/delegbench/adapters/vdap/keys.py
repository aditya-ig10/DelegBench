"""In-memory agent keypairs for VDAP (simulation only; never serialized)."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field

from delegbench.pqc import get_suite


@dataclass(frozen=True, repr=False)
class AgentKeyPair:
    """One agent keypair in the active suite. Secret bytes are never rendered."""

    public_key: bytes
    secret_key: bytes = field(repr=False, compare=False)

    @property
    def canonical_id(self) -> str:
        """Agent id = SHA-256 hash of the public key."""

        return hashlib.sha256(self.public_key).hexdigest()

    def __repr__(self) -> str:
        return (
            f"AgentKeyPair(canonical_id={self.canonical_id!r}, "
            f"public_key_bytes={len(self.public_key)}, secret_key=<redacted>)"
        )


_KEYRING_LOCK = threading.Lock()
# (suite_id, seed) -> logical name -> keypair, held only in process memory.
_KEYRINGS: dict[tuple[str, int], KeyRing] = {}


class KeyRing:
    """Per-(suite, seed) in-memory key store shared by simulated agent instances."""

    def __init__(self, suite_id: str, seed: int) -> None:
        self.suite_id = suite_id
        self.seed = seed
        self._suite = get_suite(suite_id)
        self._keys: dict[str, AgentKeyPair] = {}

    def key_for(self, logical_name: str) -> AgentKeyPair:
        existing = self._keys.get(logical_name)
        if existing is not None:
            return existing
        public_key, secret_key = self._suite.keygen()
        pair = AgentKeyPair(public_key=public_key, secret_key=secret_key)
        self._keys[logical_name] = pair
        return pair

    def __len__(self) -> int:
        return len(self._keys)


def get_keyring(suite_id: str, seed: int) -> KeyRing:
    key = (suite_id, seed)
    with _KEYRING_LOCK:
        stored = _KEYRINGS.get(key)
        if stored is None:
            created = KeyRing(suite_id, seed)
            _KEYRINGS[key] = created
            return created
        return stored


def clear_keyrings() -> None:
    """Drop all in-memory keypairs (tests only)."""

    with _KEYRING_LOCK:
        _KEYRINGS.clear()


def keyring_count() -> int:
    with _KEYRING_LOCK:
        return len(_KEYRINGS)
