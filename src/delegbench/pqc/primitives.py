"""Signature primitive abstraction and the classical Ed25519 primitive."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


@dataclass(frozen=True)
class PrimitiveSizes:
    pk_bytes: int
    sk_bytes: int
    sig_bytes: int


@runtime_checkable
class SignaturePrimitive(Protocol):
    """A single signature algorithm usable as a suite component."""

    name: str
    supports_context: bool
    sizes: PrimitiveSizes

    def keygen(self) -> tuple[bytes, bytes]:
        """Generate a keypair and return ``(public_key, secret_key)``."""
        ...

    def sign(self, sk: bytes, message: bytes, context: bytes) -> bytes:
        """Sign ``message`` with ``context`` (the domain tag)."""
        ...

    def verify(self, pk: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
        """Verify ``signature`` over ``message`` with ``context``."""
        ...


class Ed25519Primitive:
    """Ed25519 via vetted ``cryptography`` primitives (RFC 8032)."""

    name = "Ed25519"
    supports_context = False
    sizes = PrimitiveSizes(pk_bytes=32, sk_bytes=32, sig_bytes=64)

    def keygen(self) -> tuple[bytes, bytes]:
        private_key = Ed25519PrivateKey.generate()
        public_key = private_key.public_key().public_bytes_raw()
        secret_key = private_key.private_bytes_raw()
        return public_key, secret_key

    def sign(self, sk: bytes, message: bytes, context: bytes) -> bytes:
        del context
        if len(sk) != self.sizes.sk_bytes:
            raise ValueError(f"Ed25519 secret key must be {self.sizes.sk_bytes} bytes")
        private_key = Ed25519PrivateKey.from_private_bytes(sk)
        return private_key.sign(message)

    def verify(self, pk: bytes, message: bytes, signature: bytes, context: bytes) -> bool:
        del context
        if len(pk) != self.sizes.pk_bytes or len(signature) != self.sizes.sig_bytes:
            return False
        try:
            public_key = Ed25519PublicKey.from_public_bytes(pk)
            public_key.verify(signature, message)
        except (InvalidSignature, ValueError):
            return False
        return True
