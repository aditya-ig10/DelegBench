"""Hybrid X25519 + ML-KEM-768 key establishment and AES-256-GCM sealed envelopes."""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Final

from contracts.pqc import KemSizes
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from delegbench.pqc.encoding import decode_components, encode_components, encoded_size
from delegbench.pqc.errors import KemDecryptionError, KemError
from delegbench.pqc.liboqs_backend import mlkem768_primitive

KEM_CONTEXT: Final[bytes] = b"DELEGBENCH/v1/kem-x25519-mlkem768"
KEM_MAGIC: Final[bytes] = b"DBKEM1"
KEM_COMPONENTS: Final[tuple[str, ...]] = (
    "X25519",
    "ML-KEM-768",
    "HKDF-SHA256",
    "AES-256-GCM",
)
X25519_KEY_BYTES: Final[int] = 32
AEAD_NONCE_BYTES: Final[int] = 12
AES_KEY_BYTES: Final[int] = 32
_SEALED_COMPONENT_COUNT: Final[int] = 4


@dataclass(frozen=True)
class SealedEnvelope:
    blob: bytes
    x25519_share: bytes
    mlkem_ciphertext: bytes
    nonce: bytes
    aead_ciphertext: bytes

    @property
    def x25519_share_bytes(self) -> int:
        return len(self.x25519_share)

    @property
    def mlkem_ciphertext_bytes(self) -> int:
        return len(self.mlkem_ciphertext)

    @property
    def aead_ciphertext_bytes(self) -> int:
        return len(self.aead_ciphertext)


def _x25519_keygen() -> tuple[bytes, bytes]:
    private_key = X25519PrivateKey.generate()
    return private_key.public_key().public_bytes_raw(), private_key.private_bytes_raw()


def _x25519_exchange(private_key: bytes, public_key: bytes) -> bytes:
    if len(private_key) != X25519_KEY_BYTES:
        raise KemError(f"X25519 secret key must be {X25519_KEY_BYTES} bytes")
    if len(public_key) != X25519_KEY_BYTES:
        raise KemError(f"X25519 public key must be {X25519_KEY_BYTES} bytes")
    try:
        priv = X25519PrivateKey.from_private_bytes(private_key)
        pub = X25519PublicKey.from_public_bytes(public_key)
        return priv.exchange(pub)
    except Exception as exc:
        raise KemError("X25519 key agreement failed") from exc


def _split_public_key(pk: bytes) -> tuple[bytes, bytes]:
    parts = decode_components(pk, 2)
    if parts is None:
        raise KemError("malformed hybrid KEM public key encoding")
    x25519_pk, mlkem_pk = parts
    mlkem = mlkem768_primitive()
    if len(x25519_pk) != X25519_KEY_BYTES:
        raise KemError(f"X25519 public key must be {X25519_KEY_BYTES} bytes")
    if len(mlkem_pk) != mlkem.pk_bytes:
        raise KemError(f"ML-KEM-768 public key must be {mlkem.pk_bytes} bytes")
    return x25519_pk, mlkem_pk


def _split_secret_key(sk: bytes) -> tuple[bytes, bytes]:
    parts = decode_components(sk, 2)
    if parts is None:
        raise KemError("malformed hybrid KEM secret key encoding")
    x25519_sk, mlkem_sk = parts
    mlkem = mlkem768_primitive()
    if len(x25519_sk) != X25519_KEY_BYTES:
        raise KemError(f"X25519 secret key must be {X25519_KEY_BYTES} bytes")
    if len(mlkem_sk) != mlkem.sk_bytes:
        raise KemError(f"ML-KEM-768 secret key must be {mlkem.sk_bytes} bytes")
    return x25519_sk, mlkem_sk


def _split_encapsulation(encapsulation: bytes) -> tuple[bytes, bytes]:
    parts = decode_components(encapsulation, 2)
    if parts is None:
        raise KemError("malformed hybrid KEM encapsulation encoding")
    x25519_share, mlkem_ciphertext = parts
    mlkem = mlkem768_primitive()
    if len(x25519_share) != X25519_KEY_BYTES:
        raise KemError(f"X25519 share must be {X25519_KEY_BYTES} bytes")
    if len(mlkem_ciphertext) != mlkem.ciphertext_bytes:
        raise KemError(f"ML-KEM-768 ciphertext must be {mlkem.ciphertext_bytes} bytes")
    return x25519_share, mlkem_ciphertext


def derive_key(ss_x25519: bytes, ss_mlkem: bytes, encapsulation: bytes) -> bytes:
    """Combine both shared secrets with a transcript hash through HKDF-SHA256."""
    transcript_hash = hashlib.sha256(KEM_CONTEXT + b"\x00" + encapsulation).digest()
    ikm = ss_x25519 + ss_mlkem + transcript_hash
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_BYTES,
        salt=None,
        info=KEM_CONTEXT + b"\x00aes-256-gcm",
    )
    return hkdf.derive(ikm)


def kem_sizes() -> KemSizes:
    """Sizes of the hybrid public key, encapsulation and established key."""
    mlkem = mlkem768_primitive()
    return KemSizes(
        pk_bytes=encoded_size([X25519_KEY_BYTES, mlkem.pk_bytes]),
        ciphertext_bytes=encoded_size([X25519_KEY_BYTES, mlkem.ciphertext_bytes]),
        shared_secret_bytes=AES_KEY_BYTES,
    )


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a hybrid X25519 + ML-KEM-768 gateway keypair ``(pk, sk)``."""
    mlkem = mlkem768_primitive()
    x25519_pk, x25519_sk = _x25519_keygen()
    mlkem_pk, mlkem_sk = mlkem.keygen()
    public_key = encode_components(x25519_pk, mlkem_pk)
    secret_key = encode_components(x25519_sk, mlkem_sk)
    return public_key, secret_key


def keygen() -> tuple[bytes, bytes]:
    """Alias for :func:`generate_keypair`."""
    return generate_keypair()


def _encapsulate_parts(pk_gateway: bytes) -> tuple[bytes, bytes, bytes]:
    x25519_pk, mlkem_pk = _split_public_key(pk_gateway)
    ephemeral_pk, ephemeral_sk = _x25519_keygen()
    ss_x25519 = _x25519_exchange(ephemeral_sk, x25519_pk)
    ss_mlkem, mlkem_ciphertext = mlkem768_primitive().encapsulate(mlkem_pk)
    encapsulation = encode_components(ephemeral_pk, mlkem_ciphertext)
    key = derive_key(ss_x25519, ss_mlkem, encapsulation)
    return key, ephemeral_pk, mlkem_ciphertext


def encapsulate(pk_gateway: bytes) -> tuple[bytes, bytes]:
    """Return ``(shared_key, encapsulation)`` for ``pk_gateway``."""
    key, ephemeral_pk, mlkem_ciphertext = _encapsulate_parts(pk_gateway)
    return key, encode_components(ephemeral_pk, mlkem_ciphertext)


def decapsulate(sk_gateway: bytes, encapsulation: bytes) -> bytes:
    """Recover the shared key from an encapsulation using the gateway secret key."""
    x25519_sk, mlkem_sk = _split_secret_key(sk_gateway)
    ephemeral_pk, mlkem_ciphertext = _split_encapsulation(encapsulation)
    ss_x25519 = _x25519_exchange(x25519_sk, ephemeral_pk)
    try:
        ss_mlkem = mlkem768_primitive().decapsulate(mlkem_sk, mlkem_ciphertext)
    except Exception as exc:
        raise KemError("ML-KEM-768 decapsulation failed") from exc
    return derive_key(ss_x25519, ss_mlkem, encapsulation)


def seal_envelope(pk_gateway: bytes, plaintext: bytes, aad: bytes = b"") -> SealedEnvelope:
    """Seal ``plaintext`` under ``pk_gateway`` with AES-256-GCM and return the parts."""
    data = bytes(plaintext)
    associated_data = bytes(aad)
    key, ephemeral_pk, mlkem_ciphertext = _encapsulate_parts(pk_gateway)
    nonce = os.urandom(AEAD_NONCE_BYTES)
    aead_ciphertext = AESGCM(key).encrypt(nonce, data, associated_data)
    blob = KEM_MAGIC + encode_components(
        ephemeral_pk,
        mlkem_ciphertext,
        nonce,
        aead_ciphertext,
    )
    return SealedEnvelope(
        blob=blob,
        x25519_share=ephemeral_pk,
        mlkem_ciphertext=mlkem_ciphertext,
        nonce=nonce,
        aead_ciphertext=aead_ciphertext,
    )


def seal(pk_gateway: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    """Seal ``plaintext`` under ``pk_gateway`` and return the sealed-envelope blob."""
    return seal_envelope(pk_gateway, plaintext, aad).blob


def open(sk_gateway: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    """Authenticate and open a sealed envelope; raises ``KemDecryptionError`` on failure."""
    data = bytes(blob)
    if not data.startswith(KEM_MAGIC):
        raise KemDecryptionError("malformed sealed envelope: bad magic")
    parts = decode_components(data[len(KEM_MAGIC) :], _SEALED_COMPONENT_COUNT)
    if parts is None:
        raise KemDecryptionError("malformed sealed envelope")
    ephemeral_pk, mlkem_ciphertext, nonce, aead_ciphertext = parts
    if len(nonce) != AEAD_NONCE_BYTES:
        raise KemDecryptionError("malformed sealed envelope: bad nonce length")
    encapsulation = encode_components(ephemeral_pk, mlkem_ciphertext)
    try:
        key = decapsulate(sk_gateway, encapsulation)
        plaintext = AESGCM(key).decrypt(nonce, aead_ciphertext, bytes(aad))
    except InvalidTag as exc:
        raise KemDecryptionError("sealed envelope authentication failed") from exc
    except KemError as exc:
        raise KemDecryptionError("sealed envelope decapsulation failed") from exc
    except Exception as exc:
        raise KemDecryptionError("sealed envelope authentication failed") from exc
    return plaintext
