"""Cryptographic suites: single-primitive and hybrid signature suites."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from contracts.pqc import KeySizes

from delegbench.pqc.domain import DEFAULT_DOMAIN_TAG, build_signed_message, normalize_domain_tag
from delegbench.pqc.encoding import decode_components, encode_components, encoded_size
from delegbench.pqc.primitives import SignaturePrimitive


@runtime_checkable
class Suite(Protocol):
    """Suite interface required by adapters, the harness and the PQC lab."""

    name: str

    def sizes(self) -> KeySizes:
        """Return public-key, secret-key and signature blob sizes in bytes."""
        ...

    def keygen(self) -> tuple[bytes, bytes]:
        """Return ``(public_key, secret_key)``; keys live in memory only."""
        ...

    def sign(self, sk: bytes, msg: bytes, ctx: bytes | str = DEFAULT_DOMAIN_TAG) -> bytes:
        """Sign ``msg`` under ``ctx`` with ``domain_tag || suite_id || msg`` bound in."""
        ...

    def verify(
        self,
        pk: bytes,
        msg: bytes,
        sig: bytes,
        ctx: bytes | str = DEFAULT_DOMAIN_TAG,
    ) -> bool:
        """Verify ``sig`` over the canonical signed message for ``msg`` and ``ctx``."""
        ...


class _SuiteBase:
    name: str

    def sizes(self) -> KeySizes:  # pragma: no cover - overridden
        raise NotImplementedError

    def keygen(self) -> tuple[bytes, bytes]:  # pragma: no cover - overridden
        raise NotImplementedError

    def _sign_full(self, sk: bytes, full_message: bytes, context: bytes) -> bytes:
        raise NotImplementedError

    def _verify_full(
        self,
        pk: bytes,
        full_message: bytes,
        signature: bytes,
        context: bytes,
    ) -> bool:
        raise NotImplementedError

    def sign(self, sk: bytes, msg: bytes, ctx: bytes | str = DEFAULT_DOMAIN_TAG) -> bytes:
        tag = normalize_domain_tag(ctx)
        full_message = build_signed_message(self.name, msg, tag)
        return self._sign_full(sk, full_message, tag)

    def verify(
        self,
        pk: bytes,
        msg: bytes,
        sig: bytes,
        ctx: bytes | str = DEFAULT_DOMAIN_TAG,
    ) -> bool:
        tag = normalize_domain_tag(ctx)
        full_message = build_signed_message(self.name, msg, tag)
        return self._verify_full(pk, full_message, sig, tag)


class SingleSuite(_SuiteBase):
    """A suite backed by exactly one signature primitive."""

    def __init__(self, suite_id: str, primitive: SignaturePrimitive) -> None:
        self.name = suite_id
        self.primitive = primitive

    def sizes(self) -> KeySizes:
        sizes = self.primitive.sizes
        return KeySizes(
            pk_bytes=sizes.pk_bytes,
            sk_bytes=sizes.sk_bytes,
            sig_bytes=sizes.sig_bytes,
        )

    def keygen(self) -> tuple[bytes, bytes]:
        return self.primitive.keygen()

    def _sign_full(self, sk: bytes, full_message: bytes, context: bytes) -> bytes:
        return self.primitive.sign(sk, full_message, context)

    def _verify_full(
        self,
        pk: bytes,
        full_message: bytes,
        signature: bytes,
        context: bytes,
    ) -> bool:
        try:
            return bool(self.primitive.verify(pk, full_message, signature, context))
        except Exception:
            return False


class HybridSuite(_SuiteBase):
    """A suite requiring every component signature to verify.

    The signed message is identical for every component. Verification runs
    every component check even when an earlier one fails.
    """

    def __init__(self, suite_id: str, primitives: Sequence[SignaturePrimitive]) -> None:
        if len(primitives) < 2:
            raise ValueError("a hybrid suite requires at least two primitives")
        self.name = suite_id
        self.primitives: tuple[SignaturePrimitive, ...] = tuple(primitives)

    def sizes(self) -> KeySizes:
        return KeySizes(
            pk_bytes=encoded_size([p.sizes.pk_bytes for p in self.primitives]),
            sk_bytes=encoded_size([p.sizes.sk_bytes for p in self.primitives]),
            sig_bytes=encoded_size([p.sizes.sig_bytes for p in self.primitives]),
        )

    def keygen(self) -> tuple[bytes, bytes]:
        pairs = [primitive.keygen() for primitive in self.primitives]
        public_key = encode_components(*(pair[0] for pair in pairs))
        secret_key = encode_components(*(pair[1] for pair in pairs))
        return public_key, secret_key

    def _sign_full(self, sk: bytes, full_message: bytes, context: bytes) -> bytes:
        secret_keys = decode_components(sk, len(self.primitives))
        if secret_keys is None:
            raise ValueError("malformed hybrid secret key encoding")
        signatures = [
            primitive.sign(part, full_message, context)
            for primitive, part in zip(self.primitives, secret_keys, strict=True)
        ]
        return encode_components(*signatures)

    def _verify_full(
        self,
        pk: bytes,
        full_message: bytes,
        signature: bytes,
        context: bytes,
    ) -> bool:
        count = len(self.primitives)
        public_keys = decode_components(pk, count)
        signatures = decode_components(signature, count)
        if public_keys is None or signatures is None:
            return False
        results: list[bool] = []
        for primitive, part_pk, part_sig in zip(
            self.primitives, public_keys, signatures, strict=True
        ):
            try:
                results.append(bool(primitive.verify(part_pk, full_message, part_sig, context)))
            except Exception:
                results.append(False)
        return len(results) == count and all(results)
