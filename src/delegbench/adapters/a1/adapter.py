"""Faithful minimal reimplementation of A1 Protocol v2.8.0 for DelegBench.

This adapter does not wrap ``a1identity`` (which is only an HTTP client for an
external Rust gateway).  It reproduces the Ed25519-signed ``DelegationCert``
chain, certificate fingerprints, domain-separated signature pre-images,
``NarrowingMatrix`` subset invariant, nonce replay consumption, fingerprint
revocation and JSON chain wire format from ``spec/A1-PROTOCOL.md``.

Deviations are documented in ``README.md``: BLAKE3 derive-key is replaced by
keyed BLAKE2b (``hashlib``) because ``blake3`` is not a repository dependency;
the Merkle ``SubScopeProof`` is replaced by a deterministic scope-commitment
proof carrying the benchmark scope descriptor; hybrid ML-DSA, CBOR,
``VerifiedToken`` and the gateway are omitted.
"""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from delegbench.adapters.a1._scope import (
    depth_valid,
    expiry_valid,
    is_scope_subset,
    scope_from_dict,
    scope_matches_request,
    scope_to_dict,
)
from delegbench.adapters.base import Adapter

CERT_VERSION = 1
MAX_EXPIRATION = 2**63 - 1
MAX_DEPTH_FIELD = 255
REASON_CODES: frozenset[str] = frozenset(
    {
        "allowed",
        "not_setup",
        "malformed_token",
        "invalid_signature",
        "chain_binding_failed",
        "attenuation_failed",
        "depth_exceeded",
        "expired",
        "revoked",
        "replay_detected",
        "out_of_scope",
    }
)


class _A1Error(Exception):
    def __init__(self, reason_code: str, detail: str = "") -> None:
        super().__init__(detail or reason_code)
        self.reason_code = reason_code
        self.detail = detail


@dataclass(frozen=True)
class _Cert:
    version: int
    delegator_pk: bytes
    delegate_pk: bytes
    scope_root: bytes
    scope_proof: dict[str, Any]
    nonce: bytes
    issued_at: int
    expiration_unix: int
    max_depth: int
    extensions: dict[str, Any]
    signature: bytes
    scope: Scope
    mask: bytes


def _h(domain: bytes, *parts: bytes) -> bytes:
    key = hashlib.sha256(domain).digest()
    digest = hashlib.blake2b(digest_size=32, key=key)
    for part in parts:
        digest.update(part)
    return digest.digest()


def _canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )


def _hex(value: bytes) -> str:
    return value.hex()


def _unhex(text: object, length: int, field: str) -> bytes:
    if not isinstance(text, str):
        raise _A1Error("malformed_token", f"{field} is not hex text")
    try:
        raw = bytes.fromhex(text)
    except ValueError as exc:
        raise _A1Error("malformed_token", f"{field} is not hex") from exc
    if len(raw) != length:
        raise _A1Error("malformed_token", f"{field} has wrong length")
    return raw


def _derive_key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(label.encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _sign(key: Ed25519PrivateKey, message: bytes) -> bytes:
    return key.sign(message)


def _verify(public: bytes, message: bytes, signature: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def _capability_mask(scope: Scope) -> bytes:
    mask = bytearray(32)
    for name in sorted(f"action:{action.value}" for action in scope.actions):
        digest = _h(b"a1::narrowing::v1", name.encode("utf-8"))
        byte_offset = digest[0] % 32
        bit_offset = digest[1] % 8
        mask[byte_offset] |= 1 << bit_offset
    return bytes(mask)


def _narrowing_commitment(mask: bytes) -> bytes:
    return _h(b"a1::narrowing::v1", mask)


def _intent_hash(intent: str) -> bytes:
    return _h(b"a1::intent::leaf::v1" + bytes([CERT_VERSION]), intent.encode("utf-8"))


def _ext_commitment(extensions: Mapping[str, Any]) -> bytes:
    return _h(b"a1::cert::ext::v1", _canonical_json(dict(extensions)))


def _scope_proof_body(scope: Scope, mask: bytes, parent_scope_root: bytes | None) -> dict[str, Any]:
    return {
        "kind": "delegbench-a1-scope-v1",
        "mask": _hex(mask),
        "mask_commitment": _hex(_narrowing_commitment(mask)),
        "parent_scope_root": None if parent_scope_root is None else _hex(parent_scope_root),
        "scope": scope_to_dict(scope),
    }


def _scope_proof(scope: Scope, mask: bytes, parent_scope_root: bytes | None) -> dict[str, Any]:
    body = _scope_proof_body(scope, mask, parent_scope_root)
    commitment = _h(b"a1::subscope::commit::v1", _canonical_json(body))
    return {**body, "commitment": _hex(commitment)}


def _cert_preimage(
    delegator_pk: bytes,
    delegate_pk: bytes,
    scope_root: bytes,
    proof_commitment: bytes,
    nonce: bytes,
    issued_at: int,
    expiration_unix: int,
    max_depth: int,
    ext_commitment: bytes,
) -> bytes:
    return _h(
        b"a1::cert::sig::v1" + bytes([CERT_VERSION]),
        delegator_pk,
        delegate_pk,
        scope_root,
        proof_commitment,
        nonce,
        issued_at.to_bytes(8, "big"),
        expiration_unix.to_bytes(8, "big"),
        bytes([max_depth]),
        ext_commitment,
    )


def _fingerprint(version: int, signature: bytes) -> bytes:
    return _h(b"a1::cert::fp::v1" + bytes([version]), signature)


def _chain_fingerprint(intent: str, principal_pk: bytes, certs: list[_Cert]) -> bytes:
    h = hashlib.blake2b(digest_size=32, key=hashlib.sha256(b"a1::chain::fp::v1").digest())
    h.update(_intent_hash(intent))
    h.update(principal_pk)
    for cert in certs:
        h.update(_fingerprint(cert.version, cert.signature))
    return h.digest()


def _expiration_from_scope(scope: Scope) -> int:
    if scope.expires_at is None:
        return MAX_EXPIRATION
    if math.isnan(scope.expires_at):
        return MAX_EXPIRATION
    return max(1, min(MAX_EXPIRATION, math.floor(scope.expires_at)))


def _max_depth_field(scope: Scope) -> int:
    if scope.max_depth is None:
        return MAX_DEPTH_FIELD
    return max(0, min(MAX_DEPTH_FIELD, scope.max_depth))


def _make_cert(
    *,
    version: int,
    delegator_key: Ed25519PrivateKey,
    delegate_pk: bytes,
    scope: Scope,
    parent_scope_root: bytes | None,
    nonce: bytes,
    issued_at: int,
    expiration_unix: int,
    max_depth: int,
    extensions: Mapping[str, Any] | None = None,
) -> _Cert:
    delegator_pk = _public_bytes(delegator_key)
    mask = _capability_mask(scope)
    proof = _scope_proof(scope, mask, parent_scope_root)
    scope_root = bytes.fromhex(str(proof["commitment"]))
    ext = dict(extensions or {})
    signable = _cert_preimage(
        delegator_pk,
        delegate_pk,
        scope_root,
        scope_root,
        nonce,
        issued_at,
        expiration_unix,
        max_depth,
        _ext_commitment(ext),
    )
    signature = _sign(delegator_key, signable)
    return _Cert(
        version=version,
        delegator_pk=delegator_pk,
        delegate_pk=delegate_pk,
        scope_root=scope_root,
        scope_proof=proof,
        nonce=nonce,
        issued_at=issued_at,
        expiration_unix=expiration_unix,
        max_depth=max_depth,
        extensions=ext,
        signature=signature,
        scope=scope,
        mask=mask,
    )


def _cert_to_dict(cert: _Cert) -> dict[str, Any]:
    return {
        "version": cert.version,
        "delegator_pk": _hex(cert.delegator_pk),
        "delegate_pk": _hex(cert.delegate_pk),
        "scope_root": _hex(cert.scope_root),
        "scope_proof": cert.scope_proof,
        "nonce": _hex(cert.nonce),
        "issued_at": cert.issued_at,
        "expiration_unix": cert.expiration_unix,
        "max_depth": cert.max_depth,
        "extensions": cert.extensions,
        "signature": _hex(cert.signature),
    }


def _parse_cert(data: object) -> _Cert:
    if not isinstance(data, dict):
        raise _A1Error("malformed_token", "cert is not an object")
    fields = cast(dict[str, object], data)
    version = fields.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version != CERT_VERSION:
        raise _A1Error("malformed_token", "unsupported cert version")
    delegator_pk = _unhex(fields.get("delegator_pk"), 32, "delegator_pk")
    delegate_pk = _unhex(fields.get("delegate_pk"), 32, "delegate_pk")
    scope_root = _unhex(fields.get("scope_root"), 32, "scope_root")
    nonce = _unhex(fields.get("nonce"), 16, "nonce")
    signature = _unhex(fields.get("signature"), 64, "signature")
    issued_at = fields.get("issued_at")
    expiration = fields.get("expiration_unix")
    max_depth = fields.get("max_depth")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise _A1Error("malformed_token", "issued_at must be an integer")
    if not isinstance(expiration, int) or isinstance(expiration, bool):
        raise _A1Error("malformed_token", "expiration_unix must be an integer")
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or not 0 <= max_depth <= 255:
        raise _A1Error("malformed_token", "max_depth must be a u8")
    if issued_at < 0 or expiration < 0:
        raise _A1Error("malformed_token", "timestamps must be unsigned")
    proof = fields.get("scope_proof")
    if not isinstance(proof, dict):
        raise _A1Error("malformed_token", "scope_proof is not an object")
    proof_dict = cast(dict[str, Any], proof)
    try:
        scope = scope_from_dict(proof_dict.get("scope"))
    except Exception as exc:
        raise _A1Error("malformed_token", f"invalid scope: {exc}") from exc
    mask = _unhex(proof_dict.get("mask"), 32, "mask")
    if mask != _capability_mask(scope):
        raise _A1Error("attenuation_failed", "narrowing matrix does not match scope")
    parent_raw = proof_dict.get("parent_scope_root")
    parent_root = None if parent_raw is None else _unhex(parent_raw, 32, "parent_scope_root")
    body = {
        "kind": "delegbench-a1-scope-v1",
        "mask": _hex(mask),
        "mask_commitment": _hex(_narrowing_commitment(mask)),
        "parent_scope_root": None if parent_root is None else _hex(parent_root),
        "scope": scope_to_dict(scope),
    }
    recomputed = _h(b"a1::subscope::commit::v1", _canonical_json(body))
    if _unhex(proof_dict.get("commitment"), 32, "commitment") != recomputed:
        raise _A1Error("malformed_token", "scope proof commitment mismatch")
    if scope_root != recomputed:
        raise _A1Error("malformed_token", "scope_root does not match proof commitment")
    extensions = fields.get("extensions")
    if not isinstance(extensions, dict):
        raise _A1Error("malformed_token", "extensions must be an object")
    return _Cert(
        version=version,
        delegator_pk=delegator_pk,
        delegate_pk=delegate_pk,
        scope_root=scope_root,
        scope_proof=proof_dict,
        nonce=nonce,
        issued_at=issued_at,
        expiration_unix=expiration,
        max_depth=max_depth,
        extensions=cast(dict[str, Any], extensions),
        signature=signature,
        scope=scope,
        mask=mask,
    )


def _verify_cert_signature(cert: _Cert) -> bool:
    signable = _cert_preimage(
        cert.delegator_pk,
        cert.delegate_pk,
        cert.scope_root,
        bytes.fromhex(str(cert.scope_proof["commitment"])),
        cert.nonce,
        cert.issued_at,
        cert.expiration_unix,
        cert.max_depth,
        _ext_commitment(cert.extensions),
    )
    return _verify(cert.delegator_pk, signable, cert.signature)


def _chain_to_dict(
    principal_pk: bytes,
    principal_scope: bytes,
    certs: list[_Cert],
) -> dict[str, Any]:
    return {
        "version": 1,
        "principal_pk": _hex(principal_pk),
        "principal_scope": _hex(principal_scope),
        "certs": [_cert_to_dict(cert) for cert in certs],
    }


def _parse_chain(raw: str) -> tuple[bytes, bytes, list[_Cert], dict[str, Any]]:
    try:
        data: object = json.loads(raw)
    except Exception as exc:
        raise _A1Error("malformed_token", "chain is not JSON") from exc
    if not isinstance(data, dict):
        raise _A1Error("malformed_token", "chain is not an object")
    fields = cast(dict[str, object], data)
    if fields.get("version") != 1:
        raise _A1Error("malformed_token", "unsupported chain version")
    principal_pk = _unhex(fields.get("principal_pk"), 32, "principal_pk")
    principal_scope = _unhex(fields.get("principal_scope"), 32, "principal_scope")
    raw_certs = fields.get("certs")
    if not isinstance(raw_certs, list) or not raw_certs:
        raise _A1Error("malformed_token", "chain has no certs")
    certs = [_parse_cert(item) for item in raw_certs]
    return principal_pk, principal_scope, certs, cast(dict[str, Any], data)


class A1Adapter(Adapter):
    """A1 Protocol reimplementation with Ed25519 cert chains."""

    name = "a1"
    version = "2.8.0-reimpl"
    reimplementation = True

    def __init__(self) -> None:
        self._setup_done = False
        self._suite = "ed25519"
        self._seed = 0
        self._counter = 0
        self._root_authority: str | None = None
        self._agents: set[str] = set()
        self._keys: dict[str, Ed25519PrivateKey] = {}
        self._consumed_nonces: set[str] = set()
        self._revoked: set[str] = set()
        self.clock: Callable[[], float] = time.time

    def caps(self) -> set[Capability]:
        return {
            Capability.ATTENUATION,
            Capability.CHAIN_BINDING,
            Capability.OFFLINE_VERIFY,
            Capability.REVOCATION,
            Capability.REPLAY_PROTECTION,
        }

    def setup(self, suite: str, seed: int) -> None:
        self._setup_done = True
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._root_authority = None
        self._agents = set()
        self._keys = {}
        self._consumed_nonces = set()
        self._revoked = set()

    def register_agent(self, agent_id: str) -> AgentHandle:
        self._agents.add(agent_id)
        return AgentHandle(agent_id=agent_id)

    def _key_for(self, agent_id: str) -> Ed25519PrivateKey:
        key = self._keys.get(agent_id)
        if key is None:
            key = _derive_key(f"delegbench-a1-agent-v1:{self._seed}:{agent_id}")
            self._keys[agent_id] = key
        return key

    def _next_nonce(self) -> bytes:
        counter = self._counter
        self._counter += 1
        return _h(
            b"a1::delegbench::nonce::v1",
            f"{self._seed}:{counter}".encode("ascii"),
        )[:16]

    def _require_setup(self) -> None:
        if not self._setup_done:
            raise RuntimeError("setup() must be called before issuing or delegating")

    def _token_from_chain(
        self,
        principal_pk: bytes,
        principal_scope: bytes,
        certs: list[_Cert],
    ) -> Token:
        chain = _chain_to_dict(principal_pk, principal_scope, certs)
        raw = _canonical_json(chain).decode("utf-8")
        leaf_fp = _fingerprint(certs[-1].version, certs[-1].signature).hex()
        link_bytes = [len(_canonical_json(_cert_to_dict(cert))) for cert in certs]
        return Token(
            system=self.name,
            suite="ed25519",
            token_id=leaf_fp,
            chain_depth=len(certs) - 1,
            link_bytes=link_bytes,
            payload={"a1_chain": raw},
        )

    def _open_chain(self, tok: Token) -> tuple[bytes, bytes, list[_Cert], dict[str, Any]]:
        raw = tok.payload.get("a1_chain")
        if not isinstance(raw, str):
            raise _A1Error("malformed_token", "token payload has no a1_chain")
        return _parse_chain(raw)

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        self._require_setup()
        self._root_authority = principal.agent_id
        key = self._key_for(principal.agent_id)
        pub = _public_bytes(key)
        cert = _make_cert(
            version=CERT_VERSION,
            delegator_key=key,
            delegate_pk=pub,
            scope=scope,
            parent_scope_root=None,
            nonce=self._next_nonce(),
            issued_at=0,
            expiration_unix=_expiration_from_scope(scope),
            max_depth=_max_depth_field(scope),
        )
        return self._token_from_chain(pub, cert.scope_root, [cert])

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        principal_pk, principal_scope, certs, _ = self._open_chain(parent)
        parent_cert = certs[-1]
        holder_key = self._key_for(holder.agent_id)
        if _public_bytes(holder_key) != parent_cert.delegate_pk:
            raise PermissionError("holder key does not match parent certificate delegate")
        if not is_scope_subset(narrowed, parent_cert.scope):
            raise ValueError("scope_escalation: child scope is not a subset of parent")
        child_key = self._key_for(child.agent_id)
        cert = _make_cert(
            version=CERT_VERSION,
            delegator_key=holder_key,
            delegate_pk=_public_bytes(child_key),
            scope=narrowed,
            parent_scope_root=parent_cert.scope_root,
            nonce=self._next_nonce(),
            issued_at=0,
            expiration_unix=_expiration_from_scope(narrowed),
            max_depth=_max_depth_field(narrowed),
        )
        return self._token_from_chain(principal_pk, principal_scope, [*certs, cert])

    def _verify_chain(
        self,
        principal_pk: bytes,
        principal_scope: bytes,
        certs: list[_Cert],
        holder_pk: bytes,
        now: float,
    ) -> list[str]:
        if not certs:
            raise _A1Error("malformed_token", "empty chain")
        root = certs[0]
        if root.delegator_pk != principal_pk:
            raise _A1Error("chain_binding_failed", "root is not anchored by principal_pk")
        if root.scope_root != principal_scope:
            raise _A1Error("chain_binding_failed", "root scope does not match principal_scope")
        parent_expiry = MAX_EXPIRATION
        prev_pk = principal_pk
        seen_nonce: set[str] = set()
        nonce_hexes: list[str] = []
        for index, cert in enumerate(certs):
            if cert.delegator_pk != prev_pk:
                raise _A1Error("chain_binding_failed", f"linkage broken at hop {index}")
            if not _verify_cert_signature(cert):
                raise _A1Error("invalid_signature", f"bad signature at hop {index}")
            if cert.issued_at >= cert.expiration_unix:
                raise _A1Error("malformed_token", f"issued_at >= expiration at hop {index}")
            if cert.expiration_unix > parent_expiry:
                raise _A1Error("attenuation_failed", f"expiry widened at hop {index}")
            if cert.issued_at > now:
                raise _A1Error("expired", f"cert not yet valid at hop {index}")
            if cert.expiration_unix <= now:
                raise _A1Error("expired", f"cert expired at hop {index}")
            remaining = len(certs) - index - 1
            if cert.max_depth < remaining:
                raise _A1Error("depth_exceeded", f"max_depth exceeded at hop {index}")
            nonce_hex = cert.nonce.hex()
            if nonce_hex in seen_nonce or nonce_hex in self._consumed_nonces:
                raise _A1Error("replay_detected", f"replayed nonce at hop {index}")
            fingerprint_hex = _fingerprint(cert.version, cert.signature).hex()
            if fingerprint_hex in self._revoked:
                raise _A1Error("revoked", f"revoked cert at hop {index}")
            if index > 0:
                parent = certs[index - 1]
                declared_parent = cert.scope_proof.get("parent_scope_root")
                if declared_parent != _hex(parent.scope_root):
                    raise _A1Error("attenuation_failed", "proof parent root mismatch")
                if not is_scope_subset(cert.scope, parent.scope):
                    raise _A1Error("attenuation_failed", "scope widened at hop")
                parent_mask = int.from_bytes(parent.mask, "big")
                child_mask = int.from_bytes(cert.mask, "big")
                if (parent_mask & child_mask) != child_mask:
                    raise _A1Error("attenuation_failed", "narrowing matrix widened")
            if not depth_valid(cert.scope, index):
                raise _A1Error("depth_exceeded", f"scope depth cap exceeded at hop {index}")
            if not expiry_valid(cert.scope.expires_at, now):
                raise _A1Error("expired", f"scope expiry reached at hop {index}")
            seen_nonce.add(nonce_hex)
            nonce_hexes.append(nonce_hex)
            parent_expiry = cert.expiration_unix
            prev_pk = cert.delegate_pk
        if certs[-1].delegate_pk != holder_pk:
            raise _A1Error("chain_binding_failed", "terminal certificate not bound to holder")
        return nonce_hexes

    def _deny(self, reason_code: str, trace: list[str]) -> Decision:
        trace.append(f"deny:{reason_code}")
        return Decision(allow=False, reason_code=reason_code, trace=trace)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        trace: list[str] = []
        if not self._setup_done:
            return self._deny("not_setup", trace)
        trace.append("setup:ok")
        try:
            principal_pk, principal_scope, certs, _ = self._open_chain(tok)
        except _A1Error as exc:
            trace.append(f"parse:{exc.detail}")
            return self._deny(exc.reason_code, trace)
        except Exception:
            return self._deny("malformed_token", trace)
        trace.append("token_parse:ok")
        now = float(self.clock())
        holder_key = self._key_for(holder.agent_id)
        holder_pk = _public_bytes(holder_key)
        if holder.agent_id not in self._agents:
            return self._deny("chain_binding_failed", trace)
        try:
            nonces = self._verify_chain(principal_pk, principal_scope, certs, holder_pk, now)
        except _A1Error as exc:
            trace.append(f"chain:{exc.detail or exc.reason_code}")
            return self._deny(exc.reason_code, trace)
        trace.append("chain:ok")
        trace.append("signature:ok")
        leaf = certs[-1]
        if not scope_matches_request(leaf.scope, req):
            return self._deny("out_of_scope", trace)
        trace.append("scope:ok")
        intent = f"{req.action.value}:{req.resource}"
        chain_fp = _chain_fingerprint(intent, principal_pk, certs)
        trace.append(f"intent:{_intent_hash(intent).hex()[:16]}")
        trace.append(f"chain_fp:{chain_fp.hex()[:16]}")
        self._consumed_nonces.update(nonces)
        trace.append("allowed")
        return Decision(allow=True, reason_code="allowed", trace=trace)

    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        if self._root_authority is not None and authority.agent_id != self._root_authority:
            raise PermissionError("only the root authority can revoke a1 certificates")
        if isinstance(target, Token):
            _, _, certs, _ = self._open_chain(target)
            fingerprint_hex = _fingerprint(certs[-1].version, certs[-1].signature).hex()
        else:
            fingerprint_hex = target
        self._revoked.add(fingerprint_hex)

    def serialize(self, tok: Token) -> bytes:
        raw = tok.payload.get("a1_chain")
        if not isinstance(raw, str):
            raise ValueError("token payload has no a1 chain")
        return raw.encode("utf-8")

    def deserialize(self, raw: bytes) -> Token:
        try:
            text = raw.decode("utf-8")
            principal_pk, principal_scope, certs, _ = _parse_chain(text)
            return self._token_from_chain(principal_pk, principal_scope, certs)
        except _A1Error as exc:
            raise ValueError(exc.detail or exc.reason_code) from exc
        except Exception as exc:
            raise ValueError("malformed a1 token") from exc
