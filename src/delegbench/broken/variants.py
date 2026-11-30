"""Deliberately broken VDAP verifier variants for N14 sanity checks.

Each class wraps :class:`~delegbench.adapters.vdap.adapter.VdapAdapter` and
disables exactly one security check.  All other verification steps, token
issuance and proof generation remain the reference implementation.  Keys stay
in memory only (simulation).
"""

from __future__ import annotations

import math
from collections.abc import Mapping

from contracts.models import AgentHandle, Request

from delegbench.adapters.vdap._codec import (
    b64decode_strict,
    canonical_json,
    link_without_signature,
)
from delegbench.adapters.vdap._scope import depth_valid, expiry_narrower, is_scope_subset
from delegbench.adapters.vdap.adapter import (
    VdapAdapter,
    _parse_proof,
    _ParsedToken,
    _Proof,
)
from delegbench.adapters.vdap.replay import ReplayCache
from delegbench.pqc import DOMAIN_TAG_DELEGATION_LINK, build_signed_message, decode_components
from delegbench.pqc.primitives import Ed25519Primitive

_ED25519 = Ed25519Primitive()


def _ed25519_public_key(encoded: bytes) -> bytes | None:
    parts = decode_components(encoded, 2)
    if parts is not None:
        return parts[0]
    if len(encoded) == _ED25519.sizes.pk_bytes:
        return encoded
    return None


def _ed25519_signature(blob: bytes) -> bytes | None:
    parts = decode_components(blob, 2)
    if parts is not None:
        return parts[0]
    single = decode_components(blob, 1)
    if single is not None:
        return single[0]
    if len(blob) == _ED25519.sizes.sig_bytes:
        return blob
    return None


class _NoReplayCache(ReplayCache):
    """Replay cache that forgets every nonce immediately."""

    def contains(self, nonce: str, now: float) -> bool:
        del nonce, now
        return False

    def record(self, nonce: str, now: float) -> None:
        del nonce, now

    def restart(self) -> None:
        return None


class SkipExpiry(VdapAdapter):
    """Ignore token/link expiry while still enforcing not-before and skew."""

    variant_id = "skip_expiry"

    def _check_temporal(self, parsed: _ParsedToken, now: float) -> bool:
        if not math.isfinite(now):
            return False
        skew = self._clock_skew_seconds
        for link in parsed.links:
            if not math.isfinite(link.not_before):
                return False
            if now + skew < link.not_before:
                return False
            if link.exp is not None and not math.isfinite(link.exp):
                return False
        return True


class AcceptWidenedScope(VdapAdapter):
    """Skip child-scope subset checks on delegated links."""

    variant_id = "accept_widened_scope"

    def _check_attenuation(self, parsed: _ParsedToken) -> bool:
        links = parsed.links
        seen_subjects: set[str] = set()
        seen_jtis: set[str] = set()
        for index, link in enumerate(links):
            if link.depth != index:
                return False
            if link.max_depth != link.scope.max_depth:
                return False
            if link.exp != link.scope.expires_at:
                return False
            if link.max_depth is not None and not depth_valid(link.max_depth, index):
                return False
            if link.scope.max_depth is not None and not depth_valid(link.scope.max_depth, index):
                return False
            if link.sub in seen_subjects or link.jti in seen_jtis:
                return False
            seen_subjects.add(link.sub)
            seen_jtis.add(link.jti)
            if index > 0:
                previous = links[index - 1]
                # Broken: skipped is_scope_subset(link.scope, previous.scope).
                if not expiry_narrower(link.exp, previous.exp):
                    return False
        return True


class NoReplayCache(VdapAdapter):
    """Replace the nonce cache with a no-op that accepts every replay."""

    variant_id = "no_replay_cache"

    def setup(self, suite: str, seed: int) -> None:
        super().setup(suite, seed)
        self._replay_cache = _NoReplayCache(
            ttl_seconds=self._nonce_ttl_seconds,
            max_entries=self._max_replay_entries,
            state_path=self._replay_state_path,
        )


class NoParentHash(VdapAdapter):
    """Skip parent-hash chain binding verification."""

    variant_id = "no_parent_hash"

    def _check_chain_binding(self, parsed: _ParsedToken) -> bool:
        del parsed
        return True


class NoPop(VdapAdapter):
    """Skip holder binding and invocation-proof signature verification."""

    variant_id = "no_pop"

    def _check_proof(
        self,
        holder: AgentHandle,
        parsed: _ParsedToken,
        req: Request,
        now: float,
        proof_override: Mapping[str, object] | None,
    ) -> _Proof | None:
        if proof_override is not None:
            return _parse_proof(proof_override)
        token_digest = self._token_digest(parsed.links)
        try:
            args_hash = self._args_hash(req.args)
        except ValueError:
            return None
        holder_id = self._resolve_id(holder.agent_id) or holder.agent_id
        nonce = self._default_nonce(token_digest, holder_id, req.request_id)
        return _Proof(
            raw={},
            token_digest=token_digest,
            method=req.action.value,
            resource=req.resource,
            args_hash=args_hash,
            nonce=nonce,
            ts=float(now),
            sig="",
        )


class IgnoreRevocation(VdapAdapter):
    """Treat every token as unrevoked."""

    variant_id = "ignore_revocation"

    def _is_revoked(self, parsed: _ParsedToken) -> bool:
        del parsed
        return False


class AcceptClassicalOnlyOnHybrid(VdapAdapter):
    """Verify only the Ed25519 half of hybrid signatures."""

    variant_id = "accept_classical_only_on_hybrid"

    def _check_identity(self, parsed: _ParsedToken) -> bool:
        if self._suite_impl is None:
            return False
        links = parsed.links
        root = links[0]
        if root.iss != root.sub or root.iss not in self._root_authorities:
            return False
        for index, link in enumerate(links):
            if index > 0 and link.iss != links[index - 1].sub:
                return False
            public_key = self._public_keys.get(link.iss)
            if public_key is None:
                return False
            ed_public_key = _ed25519_public_key(public_key)
            if ed_public_key is None:
                return False
            try:
                signature = b64decode_strict(link.sig)
                payload = canonical_json(link_without_signature(link.raw))
            except ValueError:
                return False
            ed_signature = _ed25519_signature(signature)
            if ed_signature is None:
                return False
            full_message = build_signed_message(
                self._suite,
                payload,
                DOMAIN_TAG_DELEGATION_LINK,
            )
            if not _ED25519.verify(
                ed_public_key,
                full_message,
                ed_signature,
                DOMAIN_TAG_DELEGATION_LINK,
            ):
                return False
        return True


class NoDepthCheck(VdapAdapter):
    """Skip maximum-depth enforcement during attenuation verification."""

    variant_id = "no_depth_check"

    def _check_attenuation(self, parsed: _ParsedToken) -> bool:
        links = parsed.links
        seen_subjects: set[str] = set()
        seen_jtis: set[str] = set()
        for index, link in enumerate(links):
            if link.depth != index:
                return False
            if link.max_depth != link.scope.max_depth:
                return False
            if link.exp != link.scope.expires_at:
                return False
            # Broken: skipped depth_valid for both link.max_depth and scope.max_depth.
            if link.sub in seen_subjects or link.jti in seen_jtis:
                return False
            seen_subjects.add(link.sub)
            seen_jtis.add(link.jti)
            if index > 0:
                previous = links[index - 1]
                # Broken: max_depth is ignored for both subset and position checks.
                child_without_depth = link.scope.model_copy(update={"max_depth": None})
                parent_without_depth = previous.scope.model_copy(update={"max_depth": None})
                if not is_scope_subset(child_without_depth, parent_without_depth):
                    return False
                if not expiry_narrower(link.exp, previous.exp):
                    return False
        return True


__all__ = [
    "AcceptClassicalOnlyOnHybrid",
    "AcceptWidenedScope",
    "IgnoreRevocation",
    "NoDepthCheck",
    "NoParentHash",
    "NoPop",
    "NoReplayCache",
    "SkipExpiry",
]
