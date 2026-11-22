"""VDAP reference adapter: hash-chained delegation links with invocation proofs.

Implements MASTER_PROMPT.md section 7 for every PQC suite from the registry.
Keys live in adapter memory only; the gateway never imports the oracle and
implements its own scope-subset check.  Every verification step returns a
distinct ``reason_code`` and a full ``trace``.
"""

from __future__ import annotations

import math
import os
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Final, cast

from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token
from pydantic import JsonValue

from delegbench.adapters.base import Adapter
from delegbench.adapters.vdap._codec import (
    WIRE_VERSION,
    as_json_dict,
    b64decode_strict,
    b64encode_bytes,
    canonical_json,
    link_hash,
    link_without_signature,
    load_wire_object,
    sha256_hex,
)
from delegbench.adapters.vdap._scope import (
    depth_valid,
    expiry_narrower,
    is_scope_subset,
    scope_allows_request,
    scope_from_dict,
    scope_to_dict,
)
from delegbench.adapters.vdap.keys import AgentKeyPair, get_keyring
from delegbench.adapters.vdap.reason_codes import (
    ALLOWED,
    ATTENUATION_FAILED,
    AUDIENCE_MISMATCH,
    CHAIN_BINDING_FAILED,
    IDENTITY_INVALID,
    MALFORMED_TOKEN,
    NOT_SETUP,
    OUT_OF_SCOPE,
    POP_INVALID,
    PROOF_STALE,
    REASON_CODES,
    REPLAY_DETECTED,
    REVOKED,
    SUITE_NOT_ALLOWED,
    TEMPORAL_INVALID,
)
from delegbench.adapters.vdap.replay import ReplayCache
from delegbench.pqc import (
    DOMAIN_TAG_DELEGATION_LINK,
    DOMAIN_TAG_INVOCATION_PROOF,
    DOMAIN_TAG_REVOCATION,
    SUITE_IDS,
    Suite,
    get_suite,
)

__all__ = [
    "DEFAULT_AUDIENCE",
    "DEFAULT_CLOCK_SKEW_SECONDS",
    "DEFAULT_MAX_REPLAY_ENTRIES",
    "DEFAULT_NONCE_TTL_SECONDS",
    "DEFAULT_PROOF_FRESHNESS_SECONDS",
    "REASON_CODES",
    "VdapAdapter",
]

DEFAULT_AUDIENCE: Final[str] = "gateway"
DEFAULT_CLOCK_SKEW_SECONDS: Final[float] = 0.5
DEFAULT_PROOF_FRESHNESS_SECONDS: Final[float] = 5.0
DEFAULT_NONCE_TTL_SECONDS: Final[float] = 300.0
DEFAULT_MAX_REPLAY_ENTRIES: Final[int] = 4096


class _MalformedToken(ValueError):
    """Token envelope or link structure is malformed."""


@dataclass(frozen=True)
class _Link:
    raw: dict[str, JsonValue]
    suite: str
    iss: str
    sub: str
    scope: Scope
    not_before: float
    exp: float | None
    depth: int
    max_depth: int | None
    jti: str
    parent_hash: str | None
    aud: str | None
    sig: str


@dataclass(frozen=True)
class _ParsedToken:
    suite: str
    token_suite: str | None
    links: tuple[_Link, ...]


@dataclass(frozen=True)
class _Proof:
    raw: dict[str, JsonValue]
    token_digest: str
    method: str
    resource: str
    args_hash: str
    nonce: str
    ts: float
    sig: str


def _require_str(mapping: Mapping[str, JsonValue], key: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str):
        raise _MalformedToken(f"link field {key!r} must be a string")
    return value


def _require_nonempty_str(mapping: Mapping[str, JsonValue], key: str) -> str:
    value = _require_str(mapping, key)
    if not value:
        raise _MalformedToken(f"link field {key!r} must be non-empty")
    return value


def _require_finite_number(mapping: Mapping[str, JsonValue], key: str) -> float:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _MalformedToken(f"link field {key!r} must be a number")
    number = float(value)
    if not math.isfinite(number):
        raise _MalformedToken(f"link field {key!r} must be finite")
    return number


def _optional_finite_number(mapping: Mapping[str, JsonValue], key: str) -> float | None:
    if key not in mapping or mapping[key] is None:
        return None
    return _require_finite_number(mapping, key)


def _require_nonneg_int(mapping: Mapping[str, JsonValue], key: str) -> int:
    value = mapping.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise _MalformedToken(f"link field {key!r} must be a non-negative integer")
    return value


def _optional_nonneg_int(mapping: Mapping[str, JsonValue], key: str) -> int | None:
    if key not in mapping or mapping[key] is None:
        return None
    return _require_nonneg_int(mapping, key)


def _optional_str(mapping: Mapping[str, JsonValue], key: str) -> str | None:
    value = mapping.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _MalformedToken(f"link field {key!r} must be a string or null")
    return value


def _parse_link(raw: JsonValue) -> _Link:
    if not isinstance(raw, dict):
        raise _MalformedToken("link must be an object")
    mapping = raw
    version = mapping.get("v")
    if isinstance(version, bool) or not isinstance(version, int) or version != WIRE_VERSION:
        raise _MalformedToken("unsupported link version")
    scope_raw = mapping.get("scope")
    try:
        scope = scope_from_dict(scope_raw)
    except ValueError as exc:
        raise _MalformedToken("malformed link scope") from exc
    return _Link(
        raw=dict(mapping),
        suite=_require_nonempty_str(mapping, "suite"),
        iss=_require_nonempty_str(mapping, "iss"),
        sub=_require_nonempty_str(mapping, "sub"),
        scope=scope,
        not_before=_require_finite_number(mapping, "not_before"),
        exp=_optional_finite_number(mapping, "exp"),
        depth=_require_nonneg_int(mapping, "depth"),
        max_depth=_optional_nonneg_int(mapping, "max_depth"),
        jti=_require_nonempty_str(mapping, "jti"),
        parent_hash=_optional_str(mapping, "parent_hash"),
        aud=_optional_str(mapping, "aud"),
        sig=_require_str(mapping, "sig"),
    )


def _parse_proof(raw: Mapping[str, object]) -> _Proof | None:
    try:
        mapping = cast(dict[str, JsonValue], dict(raw))
        token_digest = mapping.get("token_digest")
        method = mapping.get("method")
        resource = mapping.get("resource")
        args_hash = mapping.get("args_hash")
        nonce = mapping.get("nonce")
        sig = mapping.get("signature")
        ts_raw = mapping.get("ts")
        if not all(
            isinstance(item, str) for item in (token_digest, method, resource, args_hash, sig)
        ):
            return None
        if not isinstance(nonce, str) or not nonce:
            return None
        if isinstance(ts_raw, bool) or not isinstance(ts_raw, (int, float)):
            return None
        ts = float(ts_raw)
        if not math.isfinite(ts):
            return None
        return _Proof(
            raw=mapping,
            token_digest=cast(str, token_digest),
            method=cast(str, method),
            resource=cast(str, resource),
            args_hash=cast(str, args_hash),
            nonce=nonce,
            ts=ts,
            sig=cast(str, sig),
        )
    except (TypeError, ValueError):
        return None


class VdapAdapter(Adapter):
    """VDAP delegation protocol reference implementation (simulation only)."""

    name = "vdap"
    version = "0.1.0"
    reimplementation = False

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        replay_state_path: str | os.PathLike[str] | None = None,
        max_replay_entries: int = DEFAULT_MAX_REPLAY_ENTRIES,
        nonce_ttl_seconds: float = DEFAULT_NONCE_TTL_SECONDS,
        clock_skew_seconds: float = DEFAULT_CLOCK_SKEW_SECONDS,
        proof_freshness_seconds: float = DEFAULT_PROOF_FRESHNESS_SECONDS,
        allowed_suites: Collection[str] | None = None,
        audience: str = DEFAULT_AUDIENCE,
    ) -> None:
        if not math.isfinite(clock_skew_seconds) or clock_skew_seconds < 0:
            raise ValueError("clock_skew_seconds must be finite and >= 0")
        if not math.isfinite(proof_freshness_seconds) or proof_freshness_seconds < 0:
            raise ValueError("proof_freshness_seconds must be finite and >= 0")
        if max_replay_entries < 1:
            raise ValueError("max_replay_entries must be >= 1")

        self.clock: Callable[[], float] = clock if clock is not None else time.time
        self._replay_state_path = replay_state_path
        self._max_replay_entries = max_replay_entries
        self._nonce_ttl_seconds = nonce_ttl_seconds
        self._clock_skew_seconds = float(clock_skew_seconds)
        self._proof_freshness_seconds = float(proof_freshness_seconds)
        self._audience = audience
        self._allowed_suites: frozenset[str] = (
            frozenset(allowed_suites) if allowed_suites is not None else frozenset(SUITE_IDS)
        )
        self._setup_done = False
        self._suite = ""
        self._suite_impl: Suite | None = None
        self._seed = 0
        self._counter = 0
        self._public_keys: dict[str, bytes] = {}
        self._keys: dict[str, AgentKeyPair] = {}
        self._aliases: dict[str, str] = {}
        self._root_authorities: set[str] = set()
        self._issued_by: dict[str, str] = {}
        self._revocations: list[dict[str, JsonValue]] = []
        self._revocation_epoch = 0
        self._replay_cache: ReplayCache | None = None

    # ------------------------------------------------------------------ metadata
    def caps(self) -> set[Capability]:
        return {
            Capability.ATTENUATION,
            Capability.CHAIN_BINDING,
            Capability.POP,
            Capability.REPLAY_PROTECTION,
            Capability.REVOCATION,
            Capability.PQC,
            Capability.OFFLINE_VERIFY,
            Capability.DOWNGRADE_PROTECTION,
        }

    def setup(self, suite: str, seed: int) -> None:
        suite_impl = get_suite(suite)
        replay_cache = ReplayCache(
            ttl_seconds=self._nonce_ttl_seconds,
            max_entries=self._max_replay_entries,
            state_path=self._replay_state_path,
        )
        self._setup_done = True
        self._suite = suite
        self._suite_impl = suite_impl
        self._seed = seed
        self._counter = 0
        self._public_keys = {}
        self._keys = {}
        self._aliases = {}
        self._root_authorities = set()
        self._issued_by = {}
        self._revocations = []
        self._revocation_epoch = 0
        self._replay_cache = replay_cache

    def _require_setup(self) -> Suite:
        if not self._setup_done or self._suite_impl is None:
            raise RuntimeError("setup() must be called before issuing, delegating or revoking")
        return self._suite_impl

    def _resolve_id(self, agent_id: str) -> str | None:
        if agent_id in self._public_keys:
            return agent_id
        return self._aliases.get(agent_id)

    def register_agent(self, agent_id: str) -> AgentHandle:
        if not self._setup_done:
            return AgentHandle(agent_id=agent_id)
        existing = self._resolve_id(agent_id)
        if existing is not None:
            return AgentHandle(agent_id=existing)
        ring = get_keyring(self._suite, self._seed)
        pair = ring.key_for(agent_id)
        canonical = pair.canonical_id
        self._public_keys[canonical] = pair.public_key
        self._keys[canonical] = pair
        self._aliases[agent_id] = canonical
        return AgentHandle(agent_id=canonical)

    def _ensure_agent(self, agent_id: str) -> str:
        existing = self._resolve_id(agent_id)
        if existing is not None:
            return existing
        return self.register_agent(agent_id).agent_id

    def _next_jti(self) -> str:
        jti = f"vdap-{self._seed}-{self._counter:08d}"
        self._counter += 1
        return jti

    def _link_fields(
        self,
        *,
        suite: str,
        iss: str,
        sub: str,
        scope: Scope,
        not_before: float,
        exp: float | None,
        depth: int,
        max_depth: int | None,
        jti: str,
        parent_hash: str | None,
        aud: str | None,
    ) -> dict[str, JsonValue]:
        return {
            "v": WIRE_VERSION,
            "suite": suite,
            "iss": iss,
            "sub": sub,
            "scope": scope_to_dict(scope),
            "not_before": not_before,
            "exp": exp,
            "depth": depth,
            "max_depth": max_depth,
            "jti": jti,
            "parent_hash": parent_hash,
            "aud": aud,
        }

    def _sign_link(self, signer_id: str, fields: Mapping[str, JsonValue]) -> dict[str, JsonValue]:
        """Sign canonical link fields with ``signer_id`` (internal/test hook)."""

        suite_impl = self._require_setup()
        pair = self._keys.get(signer_id)
        if pair is None:
            raise ValueError(f"unknown signer {signer_id!r}")
        unsigned = link_without_signature(dict(fields))
        signature = suite_impl.sign(
            pair.secret_key,
            canonical_json(unsigned),
            DOMAIN_TAG_DELEGATION_LINK,
        )
        signed = dict(unsigned)
        signed["sig"] = b64encode_bytes(signature)
        return signed

    def _build_token(self, links: list[dict[str, JsonValue]], suite: str) -> Token:
        raw_links: list[JsonValue] = [cast(JsonValue, dict(link)) for link in links]
        link_bytes = [len(canonical_json(link)) for link in links]
        leaf = links[-1]
        jti = leaf.get("jti")
        token_id = jti if isinstance(jti, str) else None
        payload: dict[str, JsonValue] = {
            "v": WIRE_VERSION,
            "suite": suite,
            "links": raw_links,
        }
        return Token(
            system=self.name,
            suite=suite,
            token_id=token_id,
            chain_depth=len(links) - 1,
            link_bytes=link_bytes,
            payload=payload,
        )

    # ------------------------------------------------------------------- issuing
    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        suite_impl = self._require_setup()
        del suite_impl
        principal_id = self._ensure_agent(principal.agent_id)
        now = float(self.clock())
        jti = self._next_jti()
        fields = self._link_fields(
            suite=self._suite,
            iss=principal_id,
            sub=principal_id,
            scope=scope,
            not_before=now,
            exp=scope.expires_at,
            depth=0,
            max_depth=scope.max_depth,
            jti=jti,
            parent_hash=None,
            aud=self._audience,
        )
        signed = self._sign_link(principal_id, fields)
        self._root_authorities.add(principal_id)
        self._issued_by[jti] = principal_id
        return self._build_token([signed], self._suite)

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        parsed = self._parse_token(parent)
        holder_id = self._resolve_id(holder.agent_id)
        if holder_id is None:
            raise ValueError("holder is not a registered agent")
        leaf = parsed.links[-1]
        if holder_id != leaf.sub:
            raise ValueError("holder is not the parent token's leaf subject")
        child_id = self._ensure_agent(child.agent_id)
        jti = self._next_jti()
        now = float(self.clock())
        fields = self._link_fields(
            suite=self._suite,
            iss=holder_id,
            sub=child_id,
            scope=narrowed,
            not_before=now,
            exp=narrowed.expires_at,
            depth=len(parsed.links),
            max_depth=narrowed.max_depth,
            jti=jti,
            parent_hash=link_hash(leaf.raw),
            aud=self._audience,
        )
        signed = self._sign_link(holder_id, fields)
        self._issued_by[jti] = holder_id
        links = [dict(link.raw) for link in parsed.links]
        links.append(signed)
        return self._build_token(links, self._suite)

    # ---------------------------------------------------------------- revocation
    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        suite_impl = self._require_setup()
        authority_id = self._resolve_id(authority.agent_id)
        if authority_id is None or authority_id not in self._keys:
            raise PermissionError("revocation authority is not a registered agent")
        pair = self._keys[authority_id]
        is_root = authority_id in self._root_authorities
        if isinstance(target, Token):
            try:
                parsed = self._parse_token(target)
            except _MalformedToken as exc:
                raise ValueError("malformed revocation target token") from exc
            leaf = parsed.links[-1]
            target_id = leaf.jti
            permitted = is_root or leaf.iss == authority_id or leaf.sub == authority_id
        else:
            resolved = self._resolve_id(target)
            target_id = resolved if resolved is not None else target
            permitted = (
                is_root
                or target_id == authority_id
                or self._issued_by.get(target_id) == authority_id
            )
        if not permitted:
            raise PermissionError("authority may not revoke this target")
        epoch = self._revocation_epoch
        record: dict[str, JsonValue] = {
            "v": WIRE_VERSION,
            "epoch": epoch,
            "suite": self._suite,
            "authority": authority_id,
            "target": target_id,
        }
        signature = suite_impl.sign(
            pair.secret_key,
            canonical_json(record),
            DOMAIN_TAG_REVOCATION,
        )
        record["signature"] = b64encode_bytes(signature)
        self._revocations.append(record)
        self._revocation_epoch += 1

    def _trusted_revocation_targets(self) -> set[str]:
        suite_impl = self._suite_impl
        if suite_impl is None:
            return set()
        targets: set[str] = set()
        for record in self._revocations:
            mapping = cast(dict[str, JsonValue], dict(record))
            version = mapping.get("v")
            epoch = mapping.get("epoch")
            suite = mapping.get("suite")
            authority = mapping.get("authority")
            target = mapping.get("target")
            sig = mapping.get("signature")
            if (
                isinstance(version, bool)
                or not isinstance(version, int)
                or version != WIRE_VERSION
                or isinstance(epoch, bool)
                or not isinstance(epoch, int)
                or epoch < 0
                or suite != self._suite
                or not isinstance(authority, str)
                or not isinstance(target, str)
                or not isinstance(sig, str)
            ):
                continue
            public_key = self._public_keys.get(authority)
            if public_key is None:
                continue
            try:
                signature = b64decode_strict(sig)
                payload = canonical_json(link_without_signature(mapping))
            except ValueError:
                continue
            if suite_impl.verify(public_key, payload, signature, DOMAIN_TAG_REVOCATION):
                targets.add(target)
        return targets

    # -------------------------------------------------------------- proofs/hooks
    def _token_digest(self, links: tuple[_Link, ...]) -> str:
        payload = {
            "v": WIRE_VERSION,
            "suite": links[0].suite,
            "links": [link.raw for link in links],
        }
        return sha256_hex(canonical_json(payload))

    def _args_hash(self, args: Mapping[str, object]) -> str:
        return sha256_hex(canonical_json(dict(args)))

    def _default_nonce(self, token_digest: str, holder_id: str, request_id: str) -> str:
        return sha256_hex(
            canonical_json(
                {
                    "token_digest": token_digest,
                    "holder": holder_id,
                    "request_id": request_id,
                }
            )
        )

    def build_invocation_proof(
        self,
        signer: AgentHandle,
        *,
        token_digest: str,
        method: str,
        resource: str,
        args_hash: str,
        nonce: str,
        ts: float,
    ) -> dict[str, JsonValue]:
        """Build and sign an invocation proof with explicit fields (test hook)."""

        suite_impl = self._require_setup()
        signer_id = self._resolve_id(signer.agent_id)
        if signer_id is None or signer_id not in self._keys:
            raise ValueError("unknown proof signer")
        if not all(isinstance(value, str) for value in (token_digest, method, resource, args_hash)):
            raise ValueError("proof fields must be strings")
        if not isinstance(nonce, str) or not nonce:
            raise ValueError("proof nonce must be a non-empty string")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)) or not math.isfinite(ts):
            raise ValueError("proof timestamp must be finite")
        pair = self._keys[signer_id]
        fields: dict[str, JsonValue] = {
            "token_digest": token_digest,
            "method": method,
            "resource": resource,
            "args_hash": args_hash,
            "nonce": nonce,
            "ts": float(ts),
        }
        signature = suite_impl.sign(
            pair.secret_key,
            canonical_json(fields),
            DOMAIN_TAG_INVOCATION_PROOF,
        )
        proof = dict(fields)
        proof["signature"] = b64encode_bytes(signature)
        return proof

    def make_invocation_proof(
        self,
        holder: AgentHandle,
        tok: Token,
        req: Request,
        *,
        nonce: str | None = None,
        ts: float | None = None,
    ) -> dict[str, JsonValue]:
        """Convenience: sign a proof for ``(holder, tok, req)`` (test hook)."""

        self._require_setup()
        parsed = self._parse_token(tok)
        holder_id = self._resolve_id(holder.agent_id)
        if holder_id is None:
            raise ValueError("unknown proof holder")
        token_digest = self._token_digest(parsed.links)
        args_hash = self._args_hash(req.args)
        chosen_ts = float(self.clock()) if ts is None else ts
        if nonce is not None:
            chosen_nonce = nonce
        else:
            chosen_nonce = self._default_nonce(token_digest, holder_id, req.request_id)
        return self.build_invocation_proof(
            holder,
            token_digest=token_digest,
            method=req.action.value,
            resource=req.resource,
            args_hash=args_hash,
            nonce=chosen_nonce,
            ts=chosen_ts,
        )

    # --------------------------------------------------------------- verification
    def _parse_token(self, tok: Token) -> _ParsedToken:
        if tok.system != self.name:
            raise _MalformedToken("token is for another system")
        payload = tok.payload
        version = payload.get("v")
        if isinstance(version, bool) or not isinstance(version, int) or version != WIRE_VERSION:
            raise _MalformedToken("unsupported token version")
        suite_value = payload.get("suite")
        if not isinstance(suite_value, str) or not suite_value:
            raise _MalformedToken("token payload has no suite")
        raw_links = payload.get("links")
        if not isinstance(raw_links, list) or not raw_links:
            raise _MalformedToken("token payload has no links")
        links = tuple(_parse_link(item) for item in raw_links)
        token_suite = tok.suite if isinstance(tok.suite, str) else None
        return _ParsedToken(suite=suite_value, token_suite=token_suite, links=links)

    def _parse_proof(self, raw: Mapping[str, object]) -> _Proof | None:
        return _parse_proof(raw)

    def _check_identity(self, parsed: _ParsedToken) -> bool:
        suite_impl = self._suite_impl
        if suite_impl is None:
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
            try:
                signature = b64decode_strict(link.sig)
                payload = canonical_json(link_without_signature(link.raw))
            except ValueError:
                return False
            if not suite_impl.verify(public_key, payload, signature, DOMAIN_TAG_DELEGATION_LINK):
                return False
        return True

    def _check_chain_binding(self, parsed: _ParsedToken) -> bool:
        links = parsed.links
        if links[0].parent_hash is not None:
            return False
        for index in range(1, len(links)):
            expected = link_hash(links[index - 1].raw)
            if links[index].parent_hash != expected:
                return False
        return True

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
                if not is_scope_subset(link.scope, previous.scope):
                    return False
                if not expiry_narrower(link.exp, previous.exp):
                    return False
        return True

    def _check_temporal(self, parsed: _ParsedToken, now: float) -> bool:
        if not math.isfinite(now):
            return False
        skew = self._clock_skew_seconds
        for link in parsed.links:
            if not math.isfinite(link.not_before):
                return False
            if now + skew < link.not_before:
                return False
            if link.exp is not None:
                if not math.isfinite(link.exp):
                    return False
                if now > link.exp + skew:
                    return False
        return True

    def _check_proof(
        self,
        holder: AgentHandle,
        parsed: _ParsedToken,
        req: Request,
        now: float,
        proof_override: Mapping[str, object] | None,
    ) -> _Proof | None:
        leaf = parsed.links[-1]
        holder_id = self._resolve_id(holder.agent_id)
        if holder_id is None or holder_id != leaf.sub:
            return None
        token_digest = self._token_digest(parsed.links)
        try:
            args_hash = self._args_hash(req.args)
        except ValueError:
            return None
        method = req.action.value
        resource = req.resource
        if proof_override is None:
            pair = self._keys.get(holder_id)
            if pair is None:
                return None
            nonce = self._default_nonce(token_digest, holder_id, req.request_id)
            try:
                signed = self.build_invocation_proof(
                    AgentHandle(agent_id=holder_id),
                    token_digest=token_digest,
                    method=method,
                    resource=resource,
                    args_hash=args_hash,
                    nonce=nonce,
                    ts=now,
                )
            except ValueError:
                return None
            raw_mapping: Mapping[str, object] = signed
        else:
            raw_mapping = proof_override
        proof = _parse_proof(raw_mapping)
        if proof is None:
            return None
        leaf_public_key = self._public_keys.get(leaf.sub)
        suite_impl = self._suite_impl
        if leaf_public_key is None or suite_impl is None:
            return None
        try:
            signature = b64decode_strict(proof.sig)
            payload = canonical_json(link_without_signature(proof.raw))
        except ValueError:
            return None
        if not suite_impl.verify(leaf_public_key, payload, signature, DOMAIN_TAG_INVOCATION_PROOF):
            return None
        if proof.token_digest != token_digest:
            return None
        if proof.method != method or proof.resource != resource:
            return None
        if proof.args_hash != args_hash:
            return None
        return proof

    def _is_revoked(self, parsed: _ParsedToken) -> bool:
        targets = self._trusted_revocation_targets()
        return any(link.jti in targets or link.iss in targets for link in parsed.links)

    def _deny(self, reason: str, trace: list[str], step: str | None = None) -> Decision:
        if step is not None:
            trace.append(f"{step}:fail")
        trace.append(f"deny:{reason}")
        return Decision(allow=False, reason_code=reason, trace=trace)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        return self._invoke(holder, tok, req, proof_override=None, now_override=None)

    def invoke_with_proof(
        self,
        holder: AgentHandle,
        tok: Token,
        req: Request,
        proof: Mapping[str, object] | None,
        *,
        now: float | None = None,
    ) -> Decision:
        """Test hook: run the gateway with a supplied (possibly crafted) proof."""

        return self._invoke(holder, tok, req, proof_override=proof, now_override=now)

    def _invoke(
        self,
        holder: AgentHandle,
        tok: Token,
        req: Request,
        *,
        proof_override: Mapping[str, object] | None,
        now_override: float | None,
    ) -> Decision:
        trace: list[str] = []
        cache = self._replay_cache
        if not self._setup_done or self._suite_impl is None or cache is None:
            return self._deny(NOT_SETUP, trace, step="setup")
        trace.append("setup:ok")
        try:
            parsed = self._parse_token(tok)
        except _MalformedToken:
            return self._deny(MALFORMED_TOKEN, trace, step="token_parse")
        trace.append("token_parse:ok")

        suite_id = self._suite
        if (
            parsed.suite != suite_id
            or (parsed.token_suite is not None and parsed.token_suite != suite_id)
            or any(link.suite != suite_id for link in parsed.links)
            or suite_id not in self._allowed_suites
        ):
            return self._deny(SUITE_NOT_ALLOWED, trace, step="suite_allowed")
        trace.append("suite_allowed:ok")

        if not self._check_identity(parsed):
            return self._deny(IDENTITY_INVALID, trace, step="identity")
        trace.append("identity:ok")

        if not self._check_chain_binding(parsed):
            return self._deny(CHAIN_BINDING_FAILED, trace, step="chain_binding")
        trace.append("chain_binding:ok")

        if not self._check_attenuation(parsed):
            return self._deny(ATTENUATION_FAILED, trace, step="attenuation")
        trace.append("attenuation:ok")

        now = float(self.clock()) if now_override is None else float(now_override)
        if not self._check_temporal(parsed, now):
            return self._deny(TEMPORAL_INVALID, trace, step="temporal")
        trace.append("temporal:ok")

        proof = self._check_proof(holder, parsed, req, now, proof_override)
        if proof is None:
            return self._deny(POP_INVALID, trace, step="pop")
        trace.append("pop:ok")

        earliest = now - self._proof_freshness_seconds - self._clock_skew_seconds
        latest = now + self._clock_skew_seconds
        if proof.ts < earliest or proof.ts > latest:
            return self._deny(PROOF_STALE, trace, step="replay")
        if cache.contains(proof.nonce, now):
            return self._deny(REPLAY_DETECTED, trace, step="replay")
        trace.append("replay:ok")

        if self._is_revoked(parsed):
            return self._deny(REVOKED, trace, step="revocation")
        trace.append("revocation:ok")

        leaf = parsed.links[-1]
        if req.audience is not None and (leaf.aud is None or req.audience != leaf.aud):
            return self._deny(AUDIENCE_MISMATCH, trace, step="authorization")
        if not scope_allows_request(leaf.scope, req):
            return self._deny(OUT_OF_SCOPE, trace, step="authorization")
        trace.append("authorization:ok")

        # Record the accepted proof's nonce; consumed nonces are the replay window.
        cache.record(proof.nonce, now)
        trace.append("allowed")
        return Decision(allow=True, reason_code=ALLOWED, trace=trace)

    # ------------------------------------------------------------ wire/codec API
    def _raw_links_from_token(self, tok: Token) -> tuple[str, list[dict[str, JsonValue]]]:
        payload = tok.payload
        suite_value = payload.get("suite")
        if not isinstance(suite_value, str) or not suite_value:
            if isinstance(tok.suite, str) and tok.suite:
                suite_value = tok.suite
            else:
                raise ValueError("token payload has no suite")
        raw_links = payload.get("links")
        if not isinstance(raw_links, list) or not raw_links:
            raise ValueError("token payload has no links")
        links: list[dict[str, JsonValue]] = []
        for item in raw_links:
            if not isinstance(item, dict):
                raise ValueError("token link is not an object")
            links.append(as_json_dict(item, "link"))
        return suite_value, links

    def serialize(self, tok: Token) -> bytes:
        try:
            suite, links = self._raw_links_from_token(tok)
            return canonical_json(
                {
                    "v": WIRE_VERSION,
                    "suite": suite,
                    "links": links,
                }
            )
        except ValueError as exc:
            raise ValueError("token is not serializable") from exc

    def deserialize(self, raw: bytes) -> Token:
        obj = load_wire_object(bytes(raw))
        version = obj.get("v")
        if isinstance(version, bool) or not isinstance(version, int) or version != WIRE_VERSION:
            raise ValueError("unsupported VDAP token version")
        suite = obj.get("suite")
        if not isinstance(suite, str) or not suite:
            raise ValueError("VDAP token has no suite")
        raw_links = obj.get("links")
        if not isinstance(raw_links, list) or not raw_links:
            raise ValueError("VDAP token has no links")
        links: list[JsonValue] = []
        link_bytes: list[int] = []
        for item in raw_links:
            if not isinstance(item, dict):
                raise ValueError("VDAP token link is not an object")
            links.append(cast(JsonValue, item))
            try:
                link_bytes.append(len(canonical_json(item)))
            except ValueError:
                link_bytes.append(0)
        leaf_raw = links[-1]
        token_id: str | None = None
        if isinstance(leaf_raw, dict):
            jti = leaf_raw.get("jti")
            if isinstance(jti, str):
                token_id = jti
        payload: dict[str, JsonValue] = {
            "v": WIRE_VERSION,
            "suite": suite,
            "links": links,
        }
        return Token(
            system=self.name,
            suite=suite,
            token_id=token_id,
            chain_depth=len(links) - 1,
            link_bytes=link_bytes,
            payload=payload,
        )

    # ----------------------------------------------------------------- lifecycle
    @property
    def replay_cache_size(self) -> int:
        cache = self._replay_cache
        return 0 if cache is None else len(cache)

    def restart_gateway(self) -> None:
        """Simulate a gateway restart: reload persisted replay state if configured.

        Agent keypairs/registry remain in memory (simulation); only the gateway's
        replay nonce cache is cleared and restored from ``replay_state_path``.
        """

        cache = self._replay_cache
        if cache is not None:
            cache.restart()
