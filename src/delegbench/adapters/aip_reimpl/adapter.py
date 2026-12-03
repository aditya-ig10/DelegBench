"""AIP-style Ed25519 JWT-chain adapter (draft-prakash-aip-02 behavior).

The real ``agent-identity-protocol`` package is used only as a behavioral
reference (no dependency on it).  This reimplementation reproduces the
draft-02 JWT-chain mode: Ed25519 identities, one JWS link per hop joined by
``~``, holder key in ``cnf.jwk``, ``prev`` hashes binding links, issuer/subject
continuity, the structural attenuation walk (tools/domains/budget/expiry),
required delegation context, depth limit and the V1-V6 verification order
minus V7 revocation (which the reference does not implement).

AIP's flat tool scope strings cannot express DelegBench's resource/caveat
lattice directly, so benchmark scopes are mapped into AIP ``aip_tools`` and
also carried in a signed companion ``aip_bench`` claim.  The wrapper enforces
the exact benchmark subset/request lattice in addition to the AIP structural
walk.  See ``README.md`` for reproduced and omitted behavior.
"""

from __future__ import annotations

import base64
import hashlib
import math
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any, cast

import jwt
from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from delegbench.adapters.aip_reimpl._scope import (
    depth_valid,
    expiry_valid,
    is_scope_subset,
    scope_from_dict,
    scope_matches_request,
    scope_to_dict,
)
from delegbench.adapters.base import Adapter

LINK_TYP = "aip-link+jwt"
SEPARATOR = "~"
FAR_EXP = 2**53 - 1
NOOP_TOOL = "aip:noop"
EMPTY_TOOL = "aip:empty"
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
        "out_of_scope",
    }
)


class _AipError(Exception):
    def __init__(self, reason_code: str, detail: str = "") -> None:
        super().__init__(detail or reason_code)
        self.reason_code = reason_code
        self.detail = detail


@dataclass(frozen=True)
class _Link:
    issuer: str
    delegate: str | None = None
    tools: frozenset[str] | None = None
    domains: frozenset[str] | None = None
    budget_cents: int | None = None
    expiry: int | None = None
    context: str | None = None
    principal: str | None = None
    max_depth: int | None = None


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _prev_hash(segment: str) -> str:
    return _b64url(hashlib.sha256(segment.encode("ascii")).digest())


def _holder_jwk(public_key: bytes) -> dict[str, str]:
    return {"kty": "OKP", "crv": "Ed25519", "x": _b64url(public_key)}


def _holder_key(claims: Mapping[str, Any]) -> bytes:
    cnf = claims.get("cnf")
    jwk = cnf.get("jwk") if isinstance(cnf, dict) else None
    if (
        not isinstance(jwk, dict)
        or jwk.get("kty") != "OKP"
        or jwk.get("crv") != "Ed25519"
        or not isinstance(jwk.get("x"), str)
    ):
        raise _AipError("malformed_token", "cnf must carry an Ed25519 OKP jwk")
    try:
        key = _b64url_decode(cast(str, jwk["x"]))
    except Exception as exc:
        raise _AipError("malformed_token", "cnf jwk x is not base64url") from exc
    if len(key) != 32:
        raise _AipError("malformed_token", "cnf jwk is not a 32-byte Ed25519 key")
    return key


def _public_bytes(key: Ed25519PrivateKey) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _derive_key(label: str) -> Ed25519PrivateKey:
    seed = hashlib.sha256(label.encode("utf-8")).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def _aip_pattern(resource: str) -> str:
    if "*" not in resource:
        return resource
    prefix = resource.split("*", 1)[0]
    return f"{prefix}*" if prefix else "*"


def _aip_tools(scope: Scope) -> list[str]:
    tools = {NOOP_TOOL, EMPTY_TOOL}
    if not scope.resource or not scope.actions:
        return sorted(tools)
    pattern = _aip_pattern(scope.resource)
    for action in scope.actions:
        tools.add(f"{action.value}:{pattern}")
    return sorted(tools)


def _exp_for(scope: Scope) -> int:
    if scope.expires_at is None:
        return FAR_EXP
    if math.isnan(scope.expires_at):
        return FAR_EXP
    return max(0, min(FAR_EXP, math.floor(scope.expires_at)))


def _budget_for(scope: Scope) -> int | None:
    value = scope.caveats.get("max_amount")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    return max(0, int(value))


def _root_depth_for(scope: Scope) -> int:
    if scope.max_depth is None:
        return 1_000_000
    return max(0, scope.max_depth)


def _covers(pattern: str, value: str) -> bool:
    if pattern == value or pattern == "*":
        return True
    return pattern.endswith("*") and value.startswith(pattern[:-1])


def _widened_tools(parent: frozenset[str], child: frozenset[str]) -> list[str]:
    return sorted(item for item in child if not any(_covers(pattern, item) for pattern in parent))


def _sign_segment(claims: Mapping[str, Any], key: Ed25519PrivateKey) -> str:
    return jwt.encode(
        dict(claims),
        key,
        algorithm="EdDSA",
        headers={"typ": LINK_TYP},
    )


def _decode_segment(segment: str, public_key: bytes) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(segment)
    except jwt.PyJWTError as exc:
        raise _AipError("malformed_token", f"bad JWT header: {exc}") from exc
    if header.get("alg") != "EdDSA" or header.get("typ") != LINK_TYP:
        raise _AipError("invalid_signature", "unexpected JWT header")
    try:
        verified = jwt.decode(
            segment,
            Ed25519PublicKey.from_public_bytes(public_key),
            algorithms=["EdDSA"],
            options={"verify_exp": False, "verify_iat": False, "verify_nbf": False},
        )
    except jwt.InvalidSignatureError as exc:
        raise _AipError("invalid_signature", "JWT signature invalid") from exc
    except jwt.PyJWTError as exc:
        raise _AipError("malformed_token", f"JWT decode failed: {exc}") from exc
    if not isinstance(verified, dict):
        raise _AipError("malformed_token", "JWT payload is not an object")
    return verified


def _decode_unverified(segment: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(
            segment,
            options={
                "verify_signature": False,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
    except jwt.PyJWTError as exc:
        raise _AipError("malformed_token", f"JWT decode failed: {exc}") from exc
    if not isinstance(payload, dict):
        raise _AipError("malformed_token", "JWT payload is not an object")
    return payload


def _str_claim(claims: Mapping[str, Any], name: str) -> str | None:
    value = claims.get(name)
    if value is None:
        return None
    if not isinstance(value, str):
        raise _AipError("malformed_token", f"{name} must be a string")
    return value


def _str_set(claims: Mapping[str, Any], name: str) -> frozenset[str] | None:
    value = claims.get(name)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise _AipError("malformed_token", f"{name} must be an array of strings")
    return frozenset(cast(list[str], value))


def _int_claim(claims: Mapping[str, Any], name: str) -> int | None:
    value = claims.get(name)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool):
        raise _AipError("malformed_token", f"{name} must be an integer")
    return value


def _to_link(claims: Mapping[str, Any]) -> _Link:
    issuer = _str_claim(claims, "iss")
    delegate = _str_claim(claims, "sub")
    if issuer is None or delegate is None:
        raise _AipError("malformed_token", "link must carry iss and sub")
    context = _str_claim(claims, "aip_ctx")
    return _Link(
        issuer=issuer,
        delegate=delegate,
        tools=_str_set(claims, "aip_tools"),
        domains=_str_set(claims, "aip_domains"),
        budget_cents=_int_claim(claims, "aip_budget_cents"),
        expiry=_int_claim(claims, "exp"),
        context=context,
        principal=_str_claim(claims, "aip_principal"),
        max_depth=_int_claim(claims, "aip_max_depth"),
    )


def _scope_from_claims(claims: Mapping[str, Any]) -> Scope:
    bench = claims.get("aip_bench")
    if not isinstance(bench, dict) or bench.get("v") != 1:
        raise _AipError("malformed_token", "missing aip_bench scope metadata")
    try:
        return scope_from_dict(bench.get("scope"))
    except Exception as exc:
        raise _AipError("malformed_token", f"invalid aip_bench scope: {exc}") from exc


def _verify_links(links: list[_Link], now: float) -> _Link:
    if not links:
        raise _AipError("malformed_token", "chain has no links")
    root = links[0]
    if root.tools is None:
        raise _AipError("malformed_token", "authority link declares no tools")
    if root.expiry is None:
        raise _AipError("malformed_token", "authority link declares no expiry")
    if root.max_depth is None or root.max_depth < 0:
        raise _AipError("malformed_token", "authority link declares no max_depth")
    for index, link in enumerate(links):
        if link.tools == frozenset():
            raise _AipError("malformed_token", f"link {index} declares empty tools")
        if link.domains == frozenset():
            raise _AipError("malformed_token", f"link {index} declares empty domains")
    if len(links) - 1 > root.max_depth:
        raise _AipError("depth_exceeded", "chain exceeds root max_depth")
    if root.budget_cents is not None and root.budget_cents < 0:
        raise _AipError("attenuation_failed", "negative root budget")
    if root.expiry < now:
        raise _AipError("expired", "root expiry passed")
    effective = root
    for index, link in enumerate(links[1:], start=1):
        if link.max_depth is not None:
            raise _AipError("malformed_token", f"delegation link {index} declares max_depth")
        if not link.context or not link.context.strip():
            raise _AipError("malformed_token", f"delegation link {index} has no context")
        tools = effective.tools
        if link.tools is not None:
            if tools is None:
                raise _AipError("malformed_token", "missing parent tools")
            widened = _widened_tools(tools, link.tools)
            if widened:
                raise _AipError(
                    "attenuation_failed",
                    f"link {index} widens tools: {', '.join(widened)}",
                )
            tools = link.tools
        domains = effective.domains
        if link.domains is not None:
            if effective.domains is not None:
                widened_domains = sorted(link.domains - effective.domains)
                if widened_domains:
                    raise _AipError(
                        "attenuation_failed",
                        f"link {index} widens domains",
                    )
            domains = link.domains
        budget = effective.budget_cents
        if link.budget_cents is not None:
            if link.budget_cents < 0:
                raise _AipError("attenuation_failed", "negative child budget")
            if budget is not None and link.budget_cents > budget:
                raise _AipError("attenuation_failed", "budget widened")
            budget = link.budget_cents
        expiry = effective.expiry
        if link.expiry is not None:
            if effective.expiry is None or link.expiry > effective.expiry:
                raise _AipError("attenuation_failed", "expiry widened")
            if link.expiry < now:
                raise _AipError("expired", f"link {index} expired")
            expiry = link.expiry
        principal = effective.principal
        if link.principal is not None:
            if principal is not None and link.principal != principal:
                raise _AipError("malformed_token", "link substitutes principal")
            principal = link.principal
        effective = replace(
            link,
            tools=tools,
            domains=domains,
            budget_cents=budget,
            expiry=expiry,
            principal=principal,
            max_depth=root.max_depth,
        )
    return effective


def _authorize_tool(effective: _Link, tool: str) -> None:
    if effective.tools is None or not any(_covers(pattern, tool) for pattern in effective.tools):
        raise _AipError("out_of_scope", f"tool {tool!r} outside leaf authority")


class AipReimplAdapter(Adapter):
    """AIP-style JWT delegation-chain reimplementation."""

    name = "aip_reimpl"
    version = "0.6.0-reimpl"
    reimplementation = True

    def __init__(self) -> None:
        self._setup_done = False
        self._suite = "ed25519"
        self._seed = 0
        self._counter = 0
        self._root_authority: str | None = None
        self._agents: set[str] = set()
        self._keys: dict[str, Ed25519PrivateKey] = {}
        self.clock: Callable[[], float] = time.time

    def caps(self) -> set[Capability]:
        return {
            Capability.ATTENUATION,
            Capability.CHAIN_BINDING,
            Capability.OFFLINE_VERIFY,
        }

    def setup(self, suite: str, seed: int) -> None:
        self._setup_done = True
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._root_authority = None
        self._agents = set()
        self._keys = {}

    def register_agent(self, agent_id: str) -> AgentHandle:
        self._agents.add(agent_id)
        return AgentHandle(agent_id=agent_id)

    def _key_for(self, agent_id: str) -> Ed25519PrivateKey:
        key = self._keys.get(agent_id)
        if key is None:
            key = _derive_key(f"delegbench-aip-agent-v1:{self._seed}:{agent_id}")
            self._keys[agent_id] = key
        return key

    def _next_jti(self) -> str:
        jti = f"aip-{self._seed}-{self._counter:06d}"
        self._counter += 1
        return jti

    def _require_setup(self) -> None:
        if not self._setup_done:
            raise RuntimeError("setup() must be called before issuing or delegating")

    def _chain_from_token(self, tok: Token) -> list[str]:
        raw = tok.payload.get("aip_chain")
        if not isinstance(raw, str) or not raw:
            raise _AipError("malformed_token", "token payload has no aip_chain")
        segments = raw.split(SEPARATOR)
        if any(not segment for segment in segments):
            raise _AipError("malformed_token", "empty link in chain")
        return segments

    def _token_from_segments(self, segments: list[str]) -> Token:
        chain = SEPARATOR.join(segments)
        leaf_claims = _decode_unverified(segments[-1])
        leaf_jti = leaf_claims.get("jti")
        token_id = (
            leaf_jti if isinstance(leaf_jti, str) else hashlib.sha256(chain.encode()).hexdigest()
        )
        return Token(
            system=self.name,
            suite="ed25519",
            token_id=token_id,
            chain_depth=len(segments) - 1,
            link_bytes=[len(segment.encode("ascii")) for segment in segments],
            payload={"aip_chain": chain},
        )

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        self._require_setup()
        self._root_authority = principal.agent_id
        key = self._key_for(principal.agent_id)
        claims: dict[str, Any] = {
            "iss": principal.agent_id,
            "sub": principal.agent_id,
            "iat": 0,
            "exp": _exp_for(scope),
            "jti": self._next_jti(),
            "aip_tools": _aip_tools(scope),
            "aip_max_depth": _root_depth_for(scope),
            "cnf": {"jwk": _holder_jwk(_public_bytes(key))},
            "aip_bench": {"v": 1, "scope": scope_to_dict(scope)},
        }
        budget = _budget_for(scope)
        if budget is not None:
            claims["aip_budget_cents"] = budget
        link = _to_link(claims)
        try:
            _verify_links([link], now=-1.0)
        except _AipError as exc:
            raise ValueError(f"malformed root scope: {exc}") from exc
        segment = _sign_segment(claims, key)
        return self._token_from_segments([segment])

    def _parse_structural(
        self, segments: list[str]
    ) -> tuple[list[dict[str, Any]], list[_Link], list[Scope]]:
        claims: list[dict[str, Any]] = []
        links: list[_Link] = []
        scopes: list[Scope] = []
        first_unverified = _decode_unverified(segments[0])
        root_issuer = first_unverified.get("iss")
        if not isinstance(root_issuer, str) or root_issuer not in self._agents:
            raise _AipError("invalid_signature", "untrusted root issuer")
        key = _public_bytes(self._key_for(root_issuer))
        for index, segment in enumerate(segments):
            decoded = _decode_segment(segment, key)
            if index > 0:
                previous = claims[index - 1]
                if decoded.get("prev") != _prev_hash(segments[index - 1]):
                    raise _AipError("chain_binding_failed", "prev hash mismatch")
                if decoded.get("iss") != previous.get("sub"):
                    raise _AipError("chain_binding_failed", "issuer continuity mismatch")
            link = _to_link(decoded)
            scope = _scope_from_claims(decoded)
            claims.append(decoded)
            links.append(link)
            scopes.append(scope)
            key = _holder_key(decoded)
        return claims, links, scopes

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        segments = self._chain_from_token(parent)
        claims, links, scopes = self._parse_structural(segments)
        parent_claims = claims[-1]
        holder_key = self._key_for(holder.agent_id)
        if _public_bytes(holder_key) != _holder_key(parent_claims):
            raise PermissionError("holder key does not match parent cnf key")
        if not is_scope_subset(narrowed, scopes[-1]):
            raise ValueError("scope_escalation: child scope is not a subset of parent")
        child_key = self._key_for(child.agent_id)
        new_claims: dict[str, Any] = {
            "iss": parent_claims.get("sub"),
            "sub": child.agent_id,
            "iat": 0,
            "exp": _exp_for(narrowed),
            "jti": self._next_jti(),
            "prev": _prev_hash(segments[-1]),
            "aip_ctx": f"delegbench:{parent_claims.get('sub')}->{child.agent_id}",
            "aip_tools": _aip_tools(narrowed),
            "cnf": {"jwk": _holder_jwk(_public_bytes(child_key))},
            "aip_bench": {"v": 1, "scope": scope_to_dict(narrowed)},
        }
        budget = _budget_for(narrowed)
        if budget is not None:
            new_claims["aip_budget_cents"] = budget
        new_link = _to_link(new_claims)
        try:
            _verify_links([*links, new_link], now=-1.0)
        except _AipError as exc:
            raise ValueError(f"attenuation_failed: {exc}") from exc
        segment = _sign_segment(new_claims, holder_key)
        return self._token_from_segments([*segments, segment])

    def _deny(self, reason_code: str, trace: list[str]) -> Decision:
        trace.append(f"deny:{reason_code}")
        return Decision(allow=False, reason_code=reason_code, trace=trace)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        del holder
        trace: list[str] = []
        if not self._setup_done:
            return self._deny("not_setup", trace)
        trace.append("setup:ok")
        try:
            segments = self._chain_from_token(tok)
        except _AipError as exc:
            trace.append(f"parse:{exc.detail}")
            return self._deny(exc.reason_code, trace)
        trace.append("token_parse:ok")
        now = float(self.clock())
        try:
            _, links, scopes = self._parse_structural(segments)
        except _AipError as exc:
            trace.append(f"chain:{exc.detail or exc.reason_code}")
            return self._deny(exc.reason_code, trace)
        trace.append("signature:ok")
        try:
            effective = _verify_links(links, now)
        except _AipError as exc:
            trace.append(f"chain:{exc.detail or exc.reason_code}")
            return self._deny(exc.reason_code, trace)
        trace.append("chain:ok")

        for index in range(1, len(scopes)):
            if not is_scope_subset(scopes[index], scopes[index - 1]):
                return self._deny("attenuation_failed", trace)
        trace.append("attenuation:ok")

        for index, scope in enumerate(scopes):
            if not depth_valid(scope, index):
                return self._deny("depth_exceeded", trace)
        trace.append("depth:ok")

        for scope in scopes:
            if not expiry_valid(scope.expires_at, now):
                return self._deny("expired", trace)
        trace.append("expiry:ok")

        leaf_scope = scopes[-1]
        if not scope_matches_request(leaf_scope, req):
            return self._deny("out_of_scope", trace)
        request_tool = f"{req.action.value}:{req.resource}"
        try:
            _authorize_tool(effective, request_tool)
        except _AipError:
            return self._deny("out_of_scope", trace)
        trace.append("scope:ok")
        trace.append("allowed")
        return Decision(allow=True, reason_code="allowed", trace=trace)

    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        del authority, target

    def serialize(self, tok: Token) -> bytes:
        raw = tok.payload.get("aip_chain")
        if not isinstance(raw, str):
            raise ValueError("token payload has no aip chain")
        return raw.encode("ascii")

    def deserialize(self, raw: bytes) -> Token:
        try:
            text = raw.decode("ascii")
            if not text:
                raise ValueError("empty token")
            segments = text.split(SEPARATOR)
            if any(not segment for segment in segments):
                raise ValueError("empty link")
            return self._token_from_segments(segments)
        except Exception as exc:
            raise ValueError("malformed aip token") from exc
