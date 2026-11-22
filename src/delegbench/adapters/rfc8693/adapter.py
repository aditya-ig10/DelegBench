"""RFC 8693-style JWT token-exchange baseline.

There is no reference implementation in RFC 8693, so this adapter is a marked
reimplementation.  Every issuance and delegation is an authorization-server
round trip that mints a fresh EdDSA JWT carrying the exchanged scope and
`act` chain; there is no offline caveat attenuation.  The gateway introspects
each presented token at the in-memory authorization server.
"""

from __future__ import annotations

import hashlib
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, cast

import jwt
from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from delegbench.adapters.base import Adapter
from delegbench.adapters.rfc8693._scope import (
    depth_valid,
    expiry_valid,
    is_scope_subset,
    scope_from_dict,
    scope_matches_request,
    scope_to_dict,
)

ISSUER = "delegbench-rfc8693-as"
AUDIENCE = "delegbench-gateway"

REASON_CODES: frozenset[str] = frozenset(
    {
        "allowed",
        "not_setup",
        "malformed_token",
        "invalid_signature",
        "revoked",
        "depth_exceeded",
        "expired",
        "out_of_scope",
    }
)


class _InvalidSignature(Exception):
    """Token was not a valid authorization-server-signed JWT."""


@dataclass(frozen=True)
class _Link:
    index: int
    jti: str
    issuer: str
    subject: str
    scope: Scope


class _AuthorizationServer:
    """In-memory token exchange service (STS) holding the signing key."""

    def __init__(self, seed: int) -> None:
        seed_bytes = hashlib.sha256(f"delegbench-rfc8693-as-v1:{seed}".encode()).digest()
        self._private_key = Ed25519PrivateKey.from_private_bytes(seed_bytes)
        self._public_key: Ed25519PublicKey = self._private_key.public_key()
        self._revoked: set[str] = set()

    def sign(self, claims: dict[str, object]) -> str:
        token = jwt.encode(cast(dict[str, Any], claims), self._private_key, algorithm="EdDSA")
        return token

    def decode_unverified(self, token: str) -> dict[str, object]:
        try:
            decoded = jwt.decode(
                token,
                options={
                    "verify_signature": False,
                    "verify_exp": False,
                    "verify_aud": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                    "verify_iss": False,
                },
                algorithms=["EdDSA"],
            )
        except Exception as exc:
            raise ValueError("malformed JWT") from exc
        if not isinstance(decoded, dict):
            raise ValueError("JWT payload is not an object")
        return cast(dict[str, object], decoded)

    def introspect(self, token: str) -> dict[str, object]:
        """Verify the AS signature online and return claims."""
        try:
            decoded = jwt.decode(
                token,
                self._public_key,
                algorithms=["EdDSA"],
                options={
                    "verify_exp": False,
                    "verify_aud": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                    "verify_iss": False,
                    "require": [],
                },
            )
        except Exception as exc:
            raise _InvalidSignature("JWT signature verification failed") from exc
        if not isinstance(decoded, dict):
            raise _InvalidSignature("JWT payload is not an object")
        return cast(dict[str, object], decoded)

    def revoke(self, jti: str) -> None:
        self._revoked.add(jti)

    def is_revoked(self, links: list[_Link]) -> bool:
        return any(link.jti in self._revoked for link in links)

    def check_exchange(
        self,
        holder: AgentHandle,
        links: list[_Link],
        narrowed: Scope,
    ) -> None:
        leaf = links[-1]
        if holder.agent_id != leaf.subject:
            raise PermissionError("only the current subject may request token exchange")
        if self.is_revoked(links):
            raise ValueError("parent token is revoked")
        if not is_scope_subset(narrowed, leaf.scope):
            raise ValueError("scope_widening: exchange scope is not a subset of parent scope")


def _parse_claims(claims: dict[str, object]) -> list[_Link]:
    chain = claims.get("chain")
    if not isinstance(chain, list) or not chain:
        raise ValueError("JWT has no chain claim")
    links: list[_Link] = []
    for expected_index, item in enumerate(chain):
        if not isinstance(item, dict):
            raise ValueError("chain entry is not an object")
        fields = cast(dict[str, object], item)
        index = fields.get("index")
        jti = fields.get("jti")
        issuer = fields.get("iss")
        subject = fields.get("sub")
        if not isinstance(index, int) or isinstance(index, bool) or index != expected_index:
            raise ValueError("chain index is invalid")
        if not isinstance(jti, str) or not isinstance(issuer, str) or not isinstance(subject, str):
            raise ValueError("chain identity is invalid")
        links.append(
            _Link(
                index=index,
                jti=jti,
                issuer=issuer,
                subject=subject,
                scope=scope_from_dict(fields.get("scope")),
            )
        )
    leaf = links[-1]
    if claims.get("jti") != leaf.jti or claims.get("sub") != leaf.subject:
        raise ValueError("JWT subject/jti do not match the chain leaf")
    if claims.get("scope") != scope_to_dict(leaf.scope):
        raise ValueError("JWT scope does not match the chain leaf")
    return links


class Rfc8693Adapter(Adapter):
    """RFC 8693-style token exchange using JWT access tokens."""

    name = "rfc8693"
    version = "0.1.0"
    reimplementation = True

    def __init__(self) -> None:
        self._setup_done = False
        self._suite = "ed25519"
        self._seed = 0
        self._counter = 0
        self._as = _AuthorizationServer(0)
        self._agents: set[str] = set()
        self._root_authority: str | None = None
        self.clock: Callable[[], float] = time.time

    def caps(self) -> set[Capability]:
        return {Capability.ATTENUATION, Capability.REVOCATION}

    def setup(self, suite: str, seed: int) -> None:
        self._setup_done = True
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._as = _AuthorizationServer(seed)
        self._agents = set()
        self._root_authority = None

    def register_agent(self, agent_id: str) -> AgentHandle:
        self._agents.add(agent_id)
        return AgentHandle(agent_id=agent_id)

    def _require_setup(self) -> None:
        if not self._setup_done:
            raise RuntimeError("setup() must be called before issuing or delegating")

    def _next_jti(self) -> str:
        jti = f"rfc8693-{self._seed}-{self._counter:06d}"
        self._counter += 1
        return jti

    def _claims_from_links(self, links: list[_Link]) -> dict[str, object]:
        leaf = links[-1]
        chain_claims: list[dict[str, object]] = [
            {
                "index": link.index,
                "jti": link.jti,
                "iss": link.issuer,
                "sub": link.subject,
                "scope": scope_to_dict(link.scope),
            }
            for link in links
        ]
        claims: dict[str, object] = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": leaf.subject,
            "jti": leaf.jti,
            "scope": scope_to_dict(leaf.scope),
            "chain": chain_claims,
            "delegbench_suite": self._suite,
        }
        if leaf.scope.expires_at is not None and math.isfinite(leaf.scope.expires_at):
            claims["exp"] = leaf.scope.expires_at
        actors = [link.subject for link in links[:-1]]
        if actors:
            act: dict[str, object] = {"sub": actors[0]}
            for actor in actors[1:]:
                act = {"sub": actor, "act": act}
            claims["act"] = act
        return claims

    def _token_from_jwt(self, token: str, links: list[_Link]) -> Token:
        raw = token.encode("utf-8")
        return Token(
            system=self.name,
            suite="ed25519",
            token_id=links[-1].jti,
            chain_depth=len(links) - 1,
            link_bytes=[len(raw)],
            payload={"jwt": token},
        )

    def _decode_presented(self, tok: Token) -> tuple[str, list[_Link]]:
        token = tok.payload.get("jwt")
        if not isinstance(token, str):
            raise ValueError("token payload has no JWT")
        claims = self._as.introspect(token)
        links = _parse_claims(claims)
        return token, links

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        self._require_setup()
        self._root_authority = principal.agent_id
        link = _Link(
            index=0,
            jti=self._next_jti(),
            issuer=principal.agent_id,
            subject=principal.agent_id,
            scope=scope,
        )
        claims = self._claims_from_links([link])
        token = self._as.sign(claims)
        return self._token_from_jwt(token, [link])

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        try:
            _, links = self._decode_presented(parent)
        except (_InvalidSignature, ValueError) as exc:
            raise ValueError("parent token is not a valid AS-issued token") from exc
        self._as.check_exchange(holder, links, narrowed)
        new_link = _Link(
            index=len(links),
            jti=self._next_jti(),
            issuer=holder.agent_id,
            subject=child.agent_id,
            scope=narrowed,
        )
        new_links = [*links, new_link]
        token = self._as.sign(self._claims_from_links(new_links))
        return self._token_from_jwt(token, new_links)

    def _deny(self, reason_code: str, trace: list[str]) -> Decision:
        trace.append(f"deny:{reason_code}")
        return Decision(allow=False, reason_code=reason_code, trace=trace)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        del holder
        trace: list[str] = []
        if not self._setup_done:
            return self._deny("not_setup", trace)
        trace.append("setup:ok")

        token = tok.payload.get("jwt")
        if not isinstance(token, str):
            return self._deny("malformed_token", trace)
        trace.append("token_parse:ok")

        try:
            claims = self._as.introspect(token)
        except _InvalidSignature:
            return self._deny("invalid_signature", trace)
        trace.append("as_introspect:ok")

        try:
            links = _parse_claims(claims)
        except Exception:
            return self._deny("malformed_token", trace)
        trace.append("claims:ok")

        if self._as.is_revoked(links):
            return self._deny("revoked", trace)
        trace.append("revocation:ok")

        for index, link in enumerate(links):
            if not depth_valid(link.scope, index):
                return self._deny("depth_exceeded", trace)
        trace.append("depth:ok")

        now = self.clock()
        for link in links:
            if not expiry_valid(link.scope.expires_at, now):
                return self._deny("expired", trace)
        trace.append("expiry:ok")

        if not scope_matches_request(links[-1].scope, req):
            return self._deny("out_of_scope", trace)
        trace.append("scope:ok")
        trace.append("allowed")
        return Decision(allow=True, reason_code="allowed", trace=trace)

    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        if self._root_authority is not None and authority.agent_id != self._root_authority:
            raise PermissionError("only the root authority can revoke RFC 8693 tokens")
        if isinstance(target, Token):
            target_id = target.token_id
            if target_id is None:
                raw = target.payload.get("jwt")
                if not isinstance(raw, str):
                    raise ValueError("token has no revocable identifier")
                try:
                    target_id = _parse_claims(self._as.decode_unverified(raw))[-1].jti
                except Exception as exc:
                    raise ValueError("token has no revocable identifier") from exc
        else:
            target_id = target
        self._as.revoke(target_id)

    def serialize(self, tok: Token) -> bytes:
        token = tok.payload.get("jwt")
        if not isinstance(token, str):
            raise ValueError("token payload has no JWT")
        return token.encode("utf-8")

    def deserialize(self, raw: bytes) -> Token:
        try:
            token = raw.decode("utf-8")
            claims = self._as.decode_unverified(token)
            links = _parse_claims(claims)
            return self._token_from_jwt(token, links)
        except Exception as exc:
            raise ValueError("malformed RFC 8693 token") from exc
