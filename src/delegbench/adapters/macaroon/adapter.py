"""Macaroon baseline adapter wrapping ``pymacaroons==0.13.0``.

Root authority macaroons are HMAC-authenticated. Delegation appends first-party
caveats carrying the next link's scope metadata; the verifying service checks
the root key, caveat chain, attenuation, expiry, depth, revocation and the
request.  First-party caveats are bearer credentials: there is no holder proof.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import cast

from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token
from pymacaroons import Macaroon, Verifier

from delegbench.adapters.base import Adapter
from delegbench.adapters.macaroon._scope import (
    depth_valid,
    expiry_valid,
    is_scope_subset,
    scope_from_dict,
    scope_matches_request,
    scope_to_dict,
)

CAVEAT_PREFIX = "delegbench:link:v1:"
LOCATION = "delegbench-gateway"

REASON_CODES: frozenset[str] = frozenset(
    {
        "allowed",
        "not_setup",
        "malformed_token",
        "invalid_signature",
        "revoked",
        "attenuation_failed",
        "depth_exceeded",
        "expired",
        "out_of_scope",
    }
)


@dataclass(frozen=True)
class _Link:
    index: int
    jti: str
    issuer: str
    subject: str
    scope: Scope


def _encode_caveat(link: _Link) -> str:
    payload = {
        "index": link.index,
        "jti": link.jti,
        "issuer": link.issuer,
        "subject": link.subject,
        "scope": scope_to_dict(link.scope),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    encoded = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return CAVEAT_PREFIX + encoded


def _decode_caveat(predicate: str) -> _Link:
    if not predicate.startswith(CAVEAT_PREFIX):
        raise ValueError("unexpected caveat prefix")
    encoded = predicate[len(CAVEAT_PREFIX) :]
    padding = "=" * (-len(encoded) % 4)
    try:
        raw = base64.urlsafe_b64decode(encoded + padding)
        data: object = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError("malformed caveat payload") from exc
    if not isinstance(data, dict):
        raise ValueError("caveat payload is not an object")
    fields = cast(dict[str, object], data)
    index = fields.get("index")
    jti = fields.get("jti")
    issuer = fields.get("issuer")
    subject = fields.get("subject")
    if not isinstance(index, int) or isinstance(index, bool):
        raise ValueError("invalid caveat index")
    if not isinstance(jti, str) or not isinstance(issuer, str) or not isinstance(subject, str):
        raise ValueError("invalid caveat identity fields")
    scope = scope_from_dict(fields.get("scope"))
    return _Link(index=index, jti=jti, issuer=issuer, subject=subject, scope=scope)


def _parse_links(macaroon: Macaroon) -> list[_Link]:
    links: list[_Link] = []
    for caveat in macaroon.caveats:
        if not caveat.first_party():
            raise ValueError("third-party caveats are not supported")
        predicate = cast(str, caveat.caveat_id)
        link = _decode_caveat(predicate)
        if link.index != len(links):
            raise ValueError("non-contiguous link index")
        links.append(link)
    if not links:
        raise ValueError("macaroon has no delegation links")
    return links


class MacaroonAdapter(Adapter):
    """Macaroon chain with caveat attenuation and a verifying service."""

    name = "macaroon"
    version = "0.13.0"
    reimplementation = False

    def __init__(self) -> None:
        self._setup_done = False
        self._suite = "hmac-sha256"
        self._seed = 0
        self._counter = 0
        self._root_key = b""
        self._revoked: set[str] = set()
        self._agents: set[str] = set()
        self._root_authority: str | None = None
        self.clock: Callable[[], float] = time.time

    def caps(self) -> set[Capability]:
        return {
            Capability.ATTENUATION,
            Capability.OFFLINE_VERIFY,
            Capability.REVOCATION,
        }

    def setup(self, suite: str, seed: int) -> None:
        self._setup_done = True
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._revoked = set()
        self._agents = set()
        self._root_authority = None
        self._root_key = hashlib.sha256(f"delegbench-macaroon-v1:{seed}".encode()).digest()

    def register_agent(self, agent_id: str) -> AgentHandle:
        self._agents.add(agent_id)
        return AgentHandle(agent_id=agent_id)

    def _next_jti(self) -> str:
        jti = f"mac-{self._seed}-{self._counter:06d}"
        self._counter += 1
        return jti

    def _require_setup(self) -> None:
        if not self._setup_done:
            raise RuntimeError("setup() must be called before issuing or delegating")

    def _token_from_macaroon(self, macaroon: Macaroon) -> Token:
        links = _parse_links(macaroon)
        raw = cast(str, macaroon.serialize())
        raw_bytes = raw.encode("ascii")
        return Token(
            system=self.name,
            suite="hmac-sha256",
            token_id=links[-1].jti,
            chain_depth=len(links) - 1,
            link_bytes=[len(raw_bytes)],
            payload={"macaroon": raw},
        )

    def _open_parent(self, parent: Token) -> tuple[str, list[_Link]]:
        raw = parent.payload.get("macaroon")
        if not isinstance(raw, str):
            raise ValueError("parent token is missing a macaroon")
        try:
            macaroon = Macaroon.deserialize(raw)
        except Exception as exc:
            raise ValueError("malformed macaroon token") from exc
        return raw, _parse_links(macaroon)

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        self._require_setup()
        self._root_authority = principal.agent_id
        jti = self._next_jti()
        macaroon = Macaroon(location=LOCATION, identifier=jti, key=self._root_key)
        link = _Link(
            index=0,
            jti=jti,
            issuer=principal.agent_id,
            subject=principal.agent_id,
            scope=scope,
        )
        macaroon.add_first_party_caveat(_encode_caveat(link))
        return self._token_from_macaroon(macaroon)

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        raw, links = self._open_parent(parent)
        macaroon = Macaroon.deserialize(raw)
        link = _Link(
            index=len(links),
            jti=self._next_jti(),
            issuer=holder.agent_id,
            subject=child.agent_id,
            scope=narrowed,
        )
        macaroon.add_first_party_caveat(_encode_caveat(link))
        return self._token_from_macaroon(macaroon)

    def _deny(self, reason_code: str, trace: list[str]) -> Decision:
        trace.append(f"deny:{reason_code}")
        return Decision(allow=False, reason_code=reason_code, trace=trace)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        del holder
        trace: list[str] = []
        if not self._setup_done:
            return self._deny("not_setup", trace)
        trace.append("setup:ok")

        raw = tok.payload.get("macaroon")
        if not isinstance(raw, str):
            return self._deny("malformed_token", trace)
        try:
            macaroon = Macaroon.deserialize(raw)
        except Exception:
            return self._deny("malformed_token", trace)
        trace.append("token_parse:ok")

        try:
            verifier = Verifier()
            verifier.satisfy_general(
                lambda predicate: isinstance(predicate, str) and predicate.startswith(CAVEAT_PREFIX)
            )
            verifier.verify(macaroon, self._root_key)
        except Exception:
            return self._deny("invalid_signature", trace)
        trace.append("signature:ok")

        try:
            links = _parse_links(macaroon)
        except Exception:
            return self._deny("malformed_token", trace)
        trace.append("links:ok")

        if any(link.jti in self._revoked for link in links):
            return self._deny("revoked", trace)
        trace.append("revocation:ok")

        for index in range(1, len(links)):
            if not is_scope_subset(links[index].scope, links[index - 1].scope):
                return self._deny("attenuation_failed", trace)
        trace.append("attenuation:ok")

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
            raise PermissionError("only the root authority can revoke macaroons")
        if isinstance(target, Token):
            target_id = target.token_id
            if target_id is None:
                raw = target.payload.get("macaroon")
                if not isinstance(raw, str):
                    raise ValueError("token has no revocable identifier")
                target_id = _parse_links(Macaroon.deserialize(raw))[-1].jti
        else:
            target_id = target
        self._revoked.add(target_id)

    def serialize(self, tok: Token) -> bytes:
        raw = tok.payload.get("macaroon")
        if not isinstance(raw, str):
            raise ValueError("token payload has no serialized macaroon")
        return raw.encode("ascii")

    def deserialize(self, raw: bytes) -> Token:
        try:
            text = raw.decode("ascii")
            macaroon = Macaroon.deserialize(text)
            return self._token_from_macaroon(macaroon)
        except Exception as exc:
            raise ValueError("malformed macaroon token") from exc
