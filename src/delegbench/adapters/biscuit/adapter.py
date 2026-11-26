"""Biscuit baseline adapter wrapping ``biscuit-python==0.5.0``.

Tokens are real Biscuit tokens (Ed25519, offline verifiable, Datalog checks).
Each block carries a ``db_link`` fact with the link's scope metadata; the
gateway verifies the token chain with the Rust binding, evaluates a Datalog
authorizer policy for the requested action, and checks attenuation, depth,
expiry, revocation and request containment for the leaf scope.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import time
from collections.abc import Callable
from dataclasses import dataclass

import biscuit_auth as biscuit
from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token

from delegbench.adapters.base import Adapter
from delegbench.adapters.biscuit._scope import (
    depth_valid,
    expiry_valid,
    is_scope_subset,
    scope_from_json,
    scope_matches_request,
    scope_to_json,
)

LINK_CODE = "db_link({index}, {jti}, {issuer}, {subject}, {scope});"
LINK_RULE = (
    "db_found($i, $jti, $issuer, $subject, $scope) <- db_link($i, $jti, $issuer, $subject, $scope)"
)
AUTHORIZE_POLICY = "allow if db_req_action($a), db_grant_action($a);"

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


def _link_parameters(link: _Link) -> dict[str, object]:
    return {
        "index": link.index,
        "jti": link.jti,
        "issuer": link.issuer,
        "subject": link.subject,
        "scope": scope_to_json(link.scope),
    }


def _read_links(token: biscuit.Biscuit) -> list[_Link]:
    builder = biscuit.AuthorizerBuilder()
    builder.add_code("allow if true;")
    try:
        authorizer = builder.build(token)
        facts = authorizer.query_all(biscuit.Rule(LINK_RULE))
    except Exception as exc:
        raise ValueError("failed to read biscuit link metadata") from exc
    links: list[_Link] = []
    for fact in facts:
        terms = fact.terms
        if len(terms) != 5:
            raise ValueError("malformed db_link fact")
        index, jti, issuer, subject, scope_raw = terms
        if not isinstance(index, int) or isinstance(index, bool):
            raise ValueError("invalid db_link index")
        if not isinstance(jti, str) or not isinstance(issuer, str) or not isinstance(subject, str):
            raise ValueError("invalid db_link identity")
        if not isinstance(scope_raw, str):
            raise ValueError("invalid db_link scope")
        links.append(
            _Link(
                index=index,
                jti=jti,
                issuer=issuer,
                subject=subject,
                scope=scope_from_json(scope_raw),
            )
        )
    links.sort(key=lambda item: item.index)
    if not links or [link.index for link in links] != list(range(len(links))):
        raise ValueError("biscuit link metadata is not contiguous")
    return links


class BiscuitAdapter(Adapter):
    """Biscuit capability tokens with block attenuation and Datalog checks."""

    name = "biscuit"
    version = "0.5.0"
    reimplementation = False

    def __init__(self) -> None:
        self._setup_done = False
        self._suite = "ed25519"
        self._seed = 0
        self._counter = 0
        self._root_key: biscuit.PrivateKey | None = None
        self._root_public_key: biscuit.PublicKey | None = None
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
        seed_bytes = hashlib.sha256(f"delegbench-biscuit-v1:{seed}".encode()).digest()
        root_key = biscuit.PrivateKey.from_bytes(seed_bytes, biscuit.Algorithm.Ed25519)
        self._setup_done = True
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._root_key = root_key
        self._root_public_key = root_key.public_key
        self._revoked = set()
        self._agents = set()
        self._root_authority = None

    def register_agent(self, agent_id: str) -> AgentHandle:
        self._agents.add(agent_id)
        return AgentHandle(agent_id=agent_id)

    def _require_setup(self) -> None:
        if not self._setup_done or self._root_key is None:
            raise RuntimeError("setup() must be called before issuing or delegating")

    def _next_jti(self) -> str:
        jti = f"biscuit-{self._seed}-{self._counter:06d}"
        self._counter += 1
        return jti

    def _token_from_raw(self, raw: bytes) -> Token:
        try:
            unverified = biscuit.UnverifiedBiscuit.from_bytes(raw)
            block_count = unverified.block_count()
        except Exception as exc:
            raise ValueError("malformed biscuit token") from exc
        if block_count < 1:
            raise ValueError("biscuit token has no blocks")
        token_id: str | None = None
        if self._root_public_key is not None:
            try:
                verified = biscuit.Biscuit.from_bytes(raw, self._root_public_key)
                links = _read_links(verified)
                if len(links) == block_count:
                    token_id = links[-1].jti
            except Exception:
                token_id = None
        encoded = base64.b64encode(raw).decode("ascii")
        return Token(
            system=self.name,
            suite="ed25519",
            token_id=token_id,
            chain_depth=block_count - 1,
            link_bytes=[len(raw)],
            payload={"biscuit": encoded},
        )

    def _raw_from_token(self, tok: Token) -> bytes:
        encoded = tok.payload.get("biscuit")
        if not isinstance(encoded, str):
            raise ValueError("token payload has no biscuit bytes")
        try:
            return base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("token payload has invalid base64") from exc

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        self._require_setup()
        assert self._root_key is not None
        self._root_authority = principal.agent_id
        link = _Link(
            index=0,
            jti=self._next_jti(),
            issuer=principal.agent_id,
            subject=principal.agent_id,
            scope=scope,
        )
        builder = biscuit.Biscuit.builder()
        builder.add_code(LINK_CODE, parameters=_link_parameters(link))
        token = builder.build(self._root_key)
        return self._token_from_raw(token.to_bytes())

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        if self._root_public_key is None:
            raise RuntimeError("biscuit root key is unavailable")
        try:
            raw = self._raw_from_token(parent)
            parent_token = biscuit.Biscuit.from_bytes(raw, self._root_public_key)
            links = _read_links(parent_token)
        except Exception as exc:
            raise ValueError("parent token is not a valid biscuit token") from exc
        link = _Link(
            index=len(links),
            jti=self._next_jti(),
            issuer=holder.agent_id,
            subject=child.agent_id,
            scope=narrowed,
        )
        block = biscuit.BlockBuilder()
        block.add_code(LINK_CODE, parameters=_link_parameters(link))
        attenuated = parent_token.append(block)
        return self._token_from_raw(attenuated.to_bytes())

    def _deny(self, reason_code: str, trace: list[str]) -> Decision:
        trace.append(f"deny:{reason_code}")
        return Decision(allow=False, reason_code=reason_code, trace=trace)

    def _authorize_action(self, token: biscuit.Biscuit, leaf_scope: Scope, req: Request) -> bool:
        builder = biscuit.AuthorizerBuilder()
        builder.add_code("db_req_action({action});", parameters={"action": req.action.value})
        for action in sorted(leaf_scope.actions, key=lambda item: item.value):
            builder.add_code("db_grant_action({action});", parameters={"action": action.value})
        builder.add_code(AUTHORIZE_POLICY)
        try:
            builder.build(token).authorize()
        except Exception:
            return False
        return True

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        del holder
        trace: list[str] = []
        if not self._setup_done or self._root_public_key is None:
            return self._deny("not_setup", trace)
        trace.append("setup:ok")

        try:
            raw = self._raw_from_token(tok)
        except ValueError:
            return self._deny("malformed_token", trace)
        try:
            biscuit.UnverifiedBiscuit.from_bytes(raw)
        except Exception:
            return self._deny("malformed_token", trace)
        trace.append("token_parse:ok")

        try:
            verified = biscuit.Biscuit.from_bytes(raw, self._root_public_key)
        except Exception:
            return self._deny("invalid_signature", trace)
        trace.append("signature:ok")

        try:
            links = _read_links(verified)
        except Exception:
            return self._deny("malformed_token", trace)
        if len(links) != verified.block_count():
            return self._deny("malformed_token", trace)
        trace.append("links:ok")

        if any(link.jti in self._revoked for link in links) or any(
            revocation_id in self._revoked for revocation_id in verified.revocation_ids
        ):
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

        leaf_scope = links[-1].scope
        if not self._authorize_action(verified, leaf_scope, req):
            return self._deny("out_of_scope", trace)
        trace.append("authorizer:ok")
        if not scope_matches_request(leaf_scope, req):
            return self._deny("out_of_scope", trace)
        trace.append("scope:ok")
        trace.append("allowed")
        return Decision(allow=True, reason_code="allowed", trace=trace)

    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        if self._root_authority is not None and authority.agent_id != self._root_authority:
            raise PermissionError("only the root authority can revoke Biscuit tokens")
        if isinstance(target, Token):
            if target.token_id is not None:
                self._revoked.add(target.token_id)
            try:
                raw = self._raw_from_token(target)
                unverified = biscuit.UnverifiedBiscuit.from_bytes(raw)
                revocation_ids = unverified.revocation_ids
                if revocation_ids:
                    self._revoked.add(revocation_ids[-1])
            except Exception:
                pass
        else:
            self._revoked.add(target)

    def serialize(self, tok: Token) -> bytes:
        return self._raw_from_token(tok)

    def deserialize(self, raw: bytes) -> Token:
        return self._token_from_raw(raw)
