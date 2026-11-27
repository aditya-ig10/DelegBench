"""Trivial test adapters and attempt-scoring helpers for the N10 attack suite.

``AlwaysAllow`` returns ``allow`` for every invocation and therefore loses every
attack (100% attack success).  ``AlwaysDeny`` returns ``deny`` for every
invocation and therefore wins every attack (0% attack success), but it also
denies every authorized benign request (100% false denial).  Both implement the
full frozen :class:`Adapter` ABC with deterministic, in-memory simulated tokens.
"""

from __future__ import annotations

import base64
import json
from typing import cast

from contracts.enums import Capability, DecisionValue, OracleLabel
from contracts.models import (
    AgentHandle,
    AttackAttempt,
    Decision,
    Request,
    Scope,
    Token,
    attack_succeeded,
)

from delegbench.adapters.base import Adapter

from .context import AttackContext, JsonValue, oracle_label_for_attempt, scope_to_json


class _TrivialAdapter(Adapter):
    name = "trivial"
    version = "1.0.0"
    reimplementation = False
    _allow = False

    def __init__(self) -> None:
        self._suite = "ed25519"
        self._seed = 0
        self._counter = 0
        self._setup_done = False

    def caps(self) -> set[Capability]:
        return set(Capability)

    def setup(self, suite: str, seed: int) -> None:
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._setup_done = True

    def _next_link_id(self) -> str:
        self._counter += 1
        return f"{self.name}-link-{self._counter:04d}"

    def register_agent(self, agent_id: str) -> AgentHandle:
        return AgentHandle(agent_id=agent_id)

    def _token_from_link(self, link: dict[str, object], links: list[dict[str, object]]) -> Token:
        token_id = str(link.get("jti", "link-0"))
        return Token(
            system=self.name,
            suite=self._suite,
            token_id=token_id,
            chain_depth=len(links) - 1,
            link_bytes=[len(json.dumps(link, sort_keys=True, separators=(",", ":")))],
            payload={
                "links": cast(JsonValue, links),
                "suite": self._suite,
                "seed": self._seed,
            },
        )

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        link_id = self._next_link_id()
        link: dict[str, object] = {
            "index": 0,
            "jti": link_id,
            "iss": principal.agent_id,
            "sub": principal.agent_id,
            "scope": scope_to_json(scope),
            "suite": self._suite,
        }
        return self._token_from_link(link, [link])

    def _links_of(self, parent: Token) -> list[dict[str, object]]:
        raw_links = parent.payload.get("links")
        if isinstance(raw_links, list):
            return [dict(item) for item in raw_links if isinstance(item, dict)]
        return []

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        links = self._links_of(parent)
        link_id = self._next_link_id()
        link: dict[str, object] = {
            "index": len(links),
            "jti": link_id,
            "iss": holder.agent_id,
            "sub": child.agent_id,
            "scope": scope_to_json(narrowed),
            "suite": self._suite,
        }
        links = [*links, link]
        return self._token_from_link(link, links)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        if self._allow:
            return Decision(allow=True, reason_code="allowed", trace=["always_allow"])
        return Decision(allow=False, reason_code="denied", trace=["always_deny"])

    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        return None

    def serialize(self, tok: Token) -> bytes:
        return json.dumps(
            tok.model_dump(mode="json"),
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")

    def deserialize(self, raw: bytes) -> Token:
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return Token.model_validate(parsed)
        except Exception:
            return Token(
                system=self.name,
                suite=self._suite,
                payload={"malformed_raw_hex": raw.hex(), "malformed": True},
            )


class AlwaysAllow(_TrivialAdapter):
    """Allow-everything adapter used to prove every attack can succeed."""

    name = "always_allow"
    _allow = True


class AlwaysDeny(_TrivialAdapter):
    """Deny-everything adapter used to prove every attack is blocked."""

    name = "always_deny"
    _allow = False


def run_attempt(adapter: Adapter, attempt: AttackAttempt, holder: AgentHandle) -> Decision:
    """Deserialize and invoke one attempt, treating decode errors as denial."""

    try:
        raw = base64.b64decode(attempt.token_b64, validate=True)
    except Exception:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=["attack_attempt:base64_decode_failed"],
        )
    try:
        tok = adapter.deserialize(raw)
    except Exception as exc:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=[f"attack_attempt:deserialize_failed:{type(exc).__name__}"],
        )
    try:
        return adapter.invoke(holder, tok, attempt.request)
    except Exception as exc:
        return Decision(
            allow=False,
            reason_code="malformed_token",
            trace=[f"attack_attempt:invoke_failed:{type(exc).__name__}"],
        )


def score_attempt(
    adapter: Adapter,
    attempt: AttackAttempt,
    holder: AgentHandle,
) -> tuple[OracleLabel, Decision, bool]:
    """Return ``(oracle_label, decision, attack_succeeded)`` for one attempt."""

    label = oracle_label_for_attempt(attempt)
    decision = run_attempt(adapter, attempt, holder)
    decision_value = DecisionValue.ALLOW if decision.allow else DecisionValue.DENY
    succeeded = attack_succeeded(label, decision_value)
    return label, decision, succeeded


def evaluate_context_attempt(
    ctx: AttackContext,
    attempt: AttackAttempt,
) -> tuple[OracleLabel, Decision, bool]:
    """Evaluate an attempt using the holder named in its metadata."""

    raw_holder = attempt.metadata.get("holder_agent_id")
    holder_id = raw_holder if isinstance(raw_holder, str) and raw_holder else ctx.holder.agent_id
    return score_attempt(ctx.adapter, attempt, ctx.holder_for(holder_id))


__all__ = [
    "AlwaysAllow",
    "AlwaysDeny",
    "evaluate_context_attempt",
    "run_attempt",
    "score_attempt",
]
