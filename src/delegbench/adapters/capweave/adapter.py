"""Competitor adapter wrapping the pinned ``capweave==0.1.1`` library.

CapWeave's Ed25519 signature-chained tokens, blinded caveats, holder-of-key
PoP, CISA separation-of-duties roles, signed revocation epoch lists and PEP
are used directly.  The wrapper translates benchmark ``Scope`` objects into
CapWeave scopes and keeps the exact benchmark scope metadata in signed
``node_id`` values so the benchmark's glob/caveat lattice is not weakened by
CapWeave's simpler resource matcher.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, cast

from capweave import (  # type: ignore[import-untyped]
    BlindedCaveat,
    BudgetSplitManifest,
    CapabilityToken,
    Caveat,
    EffectBudget,
    EffectCost,
    KeyPair,
    PolicyEnforcementPoint,
    PolicyViolationError,
    RevocationAuthority,
    Role,
    verify_token_chain,
)
from capweave import Scope as CWScope
from capweave.crypto import b64u_encode, canonical_json  # type: ignore[import-untyped]
from capweave.tokens import PoPProof  # type: ignore[import-untyped]
from contracts.enums import Action, Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from delegbench.adapters.base import Adapter
from delegbench.adapters.capweave._scope import (
    depth_valid,
    expiry_valid,
    is_scope_subset,
    scope_from_dict,
    scope_matches_request,
)

ISSUED_AT = -1_000_000.0
FAR_TTL = 1_000_000_000_000_000.0
DEPTH_OFFSET = 1_000_000
UNBOUNDED_DEPTH = 1_000_000_000
FANOUT_SLOTS = 16

EMPTY_RESOURCE_SENTINEL = "delegbench:empty-resource"
EMPTY_ACTION_SENTINEL = "delegbench:empty-action"

ROOT_BUDGET = EffectBudget(
    max_rows=10**40,
    max_writes=10**40,
    max_spend_usd=0.0,
    max_calls=10**40,
)

NODE_PREFIX = "dbcw1."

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
        "pop_invalid",
        "replay_detected",
        "out_of_scope",
    }
)


@dataclass(frozen=True)
class _Meta:
    jti: str
    scope: Scope


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _unb64u(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _deterministic_keypair(label: str) -> KeyPair:
    raw = hashlib.sha256(label.encode("utf-8")).digest()
    private = Ed25519PrivateKey.from_private_bytes(raw)
    return KeyPair(private_key=private, public_key=private.public_key())


def _meta_from_scope(jti: str, scope: Scope) -> _Meta:
    return _Meta(jti=jti, scope=scope)


def _encode_meta(meta: _Meta) -> str:
    data = {
        "a": sorted(action.value for action in meta.scope.actions),
        "c": {key: meta.scope.caveats[key] for key in sorted(meta.scope.caveats)},
        "d": meta.scope.max_depth,
        "e": meta.scope.expires_at,
        "j": meta.jti,
        "r": meta.scope.resource,
        "v": 1,
    }
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return NODE_PREFIX + _b64u(raw)


def _decode_meta(node_id: str) -> _Meta:
    if not node_id.startswith(NODE_PREFIX):
        raise ValueError("unexpected capweave node_id domain")
    raw = _unb64u(node_id[len(NODE_PREFIX) :])
    data: object = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("capweave node metadata is not an object")
    fields = cast(dict[str, object], data)
    if fields.get("v") != 1:
        raise ValueError("unsupported capweave node metadata version")
    jti = fields.get("j")
    resource = fields.get("r")
    if not isinstance(jti, str) or not isinstance(resource, str):
        raise ValueError("invalid capweave node identity fields")
    actions = fields.get("a")
    caveats = fields.get("c")
    if not isinstance(actions, list) or not isinstance(caveats, dict):
        raise ValueError("invalid capweave node scope fields")
    scope = scope_from_dict(
        {
            "resource": resource,
            "actions": actions,
            "caveats": caveats,
            "expires_at": fields.get("e"),
            "max_depth": fields.get("d"),
        }
    )
    return _Meta(jti=jti, scope=scope)


def _role_for_scope(scope: Scope, parent_role: Role | None = None) -> Role:
    values = {action.value for action in scope.actions}
    if not values:
        return parent_role if parent_role is not None else Role.READER
    if values <= {Action.READ.value}:
        return Role.READER
    if Action.READ.value not in values:
        return Role.ACTUATOR
    return Role.ORCHESTRATOR


def _action_class(role: Role, action: Action) -> str:
    if role is Role.READER:
        return "read"
    if role is Role.ACTUATOR:
        return "write" if action in {Action.WRITE, Action.DELETE} else "actuate"
    return "meta"


def _approximate_resource(resource: str) -> str:
    if "*" not in resource:
        return resource
    prefix = resource.split("*", 1)[0]
    if not prefix:
        return "*"
    core = prefix.rstrip("/")
    return f"{core}/*" if core else "*"


def _cw_scope(scope: Scope, index: int) -> CWScope:
    depth_cap = UNBOUNDED_DEPTH if scope.max_depth is None else scope.max_depth
    cw_depth = DEPTH_OFFSET + depth_cap - index
    resources = sorted(
        {
            scope.resource,
            _approximate_resource(scope.resource),
            EMPTY_RESOURCE_SENTINEL,
        }
    )
    actions = sorted(
        {
            *(action.value for action in scope.actions),
            EMPTY_ACTION_SENTINEL,
        }
    )
    return CWScope(
        resources=tuple(resources),
        actions=tuple(actions),
        max_depth=cw_depth,
        allow_external_sink=False,
    )


def _cw_role_scope(scope: Scope, role: Role, index: int) -> CWScope:
    base = _cw_scope(scope, index)
    extra = {
        Role.READER: {"read"},
        Role.ACTUATOR: {"write", "actuate"},
        Role.ORCHESTRATOR: {"meta"},
    }[role]
    actions = tuple(sorted(set(base.actions) | extra))
    return CWScope(
        resources=base.resources,
        actions=actions,
        max_depth=base.max_depth,
        allow_external_sink=False,
    )


def _ttl_for(expires_at: float | None) -> float:
    if expires_at is None:
        return FAR_TTL
    return float(expires_at) - ISSUED_AT


def _caveat_to_cw(key: str, value: object) -> Caveat:
    if key.startswith("max_") and isinstance(value, (int, float)) and not isinstance(value, bool):
        return Caveat(key=key[4:], op="lte", value=value)
    if key.startswith("min_") and isinstance(value, (int, float)) and not isinstance(value, bool):
        return Caveat(key=key[4:], op="gte", value=value)
    return Caveat(key=key, op="eq", value=value)


def _blinded_for(seed: int, key: str, value: object) -> BlindedCaveat:
    canonical = canonical_json({"k": key, "v": value})
    material = (
        b"delegbench-capweave-caveat-v1:"
        + str(seed).encode("ascii")
        + b":"
        + key.encode("utf-8")
        + b":"
        + canonical
    )
    salt = b64u_encode(hashlib.sha256(material).digest()[:16])
    return BlindedCaveat.create(_caveat_to_cw(key, value), salt_b64=salt)


def _scope_caveats(seed: int, scope: Scope) -> list[BlindedCaveat]:
    return [_blinded_for(seed, key, scope.caveats[key]) for key in sorted(scope.caveats)]


def _share_budget(budget: EffectBudget) -> EffectBudget:
    return EffectBudget(
        max_rows=budget.max_rows // FANOUT_SLOTS,
        max_writes=budget.max_writes // FANOUT_SLOTS,
        max_spend_usd=0.0,
        max_calls=budget.max_calls // FANOUT_SLOTS,
    )


def _map_chain_reason(reason: str) -> str:
    if reason in {
        "empty_chain",
        "malformed_root_link",
        "invalid_caveat_root",
        "invalid_rel_signature",
    }:
        return "malformed_token"
    if reason.startswith("invalid_link_signature") or reason in {
        "untrusted_root_issuer",
    }:
        return "invalid_signature"
    if reason in {
        "broken_issuer_chain",
        "broken_parent_node_id",
        "broken_prev_link_digest",
        "delegation_cycle_detected",
    }:
        return "chain_binding_failed"
    if reason in {"token_expired", "token_not_yet_valid"}:
        return "expired"
    if reason.startswith("revoked_ancestor"):
        return "revoked"
    if reason in {
        "scope_escalation_forbidden",
        "ttl_extension_forbidden",
        "child_issued_before_parent",
        "cisa_sod_role_violation",
        "budget_escalation_forbidden",
        "caveat_stripping_forbidden",
        "incomplete_split_manifest",
        "split_manifest_digest_mismatch",
        "invalid_split_manifest",
        "invalid_split_slot",
        "split_slot_budget_exceeded",
    }:
        return "attenuation_failed"
    if reason in {"pop_nonce_replayed"}:
        return "replay_detected"
    if reason.startswith("pop_"):
        return "pop_invalid"
    if reason in {"cisa_sod_action_forbidden", "scope_denied"}:
        return "out_of_scope"
    if reason.startswith("caveat_predicate_failed"):
        return "out_of_scope"
    if reason in {"missing_caveat_disclosure", "caveat_commitment_mismatch"}:
        return "malformed_token"
    if reason.startswith(("budget_exceeded", "unsplit_fanout", "conflicting_split", "split_slot")):
        return "attenuation_failed"
    return "out_of_scope"


class CapWeaveAdapter(Adapter):
    """Adapter wrapping CapWeave tokens and its policy enforcement point."""

    name = "capweave"
    version = "0.1.1"
    reimplementation = False

    def __init__(self) -> None:
        self._setup_done = False
        self._suite = "ed25519"
        self._seed = 0
        self._counter = 0
        self._root_authority: str | None = None
        self._agents: set[str] = set()
        self._agent_keys: dict[str, KeyPair] = {}
        self._root_keypair = _deterministic_keypair("delegbench-capweave-root-v1:0")
        self._root_pubkey = self._root_keypair.public_b64
        self._revocation = RevocationAuthority(self._root_keypair)
        self._pep = PolicyEnforcementPoint(self._root_pubkey)
        self._fanout_slots: dict[str, int] = {}
        self._node_by_jti: dict[str, str] = {}
        self.clock: Callable[[], float] = time.time

    def caps(self) -> set[Capability]:
        return {
            Capability.ATTENUATION,
            Capability.CHAIN_BINDING,
            Capability.POP,
            Capability.REPLAY_PROTECTION,
            Capability.REVOCATION,
            Capability.OFFLINE_VERIFY,
        }

    def setup(self, suite: str, seed: int) -> None:
        self._setup_done = True
        self._suite = suite
        self._seed = seed
        self._counter = 0
        self._root_authority = None
        self._agents = set()
        self._agent_keys = {}
        self._root_keypair = _deterministic_keypair(f"delegbench-capweave-root-v1:{seed}")
        self._root_pubkey = self._root_keypair.public_b64
        self._revocation = RevocationAuthority(self._root_keypair)
        self._pep = PolicyEnforcementPoint(self._root_pubkey)
        self._fanout_slots = {}
        self._node_by_jti = {}

    def register_agent(self, agent_id: str) -> AgentHandle:
        self._agents.add(agent_id)
        return AgentHandle(agent_id=agent_id)

    def _key_for(self, agent_id: str) -> KeyPair:
        key = self._agent_keys.get(agent_id)
        if key is None:
            key = _deterministic_keypair(f"delegbench-capweave-agent-v1:{self._seed}:{agent_id}")
            self._agent_keys[agent_id] = key
        return key

    def _next_jti(self) -> str:
        jti = f"cw-{self._seed}-{self._counter:06d}"
        self._counter += 1
        return jti

    def _require_setup(self) -> None:
        if not self._setup_done:
            raise RuntimeError("setup() must be called before issuing or delegating")

    def _token_from_capability(self, token: CapabilityToken) -> Token:
        metas = [_decode_meta(link.node_id) for link in token.links]
        for link, meta in zip(token.links, metas, strict=True):
            self._node_by_jti[meta.jti] = link.node_id
        wire = token.to_wire_json()
        link_bytes = [len(canonical_json(link.to_wire_dict())) for link in token.links]
        return Token(
            system=self.name,
            suite="ed25519",
            token_id=metas[-1].jti,
            chain_depth=len(token.links) - 1,
            link_bytes=link_bytes,
            payload={"capweave": wire},
        )

    def _open_capability(self, token: Token) -> CapabilityToken:
        raw = token.payload.get("capweave")
        if not isinstance(raw, str):
            raise ValueError("token payload has no capweave wire token")
        return CapabilityToken.from_wire_json(raw)

    def _metas(self, token: CapabilityToken) -> list[_Meta]:
        return [_decode_meta(link.node_id) for link in token.links]

    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        self._require_setup()
        self._root_authority = principal.agent_id
        key = self._key_for(principal.agent_id)
        role = _role_for_scope(scope)
        jti = self._next_jti()
        meta = _meta_from_scope(jti, scope)
        node_id = _encode_meta(meta)
        caveats = _scope_caveats(self._seed, scope)
        cw_scope = _cw_role_scope(scope, role, 0)
        token = CapabilityToken.mint_root(
            root_keypair=self._root_keypair,
            delegate_pubkey=key.public_b64,
            role=role,
            scope=cw_scope,
            budget=ROOT_BUDGET,
            ttl_seconds=_ttl_for(scope.expires_at),
            caveats=caveats,
            node_id=node_id,
            issued_at=ISSUED_AT,
        )
        return self._token_from_capability(token)

    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        self._require_setup()
        cap = self._open_capability(parent)
        metas = self._metas(cap)
        parent_meta = metas[-1]
        if not is_scope_subset(narrowed, parent_meta.scope):
            raise ValueError("scope_escalation: child scope is not a subset of parent")
        holder_key = self._key_for(holder.agent_id)
        if holder_key.public_b64 != cap.leaf.delegate_pubkey:
            raise PermissionError("holder key does not match parent leaf delegate")
        child_key = self._key_for(child.agent_id)
        parent_role = cap.leaf.role
        role = _role_for_scope(narrowed, parent_role)
        index = len(cap.links)
        jti = self._next_jti()
        meta = _meta_from_scope(jti, narrowed)
        node_id = _encode_meta(meta)
        parent_node_id = cap.leaf.node_id
        slot = self._fanout_slots.get(parent_node_id, 0)
        if slot >= FANOUT_SLOTS:
            raise ValueError("capweave fan-out limit exceeded for parent node")
        self._fanout_slots[parent_node_id] = slot + 1
        allocations = [_share_budget(cap.leaf.budget) for _ in range(FANOUT_SLOTS)]
        manifest = BudgetSplitManifest.create(
            parent_node_id=parent_node_id,
            parent_link_digest=cap.leaf.digest(),
            parent_budget=cap.leaf.budget,
            allocations=allocations,
            issuer_keypair=holder_key,
        )
        child_budget = allocations[slot]
        extra_caveats = _scope_caveats(self._seed, narrowed)
        ttl = None if narrowed.expires_at is None else _ttl_for(narrowed.expires_at)
        try:
            delegated = cap.attenuate(
                holder_keypair=holder_key,
                delegate_pubkey=child_key.public_b64,
                role=role,
                scope=_cw_role_scope(narrowed, role, index),
                budget=child_budget,
                ttl_seconds=ttl,
                extra_caveats=extra_caveats,
                split_manifest=manifest,
                split_slot=slot,
                node_id=node_id,
                issued_at=ISSUED_AT,
            )
        except PolicyViolationError as exc:
            raise ValueError(f"attenuation_failed: {exc}") from exc
        return self._token_from_capability(delegated)

    def _disclosures(self, scopes: list[Scope]) -> list[BlindedCaveat]:
        by_commitment: dict[str, BlindedCaveat] = {}
        for scope in scopes:
            for key in sorted(scope.caveats):
                item = _blinded_for(self._seed, key, scope.caveats[key])
                by_commitment[item.commitment] = item
        return [by_commitment[key] for key in sorted(by_commitment)]

    def _deny(self, reason_code: str, trace: list[str]) -> Decision:
        trace.append(f"deny:{reason_code}")
        return Decision(allow=False, reason_code=reason_code, trace=trace)

    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        trace: list[str] = []
        if not self._setup_done:
            return self._deny("not_setup", trace)
        trace.append("setup:ok")

        try:
            cap = self._open_capability(tok)
        except Exception:
            return self._deny("malformed_token", trace)
        try:
            metas = self._metas(cap)
            scopes = [meta.scope for meta in metas]
        except Exception:
            return self._deny("malformed_token", trace)
        trace.append("token_parse:ok")

        now = float(self.clock())
        rel = self._revocation.latest_rel
        try:
            chain_result = verify_token_chain(cap, self._root_pubkey, rel=rel, now=now)
        except Exception:
            return self._deny("malformed_token", trace)
        if not chain_result.valid:
            trace.append(f"chain:{chain_result.reason}")
            return self._deny(_map_chain_reason(chain_result.reason), trace)
        trace.append("signature:ok")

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
        trace.append("scope:ok")

        holder_key = self._key_for(holder.agent_id)
        if holder.agent_id not in self._agents or holder_key.public_b64 != cap.leaf.delegate_pubkey:
            return self._deny("pop_invalid", trace)

        role = cap.leaf.role
        action_class = _action_class(role, req.action)
        nonce = b64u_encode(
            hashlib.sha256(
                canonical_json(
                    {
                        "holder": holder.agent_id,
                        "request_id": req.request_id,
                        "token_digest": cap.token_digest(),
                    }
                )
            ).digest()
        )
        proof = PoPProof.create(
            holder_key,
            cap,
            method=req.action.value,
            resource=req.resource,
            args=req.args,
            nonce=nonce,
            timestamp=now,
        )
        disclosures = self._disclosures(scopes)
        caveat_context: dict[str, Any] = dict(cast(Mapping[str, Any], req.args))
        decided = self._pep.authorize(
            cap,
            proof,
            action_class=action_class,
            method=req.action.value,
            resource=req.resource,
            args=req.args,
            cost=EffectCost(calls=1),
            disclosures=disclosures,
            caveat_context=caveat_context,
            now=now,
        )
        if not decided.allowed:
            trace.append(f"pep:{decided.reason}")
            return self._deny(_map_chain_reason(decided.reason), trace)
        trace.append("pop:ok")
        trace.append("pep:ok")
        trace.append("allowed")
        return Decision(allow=True, reason_code="allowed", trace=trace)

    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        if self._root_authority is not None and authority.agent_id != self._root_authority:
            raise PermissionError("only the root authority can revoke capweave tokens")
        node_ids: list[str]
        if isinstance(target, Token):
            cap = self._open_capability(target)
            node_ids = [cap.leaf.node_id]
        elif target in self._node_by_jti:
            node_ids = [self._node_by_jti[target]]
        else:
            node_ids = [target]
        rel = self._revocation.revoke(*node_ids, issued_at=ISSUED_AT)
        self._pep.update_rel(rel)

    def serialize(self, tok: Token) -> bytes:
        raw = tok.payload.get("capweave")
        if not isinstance(raw, str):
            raise ValueError("token payload has no capweave wire token")
        return raw.encode("utf-8")

    def deserialize(self, raw: bytes) -> Token:
        try:
            text = raw.decode("utf-8")
            cap = CapabilityToken.from_wire_json(text)
            return self._token_from_capability(cap)
        except Exception as exc:
            raise ValueError("malformed capweave token") from exc
