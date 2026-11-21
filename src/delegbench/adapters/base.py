"""Frozen adapter interface for DelegBench (MASTER_PROMPT section 5.1)."""

from abc import ABC, abstractmethod

from contracts.enums import Capability
from contracts.models import AgentHandle, Decision, Request, Scope, Token

__all__ = [
    "Adapter",
    "AgentHandle",
    "Capability",
    "Decision",
    "Request",
    "Scope",
    "Token",
]


class Adapter(ABC):
    """Protocol adapter ABC. Adapters never see oracle labels."""

    name: str
    version: str
    reimplementation: bool

    @abstractmethod
    def caps(self) -> set[Capability]:
        """Capabilities this adapter honestly claims."""

    @abstractmethod
    def setup(self, suite: str, seed: int) -> None:
        """Initialize adapter state for a PQC suite and deterministic seed."""

    @abstractmethod
    def register_agent(self, agent_id: str) -> AgentHandle:
        """Register an agent identity; keys stay in adapter memory."""

    @abstractmethod
    def issue_root(self, principal: AgentHandle, scope: Scope) -> Token:
        """Issue a root token for a principal."""

    @abstractmethod
    def delegate(
        self,
        holder: AgentHandle,
        parent: Token,
        child: AgentHandle,
        narrowed: Scope,
    ) -> Token:
        """Create a child token attenuating `parent` for `child`."""

    @abstractmethod
    def invoke(self, holder: AgentHandle, tok: Token, req: Request) -> Decision:
        """Run the full gateway verification path for a request."""

    @abstractmethod
    def revoke(self, authority: AgentHandle, target: Token | str) -> None:
        """Revoke a token or revocation identifier as the given authority."""

    @abstractmethod
    def serialize(self, tok: Token) -> bytes:
        """Serialize a token for size metrics, transport and attacks."""

    @abstractmethod
    def deserialize(self, raw: bytes) -> Token:
        """Parse raw token bytes back into a token."""
