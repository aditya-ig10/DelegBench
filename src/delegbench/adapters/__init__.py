"""Adapter package: frozen ABC and shared contract re-exports."""

from delegbench.adapters.base import (
    Adapter,
    AgentHandle,
    Capability,
    Decision,
    Request,
    Scope,
    Token,
)

__all__ = [
    "Adapter",
    "AgentHandle",
    "Capability",
    "Decision",
    "Request",
    "Scope",
    "Token",
]
