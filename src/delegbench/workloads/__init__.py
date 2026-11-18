"""Benign delegation workload generator for DelegBench (N09).

Public API:
    generate_workload(config) -> Workload
    generate_preset(preset, seed, **overrides) -> Workload
    config_for_preset(preset, seed, **overrides) -> WorkloadConfig
    WorkloadConfig, DelegationNode, WorkloadInvocation, Workload, WorkloadStats, EdgeCase
    PRESET_DEFAULTS
"""

from .generator import (
    LONG_PATH_SEGMENTS,
    NEAR_EXPIRY_MARGIN_SECONDS,
    PRESET_DEFAULTS,
    ROOT_VALIDITY_SECONDS,
    SKEW_WINDOW_SECONDS,
    config_for_preset,
    generate_preset,
    generate_workload,
)
from .models import (
    DelegationNode,
    EdgeCase,
    NarrowingStrategy,
    Workload,
    WorkloadConfig,
    WorkloadInvocation,
    WorkloadStats,
    scope_to_canonical,
)

__all__ = [
    "LONG_PATH_SEGMENTS",
    "NEAR_EXPIRY_MARGIN_SECONDS",
    "PRESET_DEFAULTS",
    "ROOT_VALIDITY_SECONDS",
    "SKEW_WINDOW_SECONDS",
    "DelegationNode",
    "EdgeCase",
    "NarrowingStrategy",
    "Workload",
    "WorkloadConfig",
    "WorkloadInvocation",
    "WorkloadStats",
    "config_for_preset",
    "generate_preset",
    "generate_workload",
    "scope_to_canonical",
]
