"""Adaptive adversary for DelegBench (N12).

Public API
----------
``AdaptiveConfig`` / ``adaptive_attack``
    Run the feedback-driven UCB bandit over the registered strategies against
    any :class:`~delegbench.adapters.base.Adapter` and return an
    :class:`AdaptiveResult` with budget-curve points, strategy statistics and
    per-query attempt records.
``adaptive_attack_multi``
    Aggregate the budget curve over a sequence of seeds (fresh adapter per
    seed); use :data:`PUBLIC_ATTACK_SEEDS` for public runs.
``PUBLIC_ATTACK_SEEDS`` / ``HELDOUT_ATTACK_SEEDS`` / ``generate_heldout_material``
    80/20 public/held-out seed split.  Held-out material is generated into the
    gitignored ``src/delegbench/attacks/heldout/`` directory.
``STRATEGY_NAMES`` / ``STRATEGY_DEFINITIONS``
    Registered strategies: byte mutation, field-aware JSON/JWT/CBOR mutation,
    chain splicing, replay with perturbation, link reordering and suite
    downgrade.
``LLMProvider`` / ``LLMProviderNotConfiguredError``
    Optional LLM-guided strategy selection.  Disabled by default; when enabled
    an explicit offline/local provider must be injected (no bundled network
    client).

Independence: modules in this package use only the frozen ``Adapter`` ABC,
``serialize``/``deserialize``, ``contracts``, ``delegbench.oracle`` and the
frozen ``delegbench.attacks`` public API.  They never import, read or mention
any protocol adapter implementation; ``tests/adversary/test_import_lint.py``
enforces this.
"""

from .bandit import StrategyStats, UCBBandit
from .cbor import CBORError
from .cbor import decode as cbor_decode
from .cbor import encode as cbor_encode
from .context import (
    DEFAULT_NOW,
    DecisionEvaluation,
    build_attack_context,
    evaluate_attempt,
    prepare_unauthorized,
    token_from_b64,
    token_to_b64,
)
from .feedback import FeedbackState
from .heldout import (
    default_heldout_dir,
    generate_heldout_material,
    heldout_manifest,
    heldout_seed_material,
)
from .llm import LLMObservation, LLMProvider, LLMProviderNotConfiguredError, require_llm_provider
from .rng import derive_rng, derive_seed
from .search import (
    DEFAULT_BUDGETS,
    DEFAULT_SUITE,
    AdaptiveConfig,
    AdaptiveResult,
    AggregatedCurve,
    AggregatedCurvePoint,
    AttemptRecord,
    CurvePoint,
    adaptive_attack,
    adaptive_attack_multi,
)
from .seeds import (
    ATTACK_SEED_BASE,
    ATTACK_SEED_POOL,
    HELDOUT_ATTACK_SEEDS,
    HELDOUT_FRACTION,
    PUBLIC_ATTACK_SEEDS,
    PUBLIC_FRACTION,
    is_public_seed,
    public_seeds,
    reserved_seeds,
)
from .strategies import (
    DEFAULT_STRATEGIES,
    STRATEGY_DEFINITIONS,
    STRATEGY_NAMES,
    FrozenBases,
    StrategyDefinition,
    StrategyResources,
    build_strategy_resources,
    generate_strategy_attempt,
)

__all__ = [
    "ATTACK_SEED_BASE",
    "ATTACK_SEED_POOL",
    "DEFAULT_BUDGETS",
    "DEFAULT_NOW",
    "DEFAULT_STRATEGIES",
    "DEFAULT_SUITE",
    "HELDOUT_ATTACK_SEEDS",
    "HELDOUT_FRACTION",
    "PUBLIC_ATTACK_SEEDS",
    "PUBLIC_FRACTION",
    "STRATEGY_DEFINITIONS",
    "STRATEGY_NAMES",
    "AdaptiveConfig",
    "AdaptiveResult",
    "AggregatedCurve",
    "AggregatedCurvePoint",
    "AttemptRecord",
    "CBORError",
    "CurvePoint",
    "DecisionEvaluation",
    "FeedbackState",
    "FrozenBases",
    "LLMObservation",
    "LLMProvider",
    "LLMProviderNotConfiguredError",
    "StrategyDefinition",
    "StrategyResources",
    "StrategyStats",
    "UCBBandit",
    "adaptive_attack",
    "adaptive_attack_multi",
    "build_attack_context",
    "build_strategy_resources",
    "cbor_decode",
    "cbor_encode",
    "default_heldout_dir",
    "derive_rng",
    "derive_seed",
    "evaluate_attempt",
    "generate_heldout_material",
    "generate_strategy_attempt",
    "heldout_manifest",
    "heldout_seed_material",
    "is_public_seed",
    "prepare_unauthorized",
    "public_seeds",
    "require_llm_provider",
    "reserved_seeds",
    "token_from_b64",
    "token_to_b64",
]
