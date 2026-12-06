"""Import-lint proof that the adaptive adversary stays protocol-agnostic.

The adversary may use only the Python standard library, ``contracts``,
``delegbench.adapters.base``, ``delegbench.oracle``, the frozen
``delegbench.attacks`` public API and its own relative modules.  It must never
import or mention the reference adapter source or any concrete adapter.

``heldout.py`` is the single module allowed to touch the filesystem, because it
writes the gitignored 80/20 held-out seed material.  Every other adversary
module is held to the same no-file-IO / no-dynamic-code / no-network rule as
the frozen attack suite.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ADVERSARY_DIR = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "adversary"
ALLOWED_TOP_LEVEL = frozenset(sys.stdlib_module_names) | {"contracts"}
ALLOWED_DELEGBENCH_PREFIXES = (
    "delegbench.oracle",
    "delegbench.attacks",
    "delegbench.adapters.base",
)
FORBIDDEN_IMPORTS = frozenset(
    {
        "importlib",
        "shutil",
        "subprocess",
        "os",
        "io",
        "socket",
        "urllib",
        "requests",
        "httpx",
    }
)
FORBIDDEN_CALLS = frozenset({"open", "eval", "exec", "compile", "__import__"})
FORBIDDEN_SUBSTRINGS = ("vdap",)
FILE_IO_ALLOWED_MODULE = "heldout.py"
FILE_IO_ATTRS = frozenset(
    {
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "rglob",
        "iterdir",
        "glob",
        "open",
        "mkdir",
        "resolve",
    }
)


def _adversary_files() -> list[Path]:
    files = sorted(
        path
        for path in ADVERSARY_DIR.rglob("*")
        if path.is_file() and path.suffix in {".py", ".md"} and "__pycache__" not in path.parts
    )
    assert files, f"no adversary modules found under {ADVERSARY_DIR}"
    return files


def _imported_modules(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.extend(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            if node.module is not None:
                modules.append(node.module)
    return modules


def _is_allowed_delegbench(module: str) -> bool:
    return any(
        module == prefix or module.startswith(prefix + ".")
        for prefix in ALLOWED_DELEGBENCH_PREFIXES
    )


def test_adversary_never_mentions_reference_adapter() -> None:
    violations: list[str] = []
    for path in _adversary_files():
        text = path.read_text(encoding="utf-8").lower()
        for needle in FORBIDDEN_SUBSTRINGS:
            if needle in text:
                violations.append(f"{path.relative_to(ADVERSARY_DIR)} mentions {needle!r}")
    assert not violations, "adversary mentions reference adapter:\n" + "\n".join(violations)


def test_adversary_imports_are_whitelisted() -> None:
    violations: list[str] = []
    for path in sorted(ADVERSARY_DIR.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        for module in _imported_modules(path):
            top = module.split(".", 1)[0]
            if module == "delegbench" or module.startswith("delegbench."):
                if not _is_allowed_delegbench(module):
                    violations.append(f"{path.name} imports forbidden {module}")
                continue
            if top in FORBIDDEN_IMPORTS or module in FORBIDDEN_IMPORTS:
                violations.append(f"{path.name} imports dangerous {module}")
                continue
            if module == "pathlib" or top == "pathlib":
                if path.name != FILE_IO_ALLOWED_MODULE:
                    violations.append(f"{path.name} imports pathlib (only heldout.py may)")
                continue
            if top not in ALLOWED_TOP_LEVEL:
                violations.append(f"{path.name} imports non-whitelisted {module}")
    assert not violations, "adversary import lint failed:\n" + "\n".join(violations)


def test_adversary_has_no_dynamic_code_and_only_heldout_writes_files() -> None:
    violations: list[str] = []
    for path in sorted(ADVERSARY_DIR.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in FORBIDDEN_CALLS
            ):
                violations.append(f"{path.name} calls {node.func.id}")
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in FILE_IO_ATTRS
                and path.name != FILE_IO_ALLOWED_MODULE
            ):
                violations.append(f"{path.name} calls {node.func.attr}")
    assert not violations, "adversary uses forbidden IO/dynamic code:\n" + "\n".join(violations)


def test_adversary_package_exports_public_api() -> None:
    import delegbench.adversary as adversary

    required = {
        "AdaptiveConfig",
        "AdaptiveResult",
        "AggregatedCurve",
        "AggregatedCurvePoint",
        "AttemptRecord",
        "CurvePoint",
        "StrategyStats",
        "UCBBandit",
        "adaptive_attack",
        "adaptive_attack_multi",
        "build_attack_context",
        "evaluate_attempt",
        "STRATEGY_NAMES",
        "STRATEGY_DEFINITIONS",
        "PUBLIC_ATTACK_SEEDS",
        "HELDOUT_ATTACK_SEEDS",
        "generate_heldout_material",
        "LLMProvider",
        "LLMProviderNotConfiguredError",
    }
    assert required <= set(adversary.__all__)
    for name in required:
        assert hasattr(adversary, name)
