"""Import-lint tests: VDAP must not import the oracle or other adapters."""

from __future__ import annotations

import ast
from pathlib import Path

VDAP_DIR = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "adapters" / "vdap"

ALLOWED_DELEGBENCH_PREFIXES = (
    "delegbench.adapters.base",
    "delegbench.adapters.vdap",
    "delegbench.pqc",
)


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.add(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                continue
            if node.module:
                modules.add(node.module)
    return modules


def test_vdap_does_not_import_oracle() -> None:
    files = sorted(VDAP_DIR.glob("*.py"))
    assert files, "expected VDAP source files"
    for path in files:
        for module in _imported_modules(path):
            assert not module.startswith("delegbench.oracle"), (path.name, module)
            assert module != "oracle" and not module.startswith("oracle."), (path.name, module)


def test_vdap_only_imports_allowed_delegbench_modules() -> None:
    files = sorted(VDAP_DIR.glob("*.py"))
    for path in files:
        for module in _imported_modules(path):
            if not module.startswith("delegbench"):
                continue
            assert any(
                module == prefix or module.startswith(prefix + ".")
                for prefix in ALLOWED_DELEGBENCH_PREFIXES
            ), (path.name, module)


def test_vdap_has_no_dynamic_imports() -> None:
    for path in sorted(VDAP_DIR.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"__import__", "eval", "exec"}, path.name


def test_vdap_does_not_import_attacks_or_sim() -> None:
    for path in sorted(VDAP_DIR.glob("*.py")):
        for module in _imported_modules(path):
            assert not module.startswith("delegbench.attacks"), (path.name, module)
            assert not module.startswith("delegbench.sim"), (path.name, module)
