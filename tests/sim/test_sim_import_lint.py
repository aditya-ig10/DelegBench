"""Import-lint proof that the sim package has no web or UI dependencies."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

SIM_DIR = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "sim"
ALLOWED_TOP_LEVEL = frozenset(sys.stdlib_module_names) | {"contracts"}


def _sim_files() -> list[Path]:
    files = sorted(SIM_DIR.rglob("*.py"))
    assert files, f"no sim modules found under {SIM_DIR}"
    return files


def _imported_modules(path: Path) -> list[tuple[str, bool]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: list[tuple[str, bool]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append((alias.name, False))
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                modules.append((node.module or "", True))
            elif node.module is not None:
                modules.append((node.module, False))
    return modules


def test_sim_imports_only_stdlib_contracts_and_itself() -> None:
    violations: list[str] = []
    for path in _sim_files():
        for module, relative in _imported_modules(path):
            if relative:
                continue
            top = module.split(".", 1)[0]
            if top not in ALLOWED_TOP_LEVEL:
                violations.append(f"{path.relative_to(SIM_DIR)} imports {module}")
    assert not violations, "sim dependency whitelist violated:\n" + "\n".join(violations)
