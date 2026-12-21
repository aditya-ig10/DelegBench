"""Import-lint proof that the oracle is independent of protocol adapters.

Hard rule 2 (MASTER_PROMPT.md section 0): the ground-truth oracle must not
import or read any protocol adapter.  We enforce a strict dependency whitelist:
every file under ``src/delegbench/oracle/`` may import only the Python standard
library, ``contracts``, or modules inside ``delegbench.oracle`` itself.
"""

import ast
import sys
from pathlib import Path

ORACLE_DIR = Path(__file__).resolve().parents[1] / "src" / "delegbench" / "oracle"
ALLOWED_TOP_LEVEL = frozenset(sys.stdlib_module_names) | {"contracts"}
FORBIDDEN_TOP_LEVEL = frozenset(
    {
        "adapters",
        "attacks",
        "adversary",
        "api",
        "broken",
        "delegbench.adapters",
        "fastapi",
        "harness",
        "oqs",
        "sim",
        "uvicorn",
        "workloads",
    }
)


def _oracle_files() -> list[Path]:
    files = sorted(ORACLE_DIR.rglob("*.py"))
    assert files, f"no oracle modules found under {ORACLE_DIR}"
    return files


def _imported_modules(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                modules.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                modules.append(f"<relative:{node.module or ''}>")
            elif node.module is not None:
                modules.append(node.module)
    return modules


def _is_allowed(module: str) -> bool:
    if module.startswith("<relative:"):
        return True
    if module == "delegbench.oracle" or module.startswith("delegbench.oracle."):
        return True
    top = module.split(".", 1)[0]
    if module in FORBIDDEN_TOP_LEVEL or top in FORBIDDEN_TOP_LEVEL:
        return False
    return top in ALLOWED_TOP_LEVEL


def test_oracle_imports_only_stdlib_contracts_and_itself() -> None:
    violations: list[str] = []
    for path in _oracle_files():
        for module in _imported_modules(path):
            if not _is_allowed(module):
                violations.append(f"{path.relative_to(ORACLE_DIR)} imports {module}")
    assert not violations, "oracle dependency whitelist violated:\n" + "\n".join(violations)


def test_oracle_never_imports_adapters_or_reflects_into_them() -> None:
    violations: list[str] = []
    for path in _oracle_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for module in _imported_modules(path):
            if "adapters" in module:
                violations.append(f"{path.name} imports {module}")
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                lowered = node.value
                if lowered.startswith(("delegbench.adapters", "adapters.")):
                    violations.append(f"{path.name} references adapter module {lowered!r}")
    assert not violations, "oracle references adapters:\n" + "\n".join(violations)


def test_oracle_has_no_file_io_or_dynamic_import_helpers() -> None:
    forbidden_calls = {"open", "__import__", "eval", "exec", "compile"}
    forbidden_imports = {"importlib", "pathlib", "shutil", "subprocess"}
    violations: list[str] = []
    for path in _oracle_files():
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in forbidden_calls
            ):
                violations.append(f"{path.name} calls {node.func.id}")
            for module in _imported_modules(path):
                if module.split(".", 1)[0] in forbidden_imports:
                    violations.append(f"{path.name} imports {module}")
    assert not violations, "oracle uses forbidden dynamic/file access:\n" + "\n".join(violations)


def test_oracle_public_api_helpers_exist() -> None:
    import delegbench.oracle as oracle

    required = {
        "is_subset",
        "intersect",
        "resource_contains",
        "caveats_narrower",
        "scope_allows_request",
        "authorized",
    }
    assert required <= set(oracle.__all__)
    for name in required:
        assert callable(getattr(oracle, name))
