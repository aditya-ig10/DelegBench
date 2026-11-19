"""Import-lint proof that workloads have no web or UI dependencies."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

WORKLOADS_DIR = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "workloads"
ALLOWED_TOP_LEVEL = frozenset(sys.stdlib_module_names) | {
    "contracts",
    "pydantic",
    "delegbench",
}
FORBIDDEN_TOP_LEVEL = frozenset(
    {
        "fastapi",
        "starlette",
        "uvicorn",
        "sse_starlette",
        "httpx",
        "requests",
        "aiohttp",
        "flask",
        "api",
        "ui",
    }
)


def _workload_files() -> list[Path]:
    files = sorted(WORKLOADS_DIR.rglob("*.py"))
    assert files, f"no workload modules found under {WORKLOADS_DIR}"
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
                modules.append("<relative>")
            elif node.module is not None:
                modules.append(node.module)
    return modules


def test_workloads_have_no_web_or_ui_imports() -> None:
    violations: list[str] = []
    for path in _workload_files():
        for module in _imported_modules(path):
            if module == "<relative>":
                continue
            top = module.split(".", 1)[0]
            if (
                top in FORBIDDEN_TOP_LEVEL
                or module in FORBIDDEN_TOP_LEVEL
                or top not in ALLOWED_TOP_LEVEL
            ):
                violations.append(f"{path.relative_to(WORKLOADS_DIR)} imports {module}")
            elif module.startswith("delegbench.") and not module.startswith(
                ("delegbench.workloads", "delegbench.oracle", "delegbench.sim")
            ):
                violations.append(f"{path.relative_to(WORKLOADS_DIR)} imports forbidden {module}")
    assert not violations, "workload import lint failed:\n" + "\n".join(violations)
