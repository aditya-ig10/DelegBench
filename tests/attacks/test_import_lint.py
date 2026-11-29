"""Import-lint proof that the attack suite never touches adapter source.

MASTER_PROMPT.md section 0 hard rule 2: attack modules must not read, import,
list or mention the reference adapter implementation (or any adapter other than
the frozen Adapter ABC).  They may use only stdlib, ``contracts``,
``delegbench.adapters.base`` and ``delegbench.oracle``.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ATTACKS_DIR = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "attacks"
ALLOWED_TOP_LEVEL = frozenset(sys.stdlib_module_names) | {"contracts"}
ALLOWED_DELEGBENCH = ("delegbench.adapters.base", "delegbench.oracle")
FORBIDDEN_IMPORTS = frozenset(
    {
        "importlib",
        "pathlib",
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


def _attack_files() -> list[Path]:
    files = sorted(
        path
        for path in ATTACKS_DIR.rglob("*")
        if path.is_file() and path.suffix in {".py", ".md"} and "__pycache__" not in path.parts
    )
    assert files, f"no attack modules found under {ATTACKS_DIR}"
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


def test_no_attack_file_mentions_reference_adapter() -> None:
    violations: list[str] = []
    for path in _attack_files():
        text = path.read_text(encoding="utf-8").lower()
        for needle in FORBIDDEN_SUBSTRINGS:
            if needle in text:
                violations.append(f"{path.relative_to(ATTACKS_DIR)} mentions {needle!r}")
    assert not violations, "attack suite mentions reference adapter:\n" + "\n".join(violations)


def test_attack_imports_are_whitelisted() -> None:
    violations: list[str] = []
    for path in sorted(ATTACKS_DIR.rglob("*.py")):
        for module in _imported_modules(path):
            top = module.split(".", 1)[0]
            if module == "delegbench" or module.startswith("delegbench."):
                if not (
                    module == "delegbench.oracle"
                    or module.startswith("delegbench.oracle.")
                    or module == "delegbench.adapters.base"
                ):
                    violations.append(f"{path.name} imports forbidden {module}")
                continue
            if top in FORBIDDEN_IMPORTS or module in FORBIDDEN_IMPORTS:
                violations.append(f"{path.name} imports dangerous {module}")
                continue
            if top not in ALLOWED_TOP_LEVEL:
                violations.append(f"{path.name} imports non-whitelisted {module}")
    assert not violations, "attack import lint failed:\n" + "\n".join(violations)


def test_attack_files_have_no_file_io_or_dynamic_code() -> None:
    violations: list[str] = []
    for path in sorted(ATTACKS_DIR.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id in FORBIDDEN_CALLS
            ):
                violations.append(f"{path.name} calls {node.func.id}")
            if (
                isinstance(node, ast.Attribute)
                and node.attr
                in {
                    "read_text",
                    "read_bytes",
                    "write_text",
                    "write_bytes",
                    "rglob",
                    "iterdir",
                    "glob",
                }
                and isinstance(node.value, ast.Name)
                and node.value.id in {"Path", "path"}
            ):
                violations.append(f"{path.name} calls {node.value.id}.{node.attr}")
    assert not violations, "attack suite uses file IO/dynamic code:\n" + "\n".join(violations)


def test_attack_package_exports_registry_api() -> None:
    import delegbench.attacks as attacks

    required = {
        "ATTACK_INFOS",
        "AttackContext",
        "OracleContext",
        "generate_attack",
        "generate_class",
        "generate_all",
        "get_attack_info",
        "get_class_id",
        "attacks_for_class",
        "oracle_label_for_attempt",
    }
    assert required <= set(attacks.__all__)
    for name in required:
        assert hasattr(attacks, name)
