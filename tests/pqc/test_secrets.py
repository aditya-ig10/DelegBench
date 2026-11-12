"""Secret-key material is never logged, serialized into API models or printed."""

from __future__ import annotations

import ast
import base64
import json
import logging
from pathlib import Path

from contracts.pqc import PqcBenchmarkResult, PqcKeygenResponse, PqcSignResponse

from delegbench.pqc import kem
from delegbench.pqc.registry import get_suite

PQC_DIR = Path(__file__).resolve().parents[2] / "src" / "delegbench" / "pqc"
FORBIDDEN_LOG_MODULES = {"logging", "loguru", "structlog"}
LOG_METHODS = {"debug", "info", "warning", "warn", "error", "exception", "critical"}


def test_no_logging_or_print_calls_in_pqc_source() -> None:
    for path in sorted(PQC_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    assert root not in FORBIDDEN_LOG_MODULES, f"{path} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                root = module.split(".", 1)[0]
                assert root not in FORBIDDEN_LOG_MODULES, f"{path} imports from {module}"
            elif isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Name):
                    assert func.id != "print", f"{path}: print call at line {node.lineno}"
                if isinstance(func, ast.Attribute) and func.attr in LOG_METHODS:
                    snippet = ast.get_source_segment(text, node) or ""
                    lowered = snippet.lower()
                    assert not any(
                        token in lowered for token in ("secret", "private", ".sk", "(sk")
                    ), f"{path}: possible secret logging at line {node.lineno}"


def test_runtime_operations_do_not_log_secret_keys(caplog) -> None:
    caplog.set_level(logging.DEBUG)
    suite = get_suite("ed25519")
    public_key, secret_key = suite.keygen()
    signature = suite.sign(secret_key, b"message")
    assert suite.verify(public_key, b"message", signature) is True

    kem_public_key, kem_secret_key = kem.generate_keypair()
    envelope = kem.seal_envelope(kem_public_key, b"secret payload", b"aad")
    assert kem.open(kem_secret_key, envelope.blob, b"aad") == b"secret payload"

    log_text = caplog.text.lower()
    for secret in (secret_key, kem_secret_key):
        assert secret.hex() not in log_text
        assert base64.b64encode(secret).decode("ascii").lower() not in log_text
        assert repr(secret) not in caplog.text


def test_public_contract_models_never_expose_secret_key_material() -> None:
    models = [PqcKeygenResponse, PqcSignResponse, PqcBenchmarkResult]
    forbidden_fields = {"sk", "sk_b64", "secret_key", "secret_key_b64", "private_key"}
    for model in models:
        field_names = set(model.model_fields)
        assert field_names.isdisjoint(forbidden_fields)
        schema = json.dumps(model.model_json_schema()).lower()
        assert "secret_key" not in schema
        assert "sk_b64" not in schema
        assert "private_key" not in schema


def test_kem_secret_key_bytes_do_not_appear_in_public_outputs() -> None:
    public_key, secret_key = kem.generate_keypair()
    envelope = kem.seal_envelope(public_key, b"payload", b"aad")
    public_values = [public_key, envelope.blob, envelope.x25519_share, envelope.mlkem_ciphertext]
    for value in public_values:
        assert secret_key not in value
    assert secret_key.hex() not in envelope.blob.hex()
    assert base64.b64encode(secret_key).decode("ascii") not in base64.b64encode(
        envelope.blob
    ).decode("ascii")
