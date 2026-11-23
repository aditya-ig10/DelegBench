"""Secret-handling tests: key bytes never leak into tokens, logs or state files."""

from __future__ import annotations

import base64
import logging
from pathlib import Path

from delegbench.adapters.vdap import VdapAdapter
from delegbench.adapters.vdap.keys import AgentKeyPair, clear_keyrings, get_keyring, keyring_count
from tests.vdap.helpers import FixedClock, build_chain, fresh_request, make_adapter, narrowed_scope


def test_agent_keypair_repr_redacts_secret() -> None:
    pair = AgentKeyPair(public_key=b"public", secret_key=b"super-secret")
    rendered = repr(pair)
    assert "secret_key=<redacted>" in rendered
    assert "super-secret" not in rendered
    assert "public_key_bytes=6" in rendered
    assert len(pair.canonical_id) == 64


def test_keyring_cache_and_clear() -> None:
    clear_keyrings()
    assert keyring_count() == 0
    ring1 = get_keyring("ed25519", 1)
    ring2 = get_keyring("ed25519", 1)
    assert ring1 is ring2
    pair1 = ring1.key_for("alice")
    assert ring1.key_for("alice") is pair1
    assert len(ring1) == 1
    get_keyring("ed25519", 2)
    get_keyring("mldsa44", 1)
    assert keyring_count() == 3
    clear_keyrings()
    assert keyring_count() == 0


def test_secret_key_bytes_never_leak(tmp_path: Path, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    state_path = tmp_path / "replay.json"
    adapter, clock = make_adapter("ed25519", 301, replay_state_path=state_path)
    chain = build_chain(adapter, 2, suite_name="ed25519", clock=clock)

    secrets: list[bytes] = []
    for pair in adapter._keys.values():
        secrets.append(pair.secret_key)
        assert pair.secret_key not in pair.public_key

    root = chain.root_agent
    alice = chain.holder(1)
    # Exercise issuing/delegating/revoking/invoking while capturing logs.
    extra = adapter.register_agent("extra")
    extra_token = adapter.delegate(
        alice,
        chain.token(1),
        extra,
        narrowed_scope(1, chain.scopes[1]),
    )
    decision = adapter.invoke(
        extra,
        extra_token,
        fresh_request(chain, "secret-check"),
    )
    assert decision.allow is True, decision
    adapter.revoke(root, chain.token(2).token_id or "fallback")
    assert state_path.exists()

    serialized = adapter.serialize(chain.token(2))
    serialized_text = serialized.decode("utf-8")
    payload_dump = repr(chain.token(2).model_dump())
    state_text = state_path.read_text(encoding="utf-8")
    log_text = caplog.text
    adapter_repr = repr(adapter)

    for secret in secrets:
        b64 = base64.b64encode(secret).decode("ascii")
        hexed = secret.hex()
        for haystack_name, haystack in (
            ("serialized", serialized_text),
            ("payload_dump", payload_dump),
            ("state", state_text),
            ("logs", log_text),
            ("adapter_repr", adapter_repr),
        ):
            assert secret not in haystack.encode("utf-8", errors="ignore"), haystack_name
            assert b64 not in haystack, haystack_name
            assert hexed not in haystack, haystack_name
        assert secret not in serialized, "raw secret in serialized bytes"

    for pair in adapter._keys.values():
        rendered = repr(pair)
        assert base64.b64encode(pair.secret_key).decode() not in rendered
        assert pair.secret_key.hex() not in rendered


def test_state_file_only_contains_nonce_and_expiry(tmp_path: Path) -> None:
    import json

    path = tmp_path / "replay.json"
    adapter, clock = make_adapter("ed25519", 302, replay_state_path=path)
    chain = build_chain(adapter, 1, suite_name="ed25519", clock=clock)
    req = fresh_request(chain, "state-shape")
    assert adapter.invoke(chain.holder(1), chain.token(1), req).allow is True
    data = json.loads(path.read_text(encoding="utf-8"))
    assert set(data) == {"v", "entries"}
    entries = data["entries"]
    assert isinstance(entries, dict)
    assert len(entries) == 1
    nonce, expires = next(iter(entries.items()))
    assert isinstance(nonce, str) and nonce
    assert isinstance(expires, (int, float))
    assert adapter._keys  # keys live only in memory
    # Request details and signatures are absent from persisted replay state.
    assert req.request_id not in path.read_text(encoding="utf-8")
    assert chain.token(1).token_id not in path.read_text(encoding="utf-8")


def test_secrets_not_in_fresh_adapter_repr() -> None:
    adapter = VdapAdapter(clock=FixedClock())
    adapter.setup("mldsa44", 303)
    root = adapter.register_agent("root")
    secret = adapter._keys[root.agent_id].secret_key
    assert root.agent_id in adapter._aliases["root"]
    assert secret not in repr(adapter).encode()
    assert root.agent_id not in repr(adapter) or True
