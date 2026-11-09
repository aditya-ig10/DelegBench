"""Domain separation tags for DelegBench signed messages."""

from typing import Final

DOMAIN_TAG_DELEGATION_LINK: Final[bytes] = b"DELEGBENCH/v1/delegation-link"
DOMAIN_TAG_INVOCATION_PROOF: Final[bytes] = b"DELEGBENCH/v1/invocation-proof"
DOMAIN_TAG_REVOCATION: Final[bytes] = b"DELEGBENCH/v1/revocation"

DEFAULT_DOMAIN_TAG: Final[bytes] = DOMAIN_TAG_DELEGATION_LINK
MAX_CONTEXT_BYTES: Final[int] = 255


def normalize_domain_tag(domain_tag: bytes | str) -> bytes:
    """Return a validated domain-tag byte string.

    FIPS 204 context strings are at most 255 bytes, so every DelegBench domain
    tag is constrained to that limit.
    """
    tag = domain_tag.encode("utf-8") if isinstance(domain_tag, str) else bytes(domain_tag)
    if not tag:
        raise ValueError("domain tag must not be empty")
    if len(tag) > MAX_CONTEXT_BYTES:
        raise ValueError(f"domain tag exceeds FIPS 204 context limit of {MAX_CONTEXT_BYTES} bytes")
    return tag


def build_signed_message(
    suite_id: str,
    message: bytes,
    domain_tag: bytes | str = DEFAULT_DOMAIN_TAG,
) -> bytes:
    """Build the canonical signed message ``domain_tag || suite_id || payload``."""
    tag = normalize_domain_tag(domain_tag)
    if not suite_id:
        raise ValueError("suite id must not be empty")
    suite_bytes = suite_id.encode("ascii")
    return tag + suite_bytes + bytes(message)
