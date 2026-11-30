"""Empty registry scaffold for post-freeze attacks.

MASTER_PROMPT section 0 freezes the N10 attack suite.  Any later addition must
live in its own module under this package, carry ``AttackInfo(post_freeze=True)``
and be reported separately from the frozen suite.  This scaffold deliberately
contains no attacks.
"""

from __future__ import annotations

from contracts.models import AttackInfo

POST_FREEZE_INFOS: tuple[AttackInfo, ...] = ()


def all_infos() -> tuple[AttackInfo, ...]:
    """Return post-freeze attack metadata (currently empty)."""

    return POST_FREEZE_INFOS


__all__ = ["POST_FREEZE_INFOS", "all_infos"]
