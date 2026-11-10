"""Independent ground-truth oracle for DelegBench (N03).

The oracle imports only the standard library and the frozen ``contracts``
package.  It never imports, reads or inspects any protocol adapter.

Public API:
    is_subset(child, parent) -> bool
    intersect(left, right) -> Scope
    resource_contains(child_pattern, parent_pattern) -> bool
    resource_matches(pattern, concrete) -> bool
    caveats_narrower(child_caveats, parent_caveats) -> bool
    caveats_satisfied(caveats, args) -> bool
    expiry_valid(expires_at, now) -> bool
    scope_allows_request(scope, request, now=None) -> bool
    authorized(chain_of_scopes, request, now, revoked_set=frozenset()) -> bool
    ChainLink(scope, token_id=None, issuer_id=None)
"""

from delegbench.oracle.resources import (
    normalize_resource,
    resource_contains,
    resource_matches,
)
from delegbench.oracle.scopes import (
    ChainLink,
    authorized,
    caveats_narrower,
    caveats_satisfied,
    expiry_valid,
    intersect,
    is_subset,
    scope_allows_request,
)

__all__ = [
    "ChainLink",
    "authorized",
    "caveats_narrower",
    "caveats_satisfied",
    "expiry_valid",
    "intersect",
    "is_subset",
    "normalize_resource",
    "resource_contains",
    "resource_matches",
    "scope_allows_request",
]
