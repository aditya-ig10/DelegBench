"""Token inspector contracts (N18 UI, N13 API)."""

from pydantic import Field, JsonValue

from contracts.enums import Action
from contracts.models import ContractModel, Scope


class TokenInspectRequest(ContractModel):
    system: str
    token_b64: str


class CaveatChange(ContractModel):
    name: str
    parent: JsonValue | None = None
    child: JsonValue | None = None


class ScopeDiff(ContractModel):
    narrowing_ok: bool
    parent_resource: str | None = None
    child_resource: str | None = None
    added_actions: list[Action] = Field(default_factory=list)
    removed_actions: list[Action] = Field(default_factory=list)
    caveat_changes: list[CaveatChange] = Field(default_factory=list)
    parent_expires_at: float | None = None
    child_expires_at: float | None = None
    expiry_ok: bool | None = None
    parent_max_depth: int | None = None
    child_max_depth: int | None = None
    depth_ok: bool | None = None


class TokenLinkInspection(ContractModel):
    index: int = Field(ge=0)
    issuer: str | None = None
    subject: str | None = None
    scope: Scope | None = None
    not_before: float | None = None
    expires_at: float | None = None
    depth: int | None = None
    max_depth: int | None = None
    jti: str | None = None
    parent_hash: str | None = None
    signature_valid: bool | None = None
    signature_algorithm: str | None = None
    link_bytes: int | None = Field(default=None, ge=0)
    scope_diff_from_parent: ScopeDiff | None = None
    failing_reason_codes: list[str] = Field(default_factory=list)


class TokenInspection(ContractModel):
    system: str
    suite: str | None = None
    links: list[TokenLinkInspection] = Field(default_factory=list)
    failing_step: str | None = None
    reason_code: str | None = None
    total_bytes: int = Field(ge=0)
    generic_hex: str | None = None
    generic_json: dict[str, JsonValue] | None = None
