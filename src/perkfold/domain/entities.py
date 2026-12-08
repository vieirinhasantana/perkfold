"""Pure domain entities, policy schemas, and records for perkfold-oss."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from core_ledger import IdempotencyConflictError, to_micros
from pydantic import BaseModel, Field, field_validator


class IdempotencyMismatchError(IdempotencyConflictError):
    """Raised when an idempotency_key is reused with a different request payload."""

    code: str = "IDEMPOTENCY_MISMATCH"


def compute_payload_hash(
    *,
    merchant: str,
    domain: str,
    amount_micros: int,
    currency: str,
    protocol: str,
) -> str:
    """Compute canonical SHA-256 hex digest of an idempotent spend payload."""
    canonical = json.dumps(
        {
            "amount_micros": amount_micros,
            "currency": currency.upper(),
            "domain": domain.strip().lower(),
            "merchant": merchant.strip(),
            "protocol": protocol.strip().lower(),
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _coerce_decimal(value: Any) -> Decimal:
    if isinstance(value, bool):
        raise TypeError("Boolean is not a valid monetary limit")
    if isinstance(value, Decimal):
        return value
    return Decimal(str(value))


class PolicyLimits(BaseModel):
    """Monetary thresholds configured in policy.yaml."""

    per_transaction_auto: Decimal = Decimal("50.00")
    daily_hard_cap: Decimal = Decimal("300.00")
    require_human_above: Decimal = Decimal("50.00")

    @field_validator("per_transaction_auto", "daily_hard_cap", "require_human_above", mode="before")
    @classmethod
    def _normalize_decimal(cls, v: Any) -> Decimal:
        return _coerce_decimal(v)

    def per_transaction_auto_micros(self) -> int:
        return to_micros(self.per_transaction_auto)

    def daily_hard_cap_micros(self) -> int:
        return to_micros(self.daily_hard_cap)

    def require_human_above_micros(self) -> int:
        return to_micros(self.require_human_above)


class OptionalTrustBadgeRule(BaseModel):
    """Optional Classloom trust badge configuration (zero coupling when disabled)."""

    enabled: bool = False
    min_level: str = "verified-spend-v1"
    boosted_auto_limit: Decimal = Decimal("150.00")

    @field_validator("boosted_auto_limit", mode="before")
    @classmethod
    def _normalize_decimal(cls, v: Any) -> Decimal:
        return _coerce_decimal(v)

    def boosted_auto_limit_micros(self) -> int:
        return to_micros(self.boosted_auto_limit)


class PolicyRules(BaseModel):
    """Domain allowlist, category blocklist, and optional trust badge boost."""

    allowed_domains: list[str] = Field(default_factory=list)
    blocked_categories: list[str] = Field(default_factory=list)
    optional_trust_badge: OptionalTrustBadgeRule = Field(default_factory=OptionalTrustBadgeRule)


class SpendPolicy(BaseModel):
    """Top-level policy.yaml schema evaluated outside the LLM."""

    version: str = "1.0"
    agent_id: str = "default-agent"
    currency: str = "USD"
    limits: PolicyLimits = Field(default_factory=PolicyLimits)
    rules: PolicyRules = Field(default_factory=PolicyRules)
    reservation_ttl_seconds: int = Field(default=900, ge=1)
    credential_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    kill_switch: bool = False


class PolicyDecision(StrEnum):
    """Deterministic policy outcome."""

    APPROVED = "approved"
    PENDING_HUMAN = "pending_human"
    DENIED = "denied"


class PolicyCheckResult(BaseModel):
    """Result returned by PolicyEngine.evaluate()."""

    decision: PolicyDecision
    reason: str
    effective_auto_limit_micros: int
    daily_hard_cap_micros: int
    committed_micros: int
    remaining_daily_micros: int
    trust_badge_applied: bool = False


class ApprovalRecord(BaseModel):
    """Persisted approval decision and optional signed AP2 mandate."""

    id: str
    agent_id: str
    merchant: str
    domain: str
    category: str
    amount_micros: int
    currency: str
    status: str
    reservation_id: str | None = None
    mandate_id: str | None = None
    mandate_jwt: str | None = None
    idempotency_key: str
    payload_hash: str | None = None
    expires_at: datetime | None = None
    task_id: str | None = None
    webhook_url: str | None = None
    reason: str
    created_at: datetime
    updated_at: datetime


class MPPSessionRecord(BaseModel):
    """Pre-authorized streaming micropayment session (MPP)."""

    id: str
    agent_id: str
    merchant: str
    domain: str
    max_amount_micros: int
    spent_micros: int
    currency: str
    status: str
    reservation_id: str
    idempotency_key: str
    payload_hash: str | None = None
    task_id: str | None = None
    created_at: datetime
    closed_at: datetime | None = None


class IdempotencyRecord(BaseModel):
    """Persisted strict idempotency record keyed by (agent_id, idempotency_key)."""

    agent_id: str
    idempotency_key: str
    protocol: str
    payload_hash: str
    response: dict[str, Any]
    created_at: datetime
