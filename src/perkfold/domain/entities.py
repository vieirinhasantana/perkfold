"""Pure domain entities, policy schemas, and records for perkfold-oss."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any

from core_ledger import (
    IdempotencyConflictError,
    InsufficientBudgetError,
    LedgerError,
    to_micros,
)
from pydantic import BaseModel, Field, field_validator


class IdempotencyMismatchError(IdempotencyConflictError):
    """Raised when an idempotency_key is reused with a different request payload."""

    code: str = "IDEMPOTENCY_MISMATCH"


class HoldExpiredInsufficientBudgetError(InsufficientBudgetError):
    """Raised when a late approval cannot re-reserve its expired hold."""

    code: str = "HOLD_EXPIRED_INSUFFICIENT_BUDGET"


class DuplicateIntentWindowError(LedgerError):
    """Raised when a task repeats the same (payee, amount) with a new key inside the loop window."""

    code: str = "DUPLICATE_INTENT_WINDOW"


class PolicyChangedReapprovalRequiredError(PermissionError):
    """Raised when active SpendPolicy changed between reservation request and approve/settle."""

    code: str = "POLICY_CHANGED_REAPPROVAL_REQUIRED"


def compute_payload_hash(
    *,
    agent_id: str,
    merchant: str,
    domain: str,
    amount_micros: int,
    currency: str,
    protocol: str,
    policy_hash: str = "",
) -> str:
    """Compute canonical SHA-256 hex digest of an idempotent spend payload."""
    payload: dict[str, Any] = {
        "agent_id": agent_id.strip(),
        "amount_micros": amount_micros,
        "currency": currency.upper(),
        "domain": domain.strip().lower(),
        "merchant": merchant.strip(),
        "protocol": protocol.strip().lower(),
    }
    if policy_hash.strip():
        payload["policy_hash"] = policy_hash.strip()
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def compute_ledger_payload_hash(
    *,
    agent_id: str,
    amount_micros: int,
    currency: str,
    payee: str,
    protocol: str,
    policy_hash: str = "",
) -> str:
    """Canonical SHA-256 digest over ledger reservation and transaction parameters."""
    payload: dict[str, Any] = {
        "agent_id": agent_id.strip(),
        "amount_micros": int(amount_micros),
        "currency": currency.strip().upper(),
        "payee": payee.strip(),
        "protocol": protocol.strip().lower(),
    }
    if policy_hash.strip():
        payload["policy_hash"] = policy_hash.strip()
    canonical = json.dumps(
        payload,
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
    duplicate_intent_window_seconds: int = Field(default=60, ge=0)
    credential_ttl_seconds: int = Field(default=300, ge=30, le=3600)
    kill_switch: bool = False


def compute_policy_hash(policy: SpendPolicy) -> str:
    """Compute canonical SHA-256 hash of the active SpendPolicy configuration."""
    canonical_policy = {
        "agent_id": policy.agent_id.strip(),
        "credential_ttl_seconds": policy.credential_ttl_seconds,
        "currency": policy.currency.strip().upper(),
        "duplicate_intent_window_seconds": policy.duplicate_intent_window_seconds,
        "kill_switch": policy.kill_switch,
        "limits": {
            "daily_hard_cap_micros": policy.limits.daily_hard_cap_micros(),
            "per_transaction_auto_micros": policy.limits.per_transaction_auto_micros(),
            "require_human_above_micros": policy.limits.require_human_above_micros(),
        },
        "reservation_ttl_seconds": policy.reservation_ttl_seconds,
        "rules": {
            "allowed_domains": sorted(d.strip().lower() for d in policy.rules.allowed_domains),
            "blocked_categories": sorted(
                c.strip().lower() for c in policy.rules.blocked_categories
            ),
            "optional_trust_badge": {
                "boosted_auto_limit_micros": (
                    policy.rules.optional_trust_badge.boosted_auto_limit_micros()
                ),
                "enabled": policy.rules.optional_trust_badge.enabled,
                "min_level": policy.rules.optional_trust_badge.min_level.strip(),
            },
        },
        "version": policy.version.strip(),
    }
    encoded = json.dumps(canonical_policy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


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
    policy_hash: str | None = None
    payload_hash: str | None = None
    context_id: str | None = None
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
