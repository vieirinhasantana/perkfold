"""HTTP request/response DTO schemas for perkfold-oss."""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from pydantic import BaseModel, Field, field_validator


def _coerce_decimal_amount(value: Any) -> Decimal:
    if isinstance(value, bool):
        raise TypeError("Boolean is not a valid monetary amount")
    if isinstance(value, Decimal):
        return value
    return Decimal(str(value))


class ApprovalDecisionBody(BaseModel):
    """Payload for POST /oss/approvals/{approval_id}/decision."""

    approved: bool
    reason: str | None = None


class AdminDecisionBody(BaseModel):
    """Payload for POST /admin/approve and POST /admin/deny."""

    approval_id: str
    reason: str | None = None


class KillSwitchBody(BaseModel):
    """Payload for POST /oss/kill-switch."""

    agent_id: str
    enabled: bool


class RevocationBody(BaseModel):
    """Payload for POST /oss/revocations."""

    item_id: str
    reason: str | None = None


class ApprovalRequestBody(BaseModel):
    """Payload for POST /oss/approvals."""

    agent_id: str
    merchant: str
    domain: str
    amount: Decimal
    currency: str = "USD"
    idempotency_key: str
    category: str = ""
    task_id: str | None = None
    context_id: str | None = None
    allow_repeat: bool = False
    request_nonce: str | None = None
    trust_attestation: str | None = None
    webhook_url: str | None = None
    parent_mandate_jwt: str | None = None

    @field_validator("amount", mode="before")
    @classmethod
    def _normalize_amount(cls, value: Any) -> Decimal:
        return _coerce_decimal_amount(value)


class UniversalPaymentBody(BaseModel):
    """Payload for POST /oss/payments (any pluggable PaymentConnector rail)."""

    agent_id: str
    rail: str
    amount: Decimal
    currency: str
    recipient: str
    domain: str
    idempotency_key: str
    category: str = ""
    description: str | None = None
    params: dict[str, Any] = Field(default_factory=dict)
    task_id: str | None = None
    context_id: str | None = None
    allow_repeat: bool = False
    request_nonce: str | None = None
    trust_attestation: str | None = None
    approval_id: str | None = None
    ap2_mandate_jwt: str | None = None
    tool_name: str = ""
    merchant_class: str = ""
    environment: str = ""
    agent_group: str = ""
    final_sale: bool = False
    dry_run: bool = False

    @field_validator("amount", mode="before")
    @classmethod
    def _normalize_amount(cls, value: Any) -> Decimal:
        return _coerce_decimal_amount(value)
