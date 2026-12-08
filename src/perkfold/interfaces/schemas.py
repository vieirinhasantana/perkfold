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
    trust_attestation: str | None = None
    webhook_url: str | None = None
    parent_mandate_jwt: str | None = None

    @field_validator("amount", mode="before")
    @classmethod
    def _normalize_amount(cls, value: Any) -> Decimal:
        return _coerce_decimal_amount(value)


class StripePaymentBody(BaseModel):
    """Payload for POST /oss/stripe/payment-intents."""

    agent_id: str
    amount: Decimal
    currency: str = "USD"
    merchant: str
    domain: str = "api.stripe.com"
    idempotency_key: str
    payment_method: str | None = None
    customer: str | None = None
    confirm: bool = True
    description: str | None = None
    category: str = ""
    task_id: str | None = None
    trust_attestation: str | None = None
    approval_id: str | None = None
    ap2_mandate_jwt: str | None = None

    @field_validator("amount", mode="before")
    @classmethod
    def _normalize_amount(cls, value: Any) -> Decimal:
        return _coerce_decimal_amount(value)


class StripeVirtualCardBody(BaseModel):
    """Payload for POST /oss/stripe/virtual-cards."""

    agent_id: str
    amount: Decimal
    currency: str = "USD"
    merchant: str
    domain: str = "issuing.stripe.com"
    idempotency_key: str
    cardholder_id: str | None = None
    spending_limit_interval: str = "all_time"
    allowed_categories: list[str] = Field(default_factory=list)
    category: str = ""
    task_id: str | None = None
    trust_attestation: str | None = None
    approval_id: str | None = None
    ap2_mandate_jwt: str | None = None

    @field_validator("amount", mode="before")
    @classmethod
    def _normalize_amount(cls, value: Any) -> Decimal:
        return _coerce_decimal_amount(value)


class CryptoTransferBody(BaseModel):
    """Payload for POST /oss/crypto/transfers."""

    agent_id: str
    to_address: str
    amount: Decimal
    idempotency_key: str
    asset: str = "USDC"
    network: str | None = None
    token_contract: str | None = None
    decimals: int = 6
    domain: str = "base.org"
    category: str = ""
    wait_for_receipt: bool = False
    task_id: str | None = None
    trust_attestation: str | None = None
    approval_id: str | None = None
    ap2_mandate_jwt: str | None = None

    @field_validator("amount", mode="before")
    @classmethod
    def _normalize_amount(cls, value: Any) -> Decimal:
        return _coerce_decimal_amount(value)
