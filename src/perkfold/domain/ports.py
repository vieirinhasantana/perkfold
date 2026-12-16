"""Domain ports (Protocols) decoupling perkfold use cases from concrete adapters."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from core_ledger import DailySpendSummary, Receipt, Reservation, Transaction
from core_x402 import PaymentRequirement

from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyRecord,
    MPPSessionRecord,
    SpendPolicy,
)


@runtime_checkable
class DailySpendReader(Protocol):
    """Minimal read port needed by PolicyEngine to check committed daily spend."""

    def get_daily_spend(
        self,
        agent_id: str,
        currency: str,
        *,
        day_utc: str | None = None,
        now: datetime | None = None,
    ) -> DailySpendSummary: ...


@runtime_checkable
class LedgerPort(DailySpendReader, Protocol):
    """Atomic sub-ledger port for reservations, settlements, releases, and audit CSV export."""

    def reserve(
        self,
        *,
        agent_id: str,
        amount_micros: int,
        currency: str,
        idempotency_key: str,
        daily_hard_cap_micros: int | None = None,
        task_id: str | None = None,
        merchant: str | None = None,
        mandate_hash: str | None = None,
        expires_at: datetime | None = None,
        now: datetime | None = None,
        protocol: str = "reserve",
        payload_hash: str | None = None,
        payee: str | None = None,
        policy_hash: str = "",
        context_id: str | None = None,
        duplicate_intent_window_seconds: int = 0,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
    ) -> Reservation: ...

    def settle(
        self,
        reservation_id: str,
        *,
        protocol: str,
        merchant: str | None = None,
        mandate_id: str | None = None,
        mandate_hash: str | None = None,
        receipt_url: str | None = None,
        actual_amount_micros: int | None = None,
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
        idempotency_key: str | None = None,
        payload_hash: str | None = None,
    ) -> tuple[Reservation, Transaction, Receipt]: ...

    def release(self, reservation_id: str, *, now: datetime | None = None) -> Reservation: ...

    def export_transactions_csv(self, agent_id: str | None = None) -> str: ...


@runtime_checkable
class PerkfoldRepository(Protocol):
    """Persistence port for agent policies, AP2 mandates, approvals, and MPP sessions."""

    def upsert_agent_policy(
        self, policy: SpendPolicy, *, org_id: str = "local", name: str | None = None
    ) -> None: ...

    def get_agent_policy(self, agent_id: str) -> SpendPolicy | None: ...

    def save_mandate(
        self,
        *,
        mandate_id: str,
        agent_id: str,
        mandate_type: str,
        mandate_hash: str,
        max_amount: int,
        expires_at: datetime,
        signed_jwt: str,
    ) -> None: ...

    def get_approval_by_idempotency_key(
        self, idempotency_key: str, *, agent_id: str | None = None
    ) -> ApprovalRecord | None: ...

    def get_approval(self, approval_id: str) -> ApprovalRecord | None: ...

    def get_approval_by_mandate_id(self, mandate_id: str) -> ApprovalRecord | None: ...

    def claim_approval_resolution(self, approval_id: str) -> str | None: ...

    def release_approval_resolution_claim(
        self, approval_id: str, restore_status: str
    ) -> None: ...

    def claim_approval_settlement(self, approval_id: str) -> bool: ...

    def finalize_approval_settlement(self, approval_id: str) -> None: ...

    def release_approval_settlement_claim(self, approval_id: str) -> None: ...

    def save_approval(self, record: ApprovalRecord) -> ApprovalRecord: ...

    def list_approvals(
        self, *, agent_id: str | None = None, status: str | None = None
    ) -> list[ApprovalRecord]: ...

    def expire_stale_approvals(self, *, now: datetime | None = None) -> int: ...

    def get_mpp_by_idempotency_key(
        self, idempotency_key: str, *, agent_id: str | None = None
    ) -> MPPSessionRecord | None: ...

    def get_mpp_session(self, session_id: str) -> MPPSessionRecord | None: ...

    def save_mpp_session(self, session: MPPSessionRecord) -> MPPSessionRecord: ...

    def get_idempotency_record(
        self, agent_id: str, idempotency_key: str
    ) -> IdempotencyRecord | None: ...

    def save_idempotency_record(self, record: IdempotencyRecord) -> IdempotencyRecord: ...


@dataclass(slots=True)
class X402CallResult:
    """Transport-agnostic result returned by X402PaymentGateway."""

    status_code: int
    paid: bool
    tx_hash: str | None
    settled_amount_micros: int | None
    body_text: str


X402AuthorizeCallback = Callable[[PaymentRequirement, str], Awaitable[None]]


@runtime_checkable
class X402PaymentGateway(Protocol):
    """Outbound HTTP + HTTP 402 payment settlement gateway port."""

    async def execute(
        self,
        *,
        method: str,
        url: str,
        body: dict[str, Any] | None,
        authorize: X402AuthorizeCallback,
        transport_override: Any = None,
    ) -> X402CallResult: ...


@runtime_checkable
class ApprovalNotifier(Protocol):
    """Port sending pending human approval notifications to an external webhook."""

    async def notify_pending_approval(
        self, record: ApprovalRecord, *, target_url: str
    ) -> bool: ...


class StripeGatewayError(RuntimeError):
    """Raised when Stripe returns an API error or an HTTP transport failure occurs."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        stripe_code: str | None = None,
        stripe_type: str | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.stripe_code = stripe_code
        self.stripe_type = stripe_type
        self.request_id = request_id


@dataclass(slots=True)
class StripePaymentIntentResult:
    """Transport-agnostic Stripe PaymentIntent response returned by StripePaymentGateway."""

    payment_intent_id: str
    status: str
    amount_minor: int
    currency: str
    client_secret: str | None = None
    receipt_url: str | None = None
    latest_charge_id: str | None = None
    livemode: bool = False


@dataclass(slots=True)
class StripeVirtualCardResult:
    """Transport-agnostic Stripe Issuing virtual card summary (excludes raw PAN/CVC)."""

    card_id: str
    status: str
    brand: str
    last4: str
    exp_month: int
    exp_year: int
    currency: str
    spending_limit_minor: int
    spending_limit_interval: str
    livemode: bool = False


@runtime_checkable
class StripePaymentGateway(Protocol):
    """Outbound Stripe PaymentIntents and Issuing virtual-card gateway port."""

    async def create_payment_intent(
        self,
        *,
        amount_minor: int,
        currency: str,
        idempotency_key: str,
        payment_method: str | None = None,
        customer: str | None = None,
        confirm: bool = True,
        description: str | None = None,
        metadata: dict[str, str] | None = None,
    ) -> StripePaymentIntentResult: ...

    async def create_virtual_card(
        self,
        *,
        cardholder_id: str,
        amount_minor: int,
        currency: str,
        idempotency_key: str,
        spending_limit_interval: str = "all_time",
        allowed_categories: list[str] | None = None,
        metadata: dict[str, str] | None = None,
    ) -> StripeVirtualCardResult: ...

    async def aclose(self) -> None: ...


class CryptoGatewayError(RuntimeError):
    """Raised when an EVM RPC / x402 crypto settlement call fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        rpc_code: int | None = None,
        network: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.rpc_code = rpc_code
        self.network = network


@dataclass(slots=True)
class CryptoTransferResult:
    """Transport-agnostic result returned by CryptoPaymentGateway."""

    tx_hash: str
    network: str
    chain_id: int
    asset: str
    token_contract: str
    from_address: str
    to_address: str
    amount_base_units: int
    nonce: int
    status: str
    explorer_url: str | None = None


@runtime_checkable
class CryptoPaymentGateway(Protocol):
    """Outbound EVM ERC-20 token transfer gateway port."""

    async def transfer_erc20(
        self,
        *,
        to_address: str,
        amount_base_units: int,
        asset: str,
        network: str,
        idempotency_key: str,
        token_contract: str | None = None,
        wait_for_receipt: bool = False,
    ) -> CryptoTransferResult: ...

    async def aclose(self) -> None: ...


ZERO_DECIMAL_CURRENCIES = frozenset(
    {
        "BIF",
        "CLP",
        "DJF",
        "GNF",
        "JPY",
        "KMF",
        "KRW",
        "MGA",
        "PYG",
        "RWF",
        "UGX",
        "VND",
        "VUV",
        "XAF",
        "XOF",
        "XPF",
    }
)

THREE_DECIMAL_CURRENCIES = frozenset({"BHD", "JOD", "KWD", "OMR", "TND"})


def micros_per_minor_unit(currency: str) -> int:
    """Return integer micros per minor currency unit (ISO-4217 minor units)."""
    code = currency.upper()
    if code in ZERO_DECIMAL_CURRENCIES:
        return 1_000_000
    if code in THREE_DECIMAL_CURRENCIES:
        return 1_000
    return 10_000


def micros_to_stripe_minor(amount_micros: int, currency: str) -> int:
    """Convert internal 1e-6 micros into integer minor units without silent rounding."""
    if amount_micros <= 0:
        raise ValueError("Stripe payment amount must be positive")
    divisor = micros_per_minor_unit(currency)
    if amount_micros % divisor != 0:
        raise ValueError(
            f"Amount {amount_micros} micros cannot be represented exactly "
            f"in {currency.upper()} minor units"
        )
    return amount_micros // divisor


def stripe_minor_to_micros(amount_minor: int, currency: str) -> int:
    """Convert integer minor currency units into internal 1e-6 micros."""
    if amount_minor <= 0:
        raise ValueError("Stripe minor amount must be positive")
    return amount_minor * micros_per_minor_unit(currency)


class ConnectorExecutionError(RuntimeError):
    """Raised when a pluggable PaymentConnector fails during execution."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        provider_code: str | None = None,
        rail: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.provider_code = provider_code
        self.rail = rail


@dataclass(frozen=True, slots=True)
class PaymentRailInfo:
    """Metadata describing a registered payment rail/connector."""

    name: str
    description: str
    supported_currencies: tuple[str, ...] = ()
    kind: str = "builtin"


@dataclass(frozen=True, slots=True)
class PaymentRequest:
    """Canonical outbound payment request passed to a PaymentConnector."""

    rail: str
    agent_id: str
    amount_micros: int
    currency: str
    recipient: str
    domain: str
    idempotency_key: str
    category: str = ""
    description: str | None = None
    reservation_id: str | None = None
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class PaymentExecutionResult:
    """Canonical result returned by any PaymentConnector implementation."""

    rail: str
    provider_ref: str
    status: str = "settled"
    receipt_url: str | None = None
    settle_immediately: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class PaymentConnector(Protocol):
    """Universal pluggable outbound payment rail port."""

    @property
    def info(self) -> PaymentRailInfo: ...

    async def execute(self, request: PaymentRequest) -> PaymentExecutionResult: ...

    async def aclose(self) -> None: ...


@runtime_checkable
class PaymentConnectorRegistry(Protocol):
    """Registry holding active PaymentConnector implementations keyed by rail name."""

    def register(self, connector: PaymentConnector) -> None: ...

    def get(self, rail: str) -> PaymentConnector | None: ...

    def list_rails(self) -> list[PaymentRailInfo]: ...

    async def aclose(self) -> None: ...
