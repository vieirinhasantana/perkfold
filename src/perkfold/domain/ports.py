"""Domain ports (Protocols) decoupling perkfold use cases from concrete adapters."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol, runtime_checkable

from core_ledger import DailySpendSummary, Receipt, Reservation, Transaction
from core_x402 import PaymentRequirement

from perkfold.domain.entities import ApprovalRecord, MPPSessionRecord, SpendPolicy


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

    def get_approval_by_idempotency_key(self, idempotency_key: str) -> ApprovalRecord | None: ...

    def get_approval(self, approval_id: str) -> ApprovalRecord | None: ...

    def save_approval(self, record: ApprovalRecord) -> ApprovalRecord: ...

    def list_approvals(
        self, *, agent_id: str | None = None, status: str | None = None
    ) -> list[ApprovalRecord]: ...

    def get_mpp_by_idempotency_key(self, idempotency_key: str) -> MPPSessionRecord | None: ...

    def get_mpp_session(self, session_id: str) -> MPPSessionRecord | None: ...

    def save_mpp_session(self, session: MPPSessionRecord) -> MPPSessionRecord: ...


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
