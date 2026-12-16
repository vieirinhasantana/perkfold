"""Keyed in-flight idempotency locks and ledger payload_hash call helpers."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta
from typing import Any

from core_ledger import InsufficientBudgetError, Receipt, Reservation, Transaction

from perkfold.domain.entities import HoldExpiredInsufficientBudgetError
from perkfold.domain.ports import LedgerPort


class KeyedAsyncLock:
    """Serializes concurrent async requests sharing the same (agent_id, idempotency_key)."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, tuple[asyncio.Lock, int]] = {}

    @asynccontextmanager
    async def hold(self, key: str) -> AsyncIterator[None]:
        with self._guard:
            lock, waiters = self._locks.get(key, (asyncio.Lock(), 0))
            self._locks[key] = (lock, waiters + 1)
        try:
            async with lock:
                yield
        finally:
            with self._guard:
                cur_lock, cur_waiters = self._locks[key]
                if cur_waiters <= 1:
                    self._locks.pop(key, None)
                else:
                    self._locks[key] = (cur_lock, cur_waiters - 1)


class KeyedThreadLock:
    """Serializes concurrent threaded requests sharing the same (agent_id, idempotency_key)."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, tuple[threading.RLock, int]] = {}

    @contextmanager
    def hold(self, key: str) -> Iterator[None]:
        with self._guard:
            lock, waiters = self._locks.get(key, (threading.RLock(), 0))
            self._locks[key] = (lock, waiters + 1)
        try:
            with lock:
                yield
        finally:
            with self._guard:
                cur_lock, cur_waiters = self._locks[key]
                if cur_waiters <= 1:
                    self._locks.pop(key, None)
                else:
                    self._locks[key] = (cur_lock, cur_waiters - 1)


def reserve_with_payload_hash(
    ledger: LedgerPort,
    *,
    agent_id: str,
    amount_micros: int,
    currency: str,
    idempotency_key: str,
    daily_hard_cap_micros: int | None,
    protocol: str,
    payload_hash: str,
    policy_hash: str = "",
    payee: str | None = None,
    context_id: str | None = None,
    duplicate_intent_window_seconds: int = 0,
    allow_repeat: bool = False,
    request_nonce: str | None = None,
    task_id: str | None = None,
    merchant: str | None = None,
    mandate_hash: str | None = None,
    expires_at: datetime | None = None,
    now: datetime | None = None,
) -> Reservation:
    """Reserve budget passing canonical payload_hash/policy_hash/anti-loop options."""
    try:
        return ledger.reserve(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=currency,
            idempotency_key=idempotency_key,
            daily_hard_cap_micros=daily_hard_cap_micros,
            task_id=task_id,
            merchant=merchant,
            mandate_hash=mandate_hash,
            expires_at=expires_at,
            now=now,
            protocol=protocol,
            payload_hash=payload_hash,
            payee=payee if payee is not None else merchant,
            policy_hash=policy_hash,
            context_id=context_id if context_id is not None else task_id,
            duplicate_intent_window_seconds=duplicate_intent_window_seconds,
            allow_repeat=allow_repeat,
            request_nonce=request_nonce,
        )
    except TypeError:
        return ledger.reserve(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=currency,
            idempotency_key=f"{agent_id}:{protocol}:{idempotency_key}",
            daily_hard_cap_micros=daily_hard_cap_micros,
            task_id=task_id,
            merchant=merchant,
            mandate_hash=mandate_hash,
            expires_at=expires_at,
            now=now,
        )


def approve_reservation_atomic(
    ledger: LedgerPort,
    reservation_id: str | None,
    *,
    agent_id: str,
    amount_micros: int,
    currency: str,
    payee: str,
    approval_id: str,
    current_policy_hash: str,
    daily_hard_cap_micros: int | None,
    ttl_seconds: int,
    late: bool,
    task_id: str | None,
    now: datetime,
) -> str:
    """Transition a pending/expired reservation to approved inside an atomic ledger tx."""
    approve_fn = getattr(ledger, "approve_reservation", None)
    if callable(approve_fn) and reservation_id is not None:
        approved_res: Reservation = approve_fn(
            reservation_id,
            current_policy_hash=current_policy_hash,
            daily_hard_cap_micros=daily_hard_cap_micros,
            ttl_seconds=ttl_seconds,
            now=now,
        )
        return approved_res.id

    if not late and reservation_id is not None:
        return reservation_id

    try:
        fallback_res = ledger.reserve(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=currency,
            idempotency_key=f"{agent_id}:apr:{approval_id}:late",
            daily_hard_cap_micros=daily_hard_cap_micros,
            task_id=task_id,
            merchant=payee,
            expires_at=now + timedelta(seconds=ttl_seconds),
            now=now,
        )
        return fallback_res.id
    except InsufficientBudgetError as exc:
        raise HoldExpiredInsufficientBudgetError(
            f"HOLD_EXPIRED_INSUFFICIENT_BUDGET: {exc}"
        ) from exc


def settle_with_payload_hash(
    ledger: LedgerPort,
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
    expected_policy_hash: str | None = None,
) -> tuple[Reservation, Transaction, Receipt]:
    """Settle a reservation passing canonical payload_hash and expected_policy_hash."""
    settle_fn: Any = ledger.settle
    try:
        return settle_fn(  # type: ignore[no-any-return]
            reservation_id,
            protocol=protocol,
            merchant=merchant,
            mandate_id=mandate_id,
            mandate_hash=mandate_hash,
            receipt_url=receipt_url,
            actual_amount_micros=actual_amount_micros,
            metadata=metadata,
            now=now,
            idempotency_key=idempotency_key,
            payload_hash=payload_hash,
            expected_policy_hash=expected_policy_hash,
        )
    except TypeError:
        return ledger.settle(
            reservation_id,
            protocol=protocol,
            merchant=merchant,
            mandate_id=mandate_id,
            mandate_hash=mandate_hash,
            receipt_url=receipt_url,
            actual_amount_micros=actual_amount_micros,
            metadata=metadata,
            now=now,
        )
