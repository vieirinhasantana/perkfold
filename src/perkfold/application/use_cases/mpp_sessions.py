"""Streaming micropayment session (MPP) use cases for perkfold-oss."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ledger import InsufficientBudgetError, to_micros

from perkfold.application.idempotency_locks import (
    KeyedThreadLock,
    reserve_with_payload_hash,
)
from perkfold.application.use_cases.budget import BudgetUseCases, expire_stale_holds
from perkfold.domain.entities import (
    IdempotencyMismatchError,
    MPPSessionRecord,
    PolicyDecision,
    compute_ledger_payload_hash,
    compute_payload_hash,
    compute_policy_hash,
)
from perkfold.domain.policy_engine import PolicyEngine
from perkfold.domain.ports import LedgerPort, PerkfoldRepository


class MPPSessionUseCases:
    """Manages open, incremental charge, and settlement/release of MPP sessions."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        budget: BudgetUseCases,
    ) -> None:
        self._ledger = ledger
        self._store = store
        self._budget = budget
        self._flight_locks = KeyedThreadLock()

    def open_mpp_session(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        max_amount: Decimal | int | str,
        currency: str,
        idempotency_key: str,
        task_id: str | None = None,
        now: datetime | None = None,
    ) -> MPPSessionRecord:
        with self._flight_locks.hold(f"{agent_id}:{idempotency_key}"):
            return self._open_mpp_session_locked(
                agent_id,
                merchant=merchant,
                domain=domain,
                max_amount=max_amount,
                currency=currency,
                idempotency_key=idempotency_key,
                task_id=task_id,
                now=now,
            )

    def _open_mpp_session_locked(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        max_amount: Decimal | int | str,
        currency: str,
        idempotency_key: str,
        task_id: str | None = None,
        now: datetime | None = None,
    ) -> MPPSessionRecord:
        now_dt = now or datetime.now(UTC)
        max_micros = to_micros(max_amount)
        payload_hash = compute_payload_hash(
            agent_id=agent_id,
            merchant=merchant,
            domain=domain,
            amount_micros=max_micros,
            currency=currency,
            protocol="mpp",
        )
        expire_stale_holds(self._store, self._ledger, now=now_dt)
        existing = self._store.get_mpp_by_idempotency_key(idempotency_key, agent_id=agent_id)
        if existing is not None:
            existing_hash = existing.payload_hash or compute_payload_hash(
                agent_id=existing.agent_id,
                merchant=existing.merchant,
                domain=existing.domain,
                amount_micros=existing.max_amount_micros,
                currency=existing.currency,
                protocol="mpp",
            )
            if existing_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return existing

        policy = self._budget.get_policy(agent_id)
        policy_hash = compute_policy_hash(policy)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=max_micros,
            currency=currency,
            domain=domain,
            now=now_dt,
        )
        if check.decision == PolicyDecision.DENIED:
            raise PermissionError(check.reason)

        expires_at = now_dt + timedelta(seconds=policy.reservation_ttl_seconds)
        ledger_hash = compute_ledger_payload_hash(
            agent_id=agent_id,
            amount_micros=max_micros,
            currency=currency,
            payee=merchant,
            protocol="mpp",
            policy_hash=policy_hash,
        )
        reservation = reserve_with_payload_hash(
            self._ledger,
            agent_id=agent_id,
            amount_micros=max_micros,
            currency=currency.upper(),
            idempotency_key=idempotency_key,
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            protocol="mpp",
            payload_hash=ledger_hash,
            policy_hash=policy_hash,
            payee=merchant,
            context_id=task_id,
            duplicate_intent_window_seconds=policy.duplicate_intent_window_seconds,
            task_id=task_id,
            merchant=merchant,
            expires_at=expires_at,
            now=now_dt,
        )
        session = MPPSessionRecord(
            id=f"mpp_{uuid.uuid4().hex[:12]}",
            agent_id=agent_id,
            merchant=merchant,
            domain=domain,
            max_amount_micros=max_micros,
            spent_micros=0,
            currency=currency.upper(),
            status="open",
            reservation_id=reservation.id,
            idempotency_key=idempotency_key,
            payload_hash=payload_hash,
            task_id=task_id,
            created_at=now_dt,
        )
        return self._store.save_mpp_session(session)

    def charge_mpp_session(
        self,
        session_id: str,
        *,
        amount: Decimal | int | str,
        agent_id: str | None = None,
    ) -> MPPSessionRecord:
        session = self._store.get_mpp_session(session_id)
        if session is None:
            raise KeyError(f"MPP session {session_id!r} not found")
        if agent_id is not None and session.agent_id != agent_id:
            raise PermissionError(f"MPP session {session_id!r} belongs to a different agent")
        if session.status != "open":
            raise ValueError(f"MPP session {session_id!r} is {session.status!r}")

        policy = self._budget.get_policy(session.agent_id)
        if policy.kill_switch:
            raise PermissionError("Kill switch is active; MPP session charges are blocked")

        delta = to_micros(amount)
        if session.spent_micros + delta > session.max_amount_micros:
            raise InsufficientBudgetError(
                f"MPP charge exceeds session max {session.max_amount_micros}"
            )
        session.spent_micros += delta
        return self._store.save_mpp_session(session)

    def close_mpp_session(
        self, session_id: str, *, agent_id: str | None = None
    ) -> dict[str, Any]:
        session = self._store.get_mpp_session(session_id)
        if session is None:
            raise KeyError(f"MPP session {session_id!r} not found")
        if agent_id is not None and session.agent_id != agent_id:
            raise PermissionError(f"MPP session {session_id!r} belongs to a different agent")
        if session.status != "open":
            return {"session": session.model_dump(mode="json"), "receipt_hash": None}

        now = datetime.now(UTC)
        receipt_hash: str | None = None
        if session.spent_micros > 0:
            _, _, receipt = self._ledger.settle(
                session.reservation_id,
                protocol="mpp",
                merchant=session.merchant,
                actual_amount_micros=session.spent_micros,
                now=now,
            )
            receipt_hash = receipt.receipt_hash
        else:
            self._ledger.release(session.reservation_id, now=now)

        session.status = "closed"
        session.closed_at = now
        saved = self._store.save_mpp_session(session)
        return {"session": saved.model_dump(mode="json"), "receipt_hash": receipt_hash}
