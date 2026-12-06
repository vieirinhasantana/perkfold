"""Streaming micropayment session (MPP) use cases for perkfold-oss."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from core_ledger import InsufficientBudgetError, to_micros

from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.domain.entities import MPPSessionRecord, PolicyDecision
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
    ) -> MPPSessionRecord:
        existing = self._store.get_mpp_by_idempotency_key(idempotency_key)
        if existing is not None:
            return existing

        policy = self._budget.get_policy(agent_id)
        max_micros = to_micros(max_amount)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=max_micros,
            currency=currency,
            domain=domain,
        )
        if check.decision == PolicyDecision.DENIED:
            raise PermissionError(check.reason)

        reservation = self._ledger.reserve(
            agent_id=agent_id,
            amount_micros=max_micros,
            currency=currency.upper(),
            idempotency_key=f"mpp:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            task_id=task_id,
            merchant=merchant,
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
            task_id=task_id,
            created_at=datetime.now(UTC),
        )
        return self._store.save_mpp_session(session)

    def charge_mpp_session(
        self, session_id: str, *, amount: Decimal | int | str
    ) -> MPPSessionRecord:
        session = self._store.get_mpp_session(session_id)
        if session is None:
            raise KeyError(f"MPP session {session_id!r} not found")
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

    def close_mpp_session(self, session_id: str) -> dict[str, Any]:
        session = self._store.get_mpp_session(session_id)
        if session is None:
            raise KeyError(f"MPP session {session_id!r} not found")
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
