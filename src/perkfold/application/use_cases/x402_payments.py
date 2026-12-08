"""Outbound HTTP 402 (x402) payment authorization and settlement use case."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from core_ledger import InsufficientBudgetError
from core_x402 import PaymentRequirement, X402PolicyDeniedError

from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.domain.entities import (
    IdempotencyMismatchError,
    IdempotencyRecord,
    PolicyDecision,
    compute_payload_hash,
)
from perkfold.domain.policy_engine import PolicyEngine
from perkfold.domain.ports import LedgerPort, PerkfoldRepository, X402PaymentGateway


class X402PaymentUseCase:
    """Enforces PolicyEngine + atomic ledger reservation before settling x402 calls."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        budget: BudgetUseCases,
        gateway: X402PaymentGateway | None = None,
        store: PerkfoldRepository | None = None,
    ) -> None:
        self._ledger = ledger
        self._budget = budget
        self._gateway = gateway
        self._store = store

    def _check_idempotency(
        self, agent_id: str, scoped_key: str, raw_key: str, payload_hash: str
    ) -> dict[str, Any] | None:
        if self._store is None:
            return None
        self._store.expire_stale_approvals()
        existing = self._store.get_idempotency_record(agent_id, scoped_key)
        if existing is None:
            return None
        if existing.payload_hash != payload_hash:
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: idempotency_key {raw_key!r} "
                "already used with a different payload"
            )
        return existing.response

    async def pay_x402(
        self,
        agent_id: str,
        *,
        url: str,
        idempotency_key: str,
        method: str = "GET",
        body: dict[str, Any] | None = None,
        domain: str | None = None,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
        transport: Any = None,
    ) -> dict[str, Any]:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Unsupported x402 target URL: {url!r}")
        if self._gateway is None:
            raise RuntimeError("X402PaymentGateway is not configured")

        target_domain = domain or parsed.hostname
        payload_hash = compute_payload_hash(
            merchant=url,
            domain=target_domain,
            amount_micros=0,
            currency="",
            protocol="x402",
        )
        scoped_key = f"x402:{idempotency_key}"
        cached = await asyncio.to_thread(
            self._check_idempotency, agent_id, scoped_key, idempotency_key, payload_hash
        )
        if cached is not None:
            return cached

        policy = await asyncio.to_thread(self._budget.get_policy, agent_id)
        state: dict[str, str | None] = {"reservation_id": None}

        async def _authorize(requirement: PaymentRequirement, _req_url: str) -> None:
            now_dt = datetime.now(UTC)
            check = await asyncio.to_thread(
                PolicyEngine.evaluate,
                policy,
                self._ledger,
                amount_micros=requirement.amount_micros,
                currency=requirement.asset,
                domain=target_domain,
                category=category,
                trust_attestation=trust_attestation,
                trust_public_key=self._budget.trust_public_key,
                now=now_dt,
            )
            if check.decision != PolicyDecision.APPROVED:
                raise X402PolicyDeniedError(
                    f"x402 payment blocked ({check.decision.value}): {check.reason}"
                )
            try:
                res = await asyncio.to_thread(
                    self._ledger.reserve,
                    agent_id=policy.agent_id,
                    amount_micros=requirement.amount_micros,
                    currency=requirement.asset,
                    idempotency_key=f"{policy.agent_id}:x402:{idempotency_key}",
                    daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
                    task_id=task_id,
                    merchant=target_domain,
                    expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
                    now=now_dt,
                )
            except InsufficientBudgetError as exc:
                raise X402PolicyDeniedError(str(exc)) from exc
            state["reservation_id"] = res.id

        try:
            call_result = await self._gateway.execute(
                method=method.upper(),
                url=url,
                body=body,
                authorize=_authorize,
                transport_override=transport,
            )
        except Exception:
            if state["reservation_id"] is not None:
                await asyncio.to_thread(self._ledger.release, state["reservation_id"])
            raise

        receipt_hash: str | None = None
        reservation_id = state["reservation_id"]
        if (
            call_result.paid
            and reservation_id is not None
            and call_result.settled_amount_micros is not None
        ):
            _, _, receipt = await asyncio.to_thread(
                self._ledger.settle,
                reservation_id,
                protocol="x402",
                merchant=target_domain,
                actual_amount_micros=call_result.settled_amount_micros,
                metadata={"url": url, "tx_hash": call_result.tx_hash, "task_id": task_id},
            )
            receipt_hash = receipt.receipt_hash

        response = {
            "status_code": call_result.status_code,
            "paid": call_result.paid,
            "tx_hash": call_result.tx_hash,
            "receipt_hash": receipt_hash,
            "body": call_result.body_text,
        }
        if self._store is not None:
            await asyncio.to_thread(
                self._store.save_idempotency_record,
                IdempotencyRecord(
                    agent_id=agent_id,
                    idempotency_key=scoped_key,
                    protocol="x402",
                    payload_hash=payload_hash,
                    response=response,
                    created_at=datetime.now(UTC),
                ),
            )
        return response
