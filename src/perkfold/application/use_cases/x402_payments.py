"""Outbound HTTP 402 (x402) payment authorization and settlement use case."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

from core_ledger import InsufficientBudgetError
from core_x402 import PaymentRequirement, X402PolicyDeniedError

from perkfold.application.idempotency_locks import (
    KeyedAsyncLock,
    reserve_with_payload_hash,
    settle_with_payload_hash,
)
from perkfold.application.use_cases.budget import BudgetUseCases, expire_stale_holds
from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyMismatchError,
    IdempotencyRecord,
    PolicyChangedReapprovalRequiredError,
    PolicyDecision,
    compute_ledger_payload_hash,
    compute_payload_hash,
    compute_policy_hash,
)
from perkfold.domain.policy_engine import PolicyEngine, domain_matches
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
        self._flight_locks = KeyedAsyncLock()

    def _check_idempotency(
        self, agent_id: str, scoped_key: str, raw_key: str, payload_hash: str
    ) -> dict[str, Any] | None:
        if self._store is None:
            return None
        existing = self._store.get_idempotency_record(agent_id, scoped_key)
        if existing is None:
            return None
        if existing.payload_hash != payload_hash:
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: idempotency_key {raw_key!r} "
                "already used with a different payload"
            )
        return existing.response

    @staticmethod
    def _canonical_approval_hash(approval: ApprovalRecord) -> str:
        return compute_payload_hash(
            agent_id=approval.agent_id,
            merchant=approval.merchant,
            domain=approval.domain,
            amount_micros=approval.amount_micros,
            currency=approval.currency,
            protocol="approval",
            policy_hash=approval.policy_hash or "",
        )

    async def _invalidate_approval_policy_change(self, approval: ApprovalRecord) -> None:
        if approval.reservation_id is not None:
            with contextlib.suppress(Exception):
                await asyncio.to_thread(self._ledger.release, approval.reservation_id)
        if self._store is not None:
            approval.status = PolicyDecision.DENIED.value
            approval.reason = (
                "POLICY_CHANGED_REAPPROVAL_REQUIRED: Active policy changed before x402 settlement"
            )
            approval.updated_at = datetime.now(UTC)
            await asyncio.to_thread(self._store.save_approval, approval)
        raise PolicyChangedReapprovalRequiredError(
            "POLICY_CHANGED_REAPPROVAL_REQUIRED: Active policy changed before x402 settlement"
        )

    async def _load_bound_approval(
        self,
        agent_id: str,
        approval_id: str,
        target_domain: str,
        category: str,
        current_policy_hash: str,
    ) -> ApprovalRecord:
        if self._store is None:
            raise RuntimeError("Approval binding requires a configured store")
        approval = await asyncio.to_thread(self._store.get_approval, approval_id)
        if approval is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        if approval.agent_id != agent_id:
            raise PermissionError("Approval belongs to a different agent")
        if approval.status not in (PolicyDecision.APPROVED.value, "settled"):
            raise PermissionError(f"Approval status is {approval.status!r}")
        if approval.reservation_id is None:
            raise PermissionError("Approved reservation is missing")
        if approval.policy_hash and approval.policy_hash != current_policy_hash:
            await self._invalidate_approval_policy_change(approval)
        if approval.domain.strip().lower() != target_domain:
            raise X402PolicyDeniedError("x402 target domain changed after approval")
        if approval.category and category.strip().lower() != approval.category.strip().lower():
            raise X402PolicyDeniedError("x402 category changed after approval")
        expected_hash = self._canonical_approval_hash(approval)
        if approval.payload_hash is not None and approval.payload_hash != expected_hash:
            raise X402PolicyDeniedError(
                "Approved reservation payload_hash changed after approval"
            )
        return approval

    async def _authorize_approved(
        self,
        policy: Any,
        approval: ApprovalRecord,
        requirement: PaymentRequirement,
        *,
        target_domain: str,
        category: str,
        trust_attestation: str | None,
    ) -> None:
        current_policy_hash = compute_policy_hash(policy)
        if approval.policy_hash and approval.policy_hash != current_policy_hash:
            await self._invalidate_approval_policy_change(approval)
        actual_hash = compute_payload_hash(
            agent_id=approval.agent_id,
            merchant=requirement.pay_to,
            domain=target_domain,
            amount_micros=requirement.amount_micros,
            currency=requirement.asset,
            protocol="approval",
            policy_hash=approval.policy_hash or "",
        )
        expected_hash = approval.payload_hash or self._canonical_approval_hash(approval)
        if actual_hash != expected_hash:
            raise X402PolicyDeniedError("x402 price or payee changed after approval")
        check = await asyncio.to_thread(
            PolicyEngine.evaluate,
            policy,
            self._ledger,
            amount_micros=0,
            currency=requirement.asset,
            domain=target_domain,
            category=category,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
            now=datetime.now(UTC),
        )
        if check.decision != PolicyDecision.APPROVED:
            raise X402PolicyDeniedError(
                f"x402 payment blocked ({check.decision.value}) "
                f"[amount_micros={requirement.amount_micros}, asset={requirement.asset}, "
                f"pay_to={requirement.pay_to}]: {check.reason}"
            )

    async def _authorize_new(
        self,
        policy: Any,
        requirement: PaymentRequirement,
        state: dict[str, Any],
        *,
        policy_hash: str,
        idempotency_key: str,
        target_domain: str,
        category: str,
        task_id: str | None,
        context_id: str | None,
        allow_repeat: bool,
        request_nonce: str | None,
        trust_attestation: str | None,
    ) -> None:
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
                f"x402 payment blocked ({check.decision.value}) "
                f"[amount_micros={requirement.amount_micros}, asset={requirement.asset}, "
                f"pay_to={requirement.pay_to}]: {check.reason}"
            )
        try:
            payee = requirement.pay_to or target_domain
            ledger_hash = compute_ledger_payload_hash(
                agent_id=policy.agent_id,
                amount_micros=requirement.amount_micros,
                currency=requirement.asset,
                payee=payee,
                protocol="x402",
                policy_hash=policy_hash,
            )
            reservation = await asyncio.to_thread(
                reserve_with_payload_hash,
                self._ledger,
                agent_id=policy.agent_id,
                amount_micros=requirement.amount_micros,
                currency=requirement.asset,
                idempotency_key=idempotency_key,
                daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
                protocol="x402",
                payload_hash=ledger_hash,
                policy_hash=policy_hash,
                payee=payee,
                context_id=context_id if context_id is not None else task_id,
                duplicate_intent_window_seconds=policy.duplicate_intent_window_seconds,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                task_id=task_id,
                merchant=payee,
                expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
                now=now_dt,
            )
        except InsufficientBudgetError as exc:
            raise X402PolicyDeniedError(str(exc)) from exc
        state["reservation_id"] = reservation.id
        state["payee"] = payee
        state["asset"] = requirement.asset

    async def _settle_x402(
        self,
        reservation_id: str,
        *,
        agent_id: str,
        idempotency_key: str,
        approval: ApprovalRecord | None,
        policy_hash: str,
        payee: str,
        asset: str,
        settled_amount_micros: int | None,
        url: str,
        tx_hash: str | None,
        task_id: str | None,
    ) -> str | None:
        settle_amount = (
            approval.amount_micros if approval is not None else settled_amount_micros
        )
        if settle_amount is None:
            return None
        if (
            approval is not None
            and settled_amount_micros is not None
            and settled_amount_micros != approval.amount_micros
        ):
            raise X402PolicyDeniedError(
                "x402 settlement amount changed after approval"
            )
        final_payee = approval.merchant if approval is not None else payee
        final_asset = approval.currency if approval is not None else asset
        eff_policy_hash = (
            (approval.policy_hash or "") if approval is not None else policy_hash
        )
        ledger_hash = compute_ledger_payload_hash(
            agent_id=agent_id,
            amount_micros=settle_amount,
            currency=final_asset,
            payee=final_payee,
            protocol="x402",
            policy_hash=eff_policy_hash,
        )
        settled_res, settled_tx, receipt = await asyncio.to_thread(
            settle_with_payload_hash,
            self._ledger,
            reservation_id,
            protocol="x402",
            merchant=final_payee,
            actual_amount_micros=settle_amount,
            metadata={"url": url, "tx_hash": tx_hash, "task_id": task_id},
            idempotency_key=idempotency_key,
            payload_hash=ledger_hash,
            expected_policy_hash=policy_hash,
        )
        if approval is not None and (
            settled_res.amount_micros != approval.amount_micros
            or (settled_res.merchant or "") != approval.merchant
            or settled_tx.protocol != "x402"
        ):
            raise X402PolicyDeniedError("Reservation already settled or mismatched")
        return receipt.receipt_hash

    async def _claim_bound_approval(self, approval: ApprovalRecord | None) -> None:
        if approval is None:
            return
        assert self._store is not None
        claimed = await asyncio.to_thread(self._store.claim_approval_settlement, approval.id)
        if not claimed:
            raise PermissionError(f"Approval {approval.id!r} has already been settled")

    async def _finish_bound_approval(
        self, approval: ApprovalRecord | None, *, paid: bool
    ) -> None:
        if approval is None or self._store is None:
            return
        if paid:
            await asyncio.to_thread(self._store.finalize_approval_settlement, approval.id)
        else:
            await asyncio.to_thread(self._store.release_approval_settlement_claim, approval.id)

    def _compute_x402_idempotency_hash(
        self,
        *,
        agent_id: str,
        url: str,
        target_domain: str,
        policy_hash: str,
        approval: ApprovalRecord | None,
    ) -> str:
        if approval is None:
            return compute_payload_hash(
                agent_id=agent_id,
                merchant=url,
                domain=target_domain,
                amount_micros=0,
                currency="",
                protocol="x402",
                policy_hash=policy_hash,
            )
        apr_hash = approval.payload_hash or self._canonical_approval_hash(approval)
        return compute_payload_hash(
            agent_id=agent_id,
            merchant=f"{approval.merchant}|{approval.id}|{apr_hash}|{url}",
            domain=target_domain,
            amount_micros=approval.amount_micros,
            currency=approval.currency,
            protocol="x402",
            policy_hash=policy_hash,
        )

    @staticmethod
    def _validate_target_domain(url: str, domain: str | None) -> str:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Unsupported x402 target URL: {url!r}")
        url_host = parsed.hostname.strip().lower()
        if domain is not None and domain.strip() and domain.strip().lower() != url_host:
            raise X402PolicyDeniedError(
                f"x402 domain {domain!r} does not match target URL host {url_host!r}"
            )
        return url_host

    async def _rollback_x402_attempt(
        self, state: dict[str, Any], approval: ApprovalRecord | None
    ) -> None:
        if state["reservation_id"] is not None and state["owns_reservation"]:
            await asyncio.to_thread(self._ledger.release, state["reservation_id"])
        if approval is not None and self._store is not None:
            await asyncio.to_thread(
                self._store.release_approval_settlement_claim, approval.id
            )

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
        context_id: str | None = None,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
        trust_attestation: str | None = None,
        transport: Any = None,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        target_domain = self._validate_target_domain(url, domain)
        if self._gateway is None:
            raise RuntimeError("X402PaymentGateway is not configured")
        async with self._flight_locks.hold(f"{agent_id}:{idempotency_key}"):
            return await self._pay_x402_locked(
                agent_id,
                url=url,
                target_domain=target_domain,
                idempotency_key=idempotency_key,
                method=method,
                body=body,
                category=category,
                task_id=task_id,
                context_id=context_id,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                trust_attestation=trust_attestation,
                transport=transport,
                approval_id=approval_id,
            )

    async def _pay_x402_locked(
        self,
        agent_id: str,
        *,
        url: str,
        target_domain: str,
        idempotency_key: str,
        method: str,
        body: dict[str, Any] | None,
        category: str,
        task_id: str | None,
        context_id: str | None,
        allow_repeat: bool,
        request_nonce: str | None,
        trust_attestation: str | None,
        transport: Any,
        approval_id: str | None,
    ) -> dict[str, Any]:
        assert self._gateway is not None
        await asyncio.to_thread(expire_stale_holds, self._store, self._ledger)
        policy = await asyncio.to_thread(self._budget.get_policy, agent_id)
        if policy.kill_switch:
            raise X402PolicyDeniedError("Kill switch is active for this agent")
        if not domain_matches(target_domain, policy.rules.allowed_domains):
            raise X402PolicyDeniedError(
                f"Domain {target_domain!r} is not in allowed_domains"
            )
        policy_hash = compute_policy_hash(policy)

        resolved_approval = (
            await self._load_bound_approval(
                agent_id, approval_id, target_domain, category, policy_hash
            )
            if approval_id is not None
            else None
        )
        payload_hash = self._compute_x402_idempotency_hash(
            agent_id=agent_id,
            url=url,
            target_domain=target_domain,
            policy_hash=policy_hash,
            approval=resolved_approval,
        )
        cached = await asyncio.to_thread(
            self._check_idempotency, agent_id, idempotency_key, idempotency_key, payload_hash
        )
        if cached is not None:
            return cached

        await self._claim_bound_approval(resolved_approval)
        state: dict[str, Any] = {
            "reservation_id": (
                resolved_approval.reservation_id if resolved_approval is not None else None
            ),
            "owns_reservation": resolved_approval is None,
            "payee": target_domain,
            "asset": policy.currency,
        }

        async def _authorize(requirement: PaymentRequirement, req_url: str) -> None:
            req_host = (urlparse(req_url).hostname or "").strip().lower()
            if req_host and req_host != target_domain:
                raise X402PolicyDeniedError("x402 target host changed during redirect")
            if resolved_approval is not None:
                await self._authorize_approved(
                    policy,
                    resolved_approval,
                    requirement,
                    target_domain=target_domain,
                    category=category,
                    trust_attestation=trust_attestation,
                )
                return
            await self._authorize_new(
                policy,
                requirement,
                state,
                policy_hash=policy_hash,
                idempotency_key=idempotency_key,
                target_domain=target_domain,
                category=category,
                task_id=task_id,
                context_id=context_id,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                trust_attestation=trust_attestation,
            )

        try:
            call_result = await self._gateway.execute(
                method=method.upper(),
                url=url,
                body=body,
                authorize=_authorize,
                transport_override=transport,
            )
            receipt_hash = (
                await self._settle_x402(
                    state["reservation_id"],
                    agent_id=agent_id,
                    idempotency_key=idempotency_key,
                    approval=resolved_approval,
                    policy_hash=policy_hash,
                    payee=str(state["payee"]),
                    asset=str(state["asset"]),
                    settled_amount_micros=call_result.settled_amount_micros,
                    url=url,
                    tx_hash=call_result.tx_hash,
                    task_id=task_id,
                )
                if call_result.paid and state["reservation_id"] is not None
                else None
            )
            await self._finish_bound_approval(resolved_approval, paid=call_result.paid)
        except Exception:
            await self._rollback_x402_attempt(state, resolved_approval)
            raise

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
                    idempotency_key=idempotency_key,
                    protocol="x402",
                    payload_hash=payload_hash,
                    response=response,
                    created_at=datetime.now(UTC),
                ),
            )
        return response
