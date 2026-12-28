"""Universal pluggable payment use case enforcing PolicyEngine, TTL, and idempotency."""

from __future__ import annotations

import asyncio
import contextlib
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ap2 import MandateType, verify_mandate
from core_auth import MLDSAKeyPair, RevocationStore
from core_ledger import InvalidReservationStateError, to_micros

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
    SpendPolicy,
    compute_ledger_payload_hash,
    compute_payload_hash,
    compute_policy_hash,
)
from perkfold.domain.policy_engine import PolicyEngine
from perkfold.domain.ports import (
    LedgerPort,
    PaymentConnector,
    PaymentConnectorRegistry,
    PaymentExecutionResult,
    PaymentRequest,
    PerkfoldRepository,
    stripe_minor_to_micros,
)


@dataclass(slots=True)
class _UniversalReservationContext:
    reservation_id: str
    amount_micros: int
    currency: str
    recipient: str
    mandate_id: str | None
    mandate_hash: str | None
    release_on_error: bool
    policy_hash: str = ""
    approval_id: str | None = None


class UniversalPaymentUseCase:
    """Orchestrates deterministic policy + ledger + idempotency across any PaymentConnector."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        budget: BudgetUseCases,
        signing_key: MLDSAKeyPair,
        registry: PaymentConnectorRegistry | None = None,
        revocation_store: RevocationStore | None = None,
    ) -> None:
        self._ledger = ledger
        self._store = store
        self._budget = budget
        self._signing_key = signing_key
        self._registry = registry
        self._revocation_store = revocation_store
        self._flight_locks = KeyedAsyncLock()
        self._retry_counts: dict[tuple[str, str], int] = {}
        self._retry_lock = threading.Lock()

    def list_rails(self) -> list[dict[str, Any]]:
        """List all registered payment rails/connectors."""
        if self._registry is None:
            return []
        return [
            {
                "name": info.name,
                "description": info.description,
                "supported_currencies": list(info.supported_currencies),
                "kind": info.kind,
            }
            for info in self._registry.list_rails()
        ]

    def _require_connector(self, rail: str, currency: str) -> tuple[PaymentConnector, str, str]:
        if self._registry is None:
            raise KeyError(f"Payment rail {rail!r} is not configured")
        norm_rail = rail.strip().lower()
        connector = self._registry.get(norm_rail)
        if connector is None:
            raise KeyError(f"Payment rail {rail!r} is not configured")
        norm_currency = currency.strip().upper()
        supported = {c.upper() for c in connector.info.supported_currencies}
        if supported and norm_currency not in supported:
            raise ValueError(
                f"Rail {norm_rail!r} does not support currency {norm_currency!r} "
                f"(supported: {sorted(supported)})"
            )
        return connector, norm_rail, norm_currency

    def _resolve_approved_record(self, agent_id: str, approval_id: str) -> ApprovalRecord:
        record = self._store.get_approval(approval_id)
        if record is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        if record.agent_id != agent_id:
            raise PermissionError("Approval belongs to a different agent")
        if record.status not in (PolicyDecision.APPROVED.value, "settled"):
            raise PermissionError(f"Approval status is {record.status!r}")
        return record

    def _assert_payment_matches_approval(
        self,
        approval: ApprovalRecord,
        *,
        current_policy_hash: str,
        amount_micros: int,
        currency: str,
        recipient: str,
        domain: str,
    ) -> None:
        if approval.reservation_id is None:
            raise PermissionError("Approved reservation is missing")
        if approval.policy_hash and approval.policy_hash != current_policy_hash:
            with contextlib.suppress(Exception):
                self._ledger.release(approval.reservation_id)
            approval.status = PolicyDecision.DENIED.value
            approval.reason = (
                "POLICY_CHANGED_REAPPROVAL_REQUIRED: Active policy changed before payment"
            )
            approval.updated_at = datetime.now(UTC)
            self._store.save_approval(approval)
            raise PolicyChangedReapprovalRequiredError(approval.reason)
        if amount_micros != approval.amount_micros:
            raise PermissionError("Payment amount does not match approved reservation")
        if currency != approval.currency.upper():
            raise PermissionError("Payment currency does not match approved reservation")
        if recipient != approval.merchant:
            raise PermissionError("Payment payee does not match approved reservation")
        if domain.strip().lower() != approval.domain.strip().lower():
            raise PermissionError("Payment domain does not match approved reservation")
        expected_hash = compute_payload_hash(
            agent_id=approval.agent_id,
            merchant=approval.merchant,
            domain=approval.domain,
            amount_micros=approval.amount_micros,
            currency=approval.currency,
            protocol="approval",
            policy_hash=approval.policy_hash or "",
        )
        if approval.payload_hash is not None and approval.payload_hash != expected_hash:
            raise PermissionError("Approval payload_hash does not match approved reservation")

    def _authorize_with_mandate(
        self,
        policy: SpendPolicy,
        *,
        amount_micros: int,
        currency: str,
        recipient: str,
        domain: str,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> _UniversalReservationContext:
        resolved_approval: ApprovalRecord | None = None
        mandate_token = ap2_mandate_jwt
        if approval_id is not None:
            resolved_approval = self._resolve_approved_record(policy.agent_id, approval_id)
            if ap2_mandate_jwt is not None and ap2_mandate_jwt != resolved_approval.mandate_jwt:
                raise PermissionError(
                    "Provided ap2_mandate_jwt does not match approved reservation"
                )
            mandate_token = resolved_approval.mandate_jwt
        if not mandate_token:
            raise ValueError("Provide approval_id or ap2_mandate_jwt")

        mandate = verify_mandate(
            mandate_token,
            self._signing_key,
            expected_type=MandateType.PAYMENT,
            expected_agent_id=policy.agent_id,
            revocation_store=self._revocation_store,
        )
        if self._revocation_store is not None and self._revocation_store.is_revoked(
            mandate.mandate_id
        ):
            raise PermissionError("Mandate has been revoked")
        if resolved_approval is None:
            resolved_approval = self._store.get_approval_by_mandate_id(mandate.mandate_id)
            if resolved_approval is None:
                raise PermissionError("Payment mandate is not bound to an approved reservation")
            if resolved_approval.agent_id != policy.agent_id:
                raise PermissionError("Approval belongs to a different agent")
            if resolved_approval.status not in (PolicyDecision.APPROVED.value, "settled"):
                raise PermissionError(f"Approval status is {resolved_approval.status!r}")

        current_policy_hash = compute_policy_hash(policy)
        self._assert_payment_matches_approval(
            resolved_approval,
            current_policy_hash=current_policy_hash,
            amount_micros=amount_micros,
            currency=currency,
            recipient=recipient,
            domain=domain,
        )
        if not self._store.claim_approval_settlement(resolved_approval.id):
            raise PermissionError(f"Approval {resolved_approval.id!r} has already been settled")
        assert resolved_approval.reservation_id is not None
        return _UniversalReservationContext(
            reservation_id=resolved_approval.reservation_id,
            amount_micros=amount_micros,
            currency=currency,
            recipient=recipient,
            mandate_id=mandate.mandate_id,
            mandate_hash=mandate.mandate_hash(),
            release_on_error=False,
            policy_hash=resolved_approval.policy_hash or current_policy_hash,
            approval_id=resolved_approval.id,
        )

    def _authorize_direct(
        self,
        policy: SpendPolicy,
        *,
        policy_hash: str,
        protocol: str,
        ledger_payload_hash: str,
        amount_micros: int,
        currency: str,
        recipient: str,
        domain: str,
        category: str,
        idempotency_key: str,
        task_id: str | None,
        context_id: str | None,
        allow_repeat: bool,
        request_nonce: str | None,
        trust_attestation: str | None,
        tool_name: str = "",
        merchant_class: str = "",
        environment: str = "",
        agent_group: str = "",
        final_sale: bool = False,
    ) -> _UniversalReservationContext:
        now_dt = datetime.now(UTC)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=currency,
            domain=domain,
            category=category,
            tool_name=tool_name,
            merchant_class=merchant_class,
            environment=environment,
            agent_group=agent_group,
            final_sale=final_sale,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
            now=now_dt,
        )
        if check.decision != PolicyDecision.APPROVED:
            raise PermissionError(
                f"Payment blocked ({check.decision.value}): {check.reason}"
            )
        res = reserve_with_payload_hash(
            self._ledger,
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=currency,
            idempotency_key=idempotency_key,
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            protocol=protocol,
            payload_hash=ledger_payload_hash,
            policy_hash=policy_hash,
            payee=recipient,
            context_id=context_id if context_id is not None else task_id,
            duplicate_intent_window_seconds=policy.duplicate_intent_window_seconds,
            allow_repeat=allow_repeat,
            request_nonce=request_nonce,
            task_id=task_id,
            merchant=recipient,
            expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
            now=now_dt,
        )
        return _UniversalReservationContext(
            reservation_id=res.id,
            amount_micros=amount_micros,
            currency=currency,
            recipient=recipient,
            mandate_id=None,
            mandate_hash=None,
            release_on_error=True,
            policy_hash=policy_hash,
        )

    def _prepare_payment(
        self,
        agent_id: str,
        *,
        norm_rail: str,
        mode: str,
        amount: Decimal | int | str,
        norm_currency: str,
        recipient: str,
        domain: str,
        category: str,
        idempotency_key: str,
        task_id: str | None,
        context_id: str | None,
        allow_repeat: bool,
        request_nonce: str | None,
        trust_attestation: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
        tool_name: str = "",
        merchant_class: str = "",
        environment: str = "",
        agent_group: str = "",
        final_sale: bool = False,
    ) -> tuple[_UniversalReservationContext | None, dict[str, Any] | None, str]:
        clean_recipient = recipient.strip()
        if not clean_recipient:
            raise ValueError("Payment recipient must be non-empty")
        expire_stale_holds(self._store, self._ledger)
        amount_micros = to_micros(amount)
        if amount_micros <= 0:
            raise ValueError("Payment amount must be positive")

        policy = self._budget.get_policy(agent_id)
        policy_hash = compute_policy_hash(policy)
        protocol = f"rail:{norm_rail}:{mode}" if mode else f"rail:{norm_rail}"
        payload_hash = compute_payload_hash(
            agent_id=agent_id,
            merchant=clean_recipient,
            domain=domain,
            amount_micros=amount_micros,
            currency=norm_currency,
            protocol=protocol,
            policy_hash=policy_hash,
        )
        ledger_hash = compute_ledger_payload_hash(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=norm_currency,
            payee=clean_recipient,
            protocol=protocol,
            policy_hash=policy_hash,
        )
        existing = self._store.get_idempotency_record(agent_id, idempotency_key)
        if existing is not None:
            if existing.payload_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return None, existing.response, payload_hash

        if policy.kill_switch:
            raise PermissionError("Kill switch is active")
        if approval_id is not None or ap2_mandate_jwt is not None:
            ctx = self._authorize_with_mandate(
                policy,
                amount_micros=amount_micros,
                currency=norm_currency,
                recipient=clean_recipient,
                domain=domain,
                approval_id=approval_id,
                ap2_mandate_jwt=ap2_mandate_jwt,
            )
        else:
            ctx = self._authorize_direct(
                policy,
                policy_hash=policy_hash,
                protocol=protocol,
                ledger_payload_hash=ledger_hash,
                amount_micros=amount_micros,
                currency=norm_currency,
                recipient=clean_recipient,
                domain=domain,
                category=category,
                idempotency_key=idempotency_key,
                task_id=task_id,
                context_id=context_id,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                trust_attestation=trust_attestation,
                tool_name=tool_name,
                merchant_class=merchant_class,
                environment=environment,
                agent_group=agent_group,
                final_sale=final_sale,
            )
        return ctx, None, payload_hash

    def _settle_idempotent(
        self,
        reservation_id: str,
        *,
        protocol: str,
        merchant: str | None,
        mandate_id: str | None,
        mandate_hash: str | None,
        receipt_url: str | None,
        actual_amount_micros: int,
        metadata: dict[str, Any],
        idempotency_key: str | None = None,
        payload_hash: str | None = None,
    ) -> tuple[str | None, str | None]:
        try:
            _, tx, receipt = settle_with_payload_hash(
                self._ledger,
                reservation_id,
                protocol=protocol,
                merchant=merchant,
                mandate_id=mandate_id,
                mandate_hash=mandate_hash,
                receipt_url=receipt_url,
                actual_amount_micros=actual_amount_micros,
                metadata=metadata,
                idempotency_key=idempotency_key,
                payload_hash=payload_hash,
            )
            return tx.id, receipt.receipt_hash
        except InvalidReservationStateError as exc:
            if "settled" not in str(exc).lower():
                raise
            return None, None

    def _settle_and_record(
        self,
        agent_id: str,
        ctx: _UniversalReservationContext,
        result: PaymentExecutionResult,
        *,
        norm_rail: str,
        idempotency_key: str,
        payload_hash: str,
        ledger_payload_hash: str,
    ) -> dict[str, Any]:
        protocol = f"rail:{norm_rail}"
        tx_id: str | None = None
        receipt_hash: str | None = None
        if result.settle_immediately:
            tx_id, receipt_hash = self._settle_idempotent(
                ctx.reservation_id,
                protocol=protocol,
                merchant=ctx.recipient,
                mandate_id=ctx.mandate_id,
                mandate_hash=ctx.mandate_hash,
                receipt_url=result.receipt_url,
                actual_amount_micros=ctx.amount_micros,
                metadata={
                    "rail": norm_rail,
                    "provider_ref": result.provider_ref,
                    "status": result.status,
                    **result.metadata,
                },
                idempotency_key=idempotency_key,
                payload_hash=ledger_payload_hash,
            )
        if ctx.approval_id is not None:
            self._store.finalize_approval_settlement(ctx.approval_id)

        response: dict[str, Any] = {
            "agent_id": agent_id,
            "rail": norm_rail,
            "provider_ref": result.provider_ref,
            "status": result.status,
            "settled": result.settle_immediately,
            "reservation_id": ctx.reservation_id,
            "transaction_id": tx_id,
            "receipt_hash": receipt_hash,
            "receipt_url": result.receipt_url,
            "amount_micros": ctx.amount_micros,
            "currency": ctx.currency,
            "recipient": ctx.recipient,
            "metadata": dict(result.metadata),
        }
        self._store.save_idempotency_record(
            IdempotencyRecord(
                agent_id=agent_id,
                idempotency_key=idempotency_key,
                protocol=protocol,
                payload_hash=payload_hash,
                response=response,
                created_at=datetime.now(UTC),
            )
        )
        return response

    def _simulate_dry_run(
        self,
        agent_id: str,
        *,
        norm_rail: str,
        amount: Decimal | int | str,
        norm_currency: str,
        recipient: str,
        domain: str,
        category: str,
        trust_attestation: str | None,
        tool_name: str = "",
        merchant_class: str = "",
        environment: str = "",
        agent_group: str = "",
        final_sale: bool = False,
    ) -> dict[str, Any]:
        clean_recipient = recipient.strip()
        if not clean_recipient:
            raise ValueError("Payment recipient must be non-empty")
        amount_micros = to_micros(amount)
        if amount_micros <= 0:
            raise ValueError("Payment amount must be positive")
        expire_stale_holds(self._store, self._ledger)
        policy = self._budget.get_policy(agent_id)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=norm_currency,
            domain=domain,
            category=category,
            tool_name=tool_name,
            merchant_class=merchant_class,
            environment=environment,
            agent_group=agent_group,
            final_sale=final_sale,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
            now=datetime.now(UTC),
        )
        return {
            "dry_run": True,
            "rail": norm_rail,
            "agent_id": agent_id,
            "amount_micros": amount_micros,
            "currency": norm_currency,
            "recipient": clean_recipient,
            "domain": domain,
            "decision": check.decision.value,
            "would_execute": check.decision == PolicyDecision.APPROVED,
            "reason": check.reason,
            "daily_committed_micros": check.committed_micros,
            "remaining_daily_micros": check.remaining_daily_micros,
        }

    def _consume_daily_retry_quota(self, route_key: str, max_per_day: int) -> bool:
        day_key = datetime.now(UTC).strftime("%Y-%m-%d")
        with self._retry_lock:
            used = self._retry_counts.get((day_key, route_key), 0)
            if used >= max_per_day:
                return False
            self._retry_counts[(day_key, route_key)] = used + 1
            return True

    @staticmethod
    def _is_transient_error(exc: BaseException) -> bool:
        return isinstance(exc, (TimeoutError, ConnectionError, OSError)) or (
            type(exc).__module__.startswith("httpx")
        )

    async def _execute_with_retry(
        self,
        connector: PaymentConnector,
        req: PaymentRequest,
        *,
        policy: SpendPolicy,
        norm_rail: str,
        domain: str,
    ) -> PaymentExecutionResult:
        retry_cfg = policy.retry_policy
        route_key = f"{norm_rail}:{domain.strip().lower()}"
        for attempt in range(retry_cfg.max_attempts):
            try:
                return await connector.execute(req)
            except Exception as exc:
                if not self._is_transient_error(exc):
                    raise
                is_last = attempt + 1 >= retry_cfg.max_attempts
                if is_last or not self._consume_daily_retry_quota(
                    route_key, retry_cfg.max_retries_per_day_per_route
                ):
                    raise
                delay_ms = min(
                    retry_cfg.max_delay_ms,
                    retry_cfg.base_delay_ms * (2**attempt),
                )
                if delay_ms > 0:
                    await asyncio.sleep(delay_ms / 1000.0)
        raise RuntimeError("Unreachable retry state")

    async def pay(
        self,
        agent_id: str,
        *,
        rail: str,
        amount: Decimal | int | str,
        currency: str,
        recipient: str,
        domain: str,
        idempotency_key: str,
        category: str = "",
        description: str | None = None,
        params: dict[str, Any] | None = None,
        task_id: str | None = None,
        context_id: str | None = None,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
        tool_name: str = "",
        merchant_class: str = "",
        environment: str = "",
        agent_group: str = "",
        final_sale: bool = False,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        """Authorize via PolicyEngine/AP2 and settle through any registered PaymentConnector."""
        connector, norm_rail, norm_currency = self._require_connector(rail, currency)
        if dry_run:
            return await asyncio.to_thread(
                self._simulate_dry_run,
                agent_id,
                norm_rail=norm_rail,
                amount=amount,
                norm_currency=norm_currency,
                recipient=recipient,
                domain=domain,
                category=category,
                trust_attestation=trust_attestation,
                tool_name=tool_name,
                merchant_class=merchant_class,
                environment=environment,
                agent_group=agent_group,
                final_sale=final_sale,
            )
        mode = str((params or {}).get("mode") or "").strip().lower()
        async with self._flight_locks.hold(f"{agent_id}:{idempotency_key}"):
            ctx, cached, payload_hash = await asyncio.to_thread(
                self._prepare_payment,
                agent_id,
                norm_rail=norm_rail,
                mode=mode,
                amount=amount,
                norm_currency=norm_currency,
                recipient=recipient,
                domain=domain,
                category=category,
                idempotency_key=idempotency_key,
                task_id=task_id,
                context_id=context_id,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                trust_attestation=trust_attestation,
                approval_id=approval_id,
                ap2_mandate_jwt=ap2_mandate_jwt,
                tool_name=tool_name,
                merchant_class=merchant_class,
                environment=environment,
                agent_group=agent_group,
                final_sale=final_sale,
            )
            if cached is not None:
                return cached
            assert ctx is not None
            protocol = f"rail:{norm_rail}:{mode}" if mode else f"rail:{norm_rail}"
            ledger_hash = compute_ledger_payload_hash(
                agent_id=agent_id,
                amount_micros=ctx.amount_micros,
                currency=norm_currency,
                payee=ctx.recipient,
                protocol=protocol,
                policy_hash=ctx.policy_hash,
            )
            req = PaymentRequest(
                rail=norm_rail,
                agent_id=agent_id,
                amount_micros=ctx.amount_micros,
                currency=norm_currency,
                recipient=ctx.recipient,
                domain=domain,
                idempotency_key=f"perkfold:{agent_id}:rail:{norm_rail}:{idempotency_key}",
                category=category,
                description=description,
                reservation_id=ctx.reservation_id,
                params=dict(params or {}),
            )
            policy = await asyncio.to_thread(self._budget.get_policy, agent_id)
            try:
                result = await self._execute_with_retry(
                    connector,
                    req,
                    policy=policy,
                    norm_rail=norm_rail,
                    domain=domain,
                )
            except Exception:
                if ctx.release_on_error:
                    await asyncio.to_thread(self._ledger.release, ctx.reservation_id)
                if ctx.approval_id is not None:
                    await asyncio.to_thread(
                        self._store.release_approval_settlement_claim, ctx.approval_id
                    )
                raise

            return await asyncio.to_thread(
                self._settle_and_record,
                agent_id,
                ctx,
                result,
                norm_rail=norm_rail,
                idempotency_key=idempotency_key,
                payload_hash=payload_hash,
                ledger_payload_hash=ledger_hash,
            )

    @staticmethod
    def _as_dict(value: Any) -> dict[str, Any]:
        return value if isinstance(value, dict) else {}

    def _reconcile_payment_intent_succeeded(
        self, event_type: str, obj: dict[str, Any]
    ) -> dict[str, Any]:
        metadata = self._as_dict(obj.get("metadata"))
        reservation_id = metadata.get("perkfold_reservation_id")
        if not isinstance(reservation_id, str) or not reservation_id:
            return {"received": True, "reconciled": False, "event_type": event_type}

        currency = str(obj.get("currency", "usd")).upper()
        raw_amount = obj.get("amount_received") or obj.get("amount") or 0
        actual_micros = stripe_minor_to_micros(int(raw_amount), currency)
        merchant = metadata.get("perkfold_merchant")
        mandate_id = metadata.get("perkfold_mandate_id")
        _, receipt_hash = self._settle_idempotent(
            reservation_id,
            protocol="rail:stripe",
            merchant=str(merchant) if merchant else None,
            mandate_id=str(mandate_id) if mandate_id else None,
            mandate_hash=None,
            receipt_url=None,
            actual_amount_micros=actual_micros,
            metadata={"stripe_payment_intent_id": obj.get("id"), "stripe_event": event_type},
        )
        return {
            "received": True,
            "reconciled": True,
            "event_type": event_type,
            "action": "settled",
            "reservation_id": reservation_id,
            "settled_micros": actual_micros,
            "receipt_hash": receipt_hash,
        }

    def _reconcile_payment_intent_release(
        self, event_type: str, obj: dict[str, Any]
    ) -> dict[str, Any]:
        metadata = self._as_dict(obj.get("metadata"))
        reservation_id = metadata.get("perkfold_reservation_id")
        if not isinstance(reservation_id, str) or not reservation_id:
            return {"received": True, "reconciled": False, "event_type": event_type}

        with contextlib.suppress(InvalidReservationStateError):
            self._ledger.release(reservation_id)
        return {
            "received": True,
            "reconciled": True,
            "event_type": event_type,
            "action": "released",
            "reservation_id": reservation_id,
        }

    def _reconcile_issuing_transaction(
        self, event_type: str, obj: dict[str, Any]
    ) -> dict[str, Any]:
        card_obj = self._as_dict(obj.get("card"))
        card_meta = self._as_dict(card_obj.get("metadata"))
        obj_meta = self._as_dict(obj.get("metadata"))
        reservation_id = card_meta.get("perkfold_reservation_id") or obj_meta.get(
            "perkfold_reservation_id"
        )
        if not isinstance(reservation_id, str) or not reservation_id:
            return {"received": True, "reconciled": False, "event_type": event_type}

        currency = str(obj.get("currency", "usd")).upper()
        actual_micros = stripe_minor_to_micros(abs(int(obj.get("amount", 0))), currency)
        merchant_data = self._as_dict(obj.get("merchant_data"))
        merchant_name = merchant_data.get("name") or card_meta.get("perkfold_merchant")
        mandate_id = card_meta.get("perkfold_mandate_id") or obj_meta.get("perkfold_mandate_id")
        _, receipt_hash = self._settle_idempotent(
            reservation_id,
            protocol="rail:stripe",
            merchant=str(merchant_name) if merchant_name else None,
            mandate_id=str(mandate_id) if mandate_id else None,
            mandate_hash=None,
            receipt_url=None,
            actual_amount_micros=actual_micros,
            metadata={"stripe_issuing_transaction_id": obj.get("id"), "stripe_event": event_type},
        )
        return {
            "received": True,
            "reconciled": True,
            "event_type": event_type,
            "action": "settled",
            "reservation_id": reservation_id,
            "settled_micros": actual_micros,
            "receipt_hash": receipt_hash,
        }

    def _reconcile_charge_refunded(
        self, event_type: str, obj: dict[str, Any]
    ) -> dict[str, Any]:
        metadata = self._as_dict(obj.get("metadata"))
        reservation_id = metadata.get("perkfold_reservation_id")
        if not isinstance(reservation_id, str) or not reservation_id:
            return {"received": True, "reconciled": False, "event_type": event_type}

        raw_refunded = obj.get("amount_refunded") or 0
        currency = str(obj.get("currency", "usd")).upper()
        refund_micros = stripe_minor_to_micros(int(raw_refunded), currency)
        refund_fn = getattr(self._ledger, "refund_reservation", None)
        if not callable(refund_fn) or refund_micros <= 0:
            return {"received": True, "reconciled": False, "event_type": event_type}

        charge_id = str(obj.get("id") or reservation_id)
        credited = int(
            refund_fn(
                reservation_id,
                amount_micros=refund_micros,
                idempotency_key=f"stripe:refund:{charge_id}:{raw_refunded}",
                protocol="rail:stripe:refund",
                metadata={"stripe_charge_id": charge_id, "stripe_event": event_type},
            )
        )
        return {
            "received": True,
            "reconciled": True,
            "event_type": event_type,
            "action": "refunded",
            "reservation_id": reservation_id,
            "refunded_micros": credited,
        }

    def _reconcile_charge_dispute(
        self, event_type: str, obj: dict[str, Any]
    ) -> dict[str, Any]:
        metadata = self._as_dict(obj.get("metadata"))
        reservation_id = metadata.get("perkfold_reservation_id")
        if not isinstance(reservation_id, str) or not reservation_id:
            return {"received": True, "reconciled": False, "event_type": event_type}

        status = str(obj.get("status", "")).strip().lower()
        if event_type == "charge.dispute.closed" and status == "won":
            return {
                "received": True,
                "reconciled": True,
                "event_type": event_type,
                "action": "dispute_won",
                "reservation_id": reservation_id,
            }

        raw_amount = obj.get("amount") or 0
        currency = str(obj.get("currency", "usd")).upper()
        dispute_micros = stripe_minor_to_micros(int(raw_amount), currency)
        refund_fn = getattr(self._ledger, "refund_reservation", None)
        if not callable(refund_fn) or dispute_micros <= 0:
            return {"received": True, "reconciled": False, "event_type": event_type}

        dispute_id = str(obj.get("id") or reservation_id)
        credited = int(
            refund_fn(
                reservation_id,
                amount_micros=dispute_micros,
                idempotency_key=f"stripe:dispute:{dispute_id}:{event_type}",
                protocol="rail:stripe:dispute",
                metadata={
                    "stripe_dispute_id": dispute_id,
                    "stripe_event": event_type,
                    "dispute_status": status,
                },
            )
        )
        return {
            "received": True,
            "reconciled": True,
            "event_type": event_type,
            "action": "dispute_recorded",
            "reservation_id": reservation_id,
            "dispute_micros": credited,
        }

    def reconcile_stripe_webhook(self, event: dict[str, Any]) -> dict[str, Any]:
        """Reconcile verified Stripe webhook events against held ledger reservations."""
        event_type = str(event.get("type", ""))
        data = event.get("data")
        obj = data.get("object") if isinstance(data, dict) else None
        if not isinstance(obj, dict):
            return {"received": True, "reconciled": False, "event_type": event_type}

        if event_type == "payment_intent.succeeded":
            return self._reconcile_payment_intent_succeeded(event_type, obj)
        if event_type in {"payment_intent.canceled", "payment_intent.payment_failed"}:
            return self._reconcile_payment_intent_release(event_type, obj)
        if event_type == "issuing_transaction.created":
            return self._reconcile_issuing_transaction(event_type, obj)
        if event_type == "charge.refunded":
            return self._reconcile_charge_refunded(event_type, obj)
        if event_type in {"charge.dispute.created", "charge.dispute.closed"}:
            return self._reconcile_charge_dispute(event_type, obj)
        return {"received": True, "reconciled": False, "event_type": event_type}
