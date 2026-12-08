"""Universal pluggable payment use case enforcing PolicyEngine, TTL, and idempotency."""

from __future__ import annotations

import asyncio
import contextlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ap2 import MandateType, verify_mandate
from core_auth import MLDSAKeyPair, RevocationStore
from core_ledger import InvalidReservationStateError, to_micros

from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyMismatchError,
    IdempotencyRecord,
    PolicyDecision,
    SpendPolicy,
    compute_payload_hash,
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
        if record.status != PolicyDecision.APPROVED.value:
            raise PermissionError(f"Approval status is {record.status!r}")
        return record

    def _authorize_with_mandate(
        self,
        policy: SpendPolicy,
        *,
        norm_rail: str,
        amount_micros: int,
        currency: str,
        recipient: str,
        idempotency_key: str,
        task_id: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> _UniversalReservationContext:
        resolved_approval: ApprovalRecord | None = None
        mandate_token = ap2_mandate_jwt
        if approval_id is not None:
            resolved_approval = self._resolve_approved_record(policy.agent_id, approval_id)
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
        if mandate.currency.upper() != currency:
            raise PermissionError(
                f"Currency mismatch: mandate allows {mandate.currency}, got {currency}"
            )
        if amount_micros > mandate.max_amount_micros:
            raise PermissionError("Requested amount exceeds approved AP2 mandate max_amount")

        mandate_hash = mandate.mandate_hash()
        if resolved_approval is not None and resolved_approval.reservation_id is not None:
            return _UniversalReservationContext(
                reservation_id=resolved_approval.reservation_id,
                amount_micros=amount_micros,
                currency=currency,
                recipient=recipient,
                mandate_id=mandate.mandate_id,
                mandate_hash=mandate_hash,
                release_on_error=False,
            )

        now_dt = datetime.now(UTC)
        res = self._ledger.reserve(
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=currency,
            idempotency_key=f"{policy.agent_id}:rail:{norm_rail}:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            task_id=task_id,
            merchant=recipient,
            mandate_hash=mandate_hash,
            expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
            now=now_dt,
        )
        return _UniversalReservationContext(
            reservation_id=res.id,
            amount_micros=amount_micros,
            currency=currency,
            recipient=recipient,
            mandate_id=mandate.mandate_id,
            mandate_hash=mandate_hash,
            release_on_error=True,
        )

    def _authorize_direct(
        self,
        policy: SpendPolicy,
        *,
        norm_rail: str,
        amount_micros: int,
        currency: str,
        recipient: str,
        domain: str,
        category: str,
        idempotency_key: str,
        task_id: str | None,
        trust_attestation: str | None,
    ) -> _UniversalReservationContext:
        now_dt = datetime.now(UTC)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=currency,
            domain=domain,
            category=category,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
            now=now_dt,
        )
        if check.decision != PolicyDecision.APPROVED:
            raise PermissionError(
                f"Payment blocked ({check.decision.value}): {check.reason}"
            )
        res = self._ledger.reserve(
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=currency,
            idempotency_key=f"{policy.agent_id}:rail:{norm_rail}:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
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
        trust_attestation: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> tuple[_UniversalReservationContext | None, dict[str, Any] | None, str]:
        clean_recipient = recipient.strip()
        if not clean_recipient:
            raise ValueError("Payment recipient must be non-empty")
        self._store.expire_stale_approvals()
        amount_micros = to_micros(amount)
        if amount_micros <= 0:
            raise ValueError("Payment amount must be positive")

        protocol = f"rail:{norm_rail}:{mode}" if mode else f"rail:{norm_rail}"
        payload_hash = compute_payload_hash(
            merchant=clean_recipient,
            domain=domain,
            amount_micros=amount_micros,
            currency=norm_currency,
            protocol=protocol,
        )
        scoped_key = f"rail:{norm_rail}:{idempotency_key}"
        existing = self._store.get_idempotency_record(agent_id, scoped_key)
        if existing is not None:
            if existing.payload_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return None, existing.response, payload_hash

        policy = self._budget.get_policy(agent_id)
        if policy.kill_switch:
            raise PermissionError("Kill switch is active")
        if approval_id is not None or ap2_mandate_jwt is not None:
            ctx = self._authorize_with_mandate(
                policy,
                norm_rail=norm_rail,
                amount_micros=amount_micros,
                currency=norm_currency,
                recipient=clean_recipient,
                idempotency_key=idempotency_key,
                task_id=task_id,
                approval_id=approval_id,
                ap2_mandate_jwt=ap2_mandate_jwt,
            )
        else:
            ctx = self._authorize_direct(
                policy,
                norm_rail=norm_rail,
                amount_micros=amount_micros,
                currency=norm_currency,
                recipient=clean_recipient,
                domain=domain,
                category=category,
                idempotency_key=idempotency_key,
                task_id=task_id,
                trust_attestation=trust_attestation,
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
    ) -> tuple[str | None, str | None]:
        try:
            _, tx, receipt = self._ledger.settle(
                reservation_id,
                protocol=protocol,
                merchant=merchant,
                mandate_id=mandate_id,
                mandate_hash=mandate_hash,
                receipt_url=receipt_url,
                actual_amount_micros=actual_amount_micros,
                metadata=metadata,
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
        scoped_key: str,
        payload_hash: str,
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
            )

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
                idempotency_key=scoped_key,
                protocol=protocol,
                payload_hash=payload_hash,
                response=response,
                created_at=datetime.now(UTC),
            )
        )
        return response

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
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        """Authorize via PolicyEngine/AP2 and settle through any registered PaymentConnector."""
        connector, norm_rail, norm_currency = self._require_connector(rail, currency)
        mode = str((params or {}).get("mode") or "").strip().lower()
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
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )
        if cached is not None:
            return cached
        assert ctx is not None
        scoped_key = f"rail:{norm_rail}:{idempotency_key}"
        req = PaymentRequest(
            rail=norm_rail,
            agent_id=agent_id,
            amount_micros=ctx.amount_micros,
            currency=norm_currency,
            recipient=ctx.recipient,
            domain=domain,
            idempotency_key=f"perkfold:{agent_id}:{scoped_key}",
            category=category,
            description=description,
            reservation_id=ctx.reservation_id,
            params=dict(params or {}),
        )
        try:
            result = await connector.execute(req)
        except Exception:
            if ctx.release_on_error:
                await asyncio.to_thread(self._ledger.release, ctx.reservation_id)
            raise

        return await asyncio.to_thread(
            self._settle_and_record,
            agent_id,
            ctx,
            result,
            norm_rail=norm_rail,
            scoped_key=scoped_key,
            payload_hash=payload_hash,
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
        return {"received": True, "reconciled": False, "event_type": event_type}
