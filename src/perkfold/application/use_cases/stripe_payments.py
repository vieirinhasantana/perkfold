"""Outbound Stripe PaymentIntents, Issuing virtual cards, and webhook reconciliation."""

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
    PerkfoldRepository,
    StripePaymentGateway,
)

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


def _micros_per_minor_unit(currency: str) -> int:
    code = currency.upper()
    if code in ZERO_DECIMAL_CURRENCIES:
        return 1_000_000
    if code in THREE_DECIMAL_CURRENCIES:
        return 1_000
    return 10_000


def micros_to_stripe_minor(amount_micros: int, currency: str) -> int:
    """Convert internal 1e-6 micros into Stripe integer minor units without silent rounding."""
    if amount_micros <= 0:
        raise ValueError("Stripe payment amount must be positive")
    divisor = _micros_per_minor_unit(currency)
    if amount_micros % divisor != 0:
        raise ValueError(
            f"Amount {amount_micros} micros cannot be represented exactly "
            f"in {currency.upper()} minor units"
        )
    return amount_micros // divisor


def stripe_minor_to_micros(amount_minor: int, currency: str) -> int:
    """Convert Stripe integer minor units into internal 1e-6 micros."""
    if amount_minor <= 0:
        raise ValueError("Stripe minor amount must be positive")
    return amount_minor * _micros_per_minor_unit(currency)


@dataclass(slots=True)
class _StripeReservationContext:
    reservation_id: str
    amount_micros: int
    amount_minor: int
    currency: str
    mandate_id: str | None
    mandate_hash: str | None
    release_on_error: bool


class StripePaymentUseCase:
    """Enforces PolicyEngine + atomic ledger reservation around Stripe API calls."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        budget: BudgetUseCases,
        signing_key: MLDSAKeyPair,
        gateway: StripePaymentGateway | None = None,
        revocation_store: RevocationStore | None = None,
        default_cardholder_id: str | None = None,
    ) -> None:
        self._ledger = ledger
        self._store = store
        self._budget = budget
        self._signing_key = signing_key
        self._gateway = gateway
        self._revocation_store = revocation_store
        self._default_cardholder_id = default_cardholder_id

    def _require_gateway(self) -> StripePaymentGateway:
        if self._gateway is None:
            raise RuntimeError("StripePaymentGateway is not configured")
        return self._gateway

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
        amount_micros: int,
        currency: str,
        merchant: str,
        idempotency_key: str,
        idem_prefix: str,
        task_id: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> _StripeReservationContext:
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
        norm_currency = currency.upper()
        if mandate.currency.upper() != norm_currency:
            raise PermissionError(
                f"Currency mismatch: mandate allows {mandate.currency}, got {norm_currency}"
            )
        if amount_micros > mandate.max_amount_micros:
            raise PermissionError("Requested amount exceeds approved AP2 mandate max_amount")

        amount_minor = micros_to_stripe_minor(amount_micros, norm_currency)
        mandate_hash = mandate.mandate_hash()
        if resolved_approval is not None and resolved_approval.reservation_id is not None:
            return _StripeReservationContext(
                reservation_id=resolved_approval.reservation_id,
                amount_micros=amount_micros,
                amount_minor=amount_minor,
                currency=norm_currency,
                mandate_id=mandate.mandate_id,
                mandate_hash=mandate_hash,
                release_on_error=False,
            )

        now_dt = datetime.now(UTC)
        res = self._ledger.reserve(
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=norm_currency,
            idempotency_key=f"{policy.agent_id}:{idem_prefix}:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            task_id=task_id,
            merchant=merchant,
            mandate_hash=mandate_hash,
            expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
            now=now_dt,
        )
        return _StripeReservationContext(
            reservation_id=res.id,
            amount_micros=amount_micros,
            amount_minor=amount_minor,
            currency=norm_currency,
            mandate_id=mandate.mandate_id,
            mandate_hash=mandate_hash,
            release_on_error=True,
        )

    def _authorize_direct(
        self,
        policy: SpendPolicy,
        *,
        amount_micros: int,
        currency: str,
        merchant: str,
        domain: str,
        category: str,
        idempotency_key: str,
        idem_prefix: str,
        task_id: str | None,
        trust_attestation: str | None,
    ) -> _StripeReservationContext:
        norm_currency = currency.upper()
        amount_minor = micros_to_stripe_minor(amount_micros, norm_currency)
        now_dt = datetime.now(UTC)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=norm_currency,
            domain=domain,
            category=category,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
            now=now_dt,
        )
        if check.decision != PolicyDecision.APPROVED:
            raise PermissionError(
                f"Stripe payment blocked ({check.decision.value}): {check.reason}"
            )
        res = self._ledger.reserve(
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=norm_currency,
            idempotency_key=f"{policy.agent_id}:{idem_prefix}:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            task_id=task_id,
            merchant=merchant,
            expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
            now=now_dt,
        )
        return _StripeReservationContext(
            reservation_id=res.id,
            amount_micros=amount_micros,
            amount_minor=amount_minor,
            currency=norm_currency,
            mandate_id=None,
            mandate_hash=None,
            release_on_error=True,
        )

    def _prepare_stripe_call(
        self,
        agent_id: str,
        *,
        amount: Decimal | int | str,
        currency: str,
        merchant: str,
        domain: str,
        category: str,
        idempotency_key: str,
        idem_prefix: str,
        protocol: str,
        task_id: str | None,
        trust_attestation: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> tuple[_StripeReservationContext | None, dict[str, Any] | None, str]:
        self._store.expire_stale_approvals()
        amount_micros = to_micros(amount)
        payload_hash = compute_payload_hash(
            merchant=merchant,
            domain=domain,
            amount_micros=amount_micros,
            currency=currency,
            protocol=protocol,
        )
        scoped_key = f"{idem_prefix}:{idempotency_key}"
        existing = self._store.get_idempotency_record(agent_id, scoped_key)
        if existing is not None:
            if existing.payload_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return None, existing.response, payload_hash
        ctx = self._authorize_and_reserve(
            agent_id,
            amount=amount_micros,
            currency=currency,
            merchant=merchant,
            domain=domain,
            category=category,
            idempotency_key=idempotency_key,
            idem_prefix=idem_prefix,
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )
        return ctx, None, payload_hash

    def _save_idempotency(
        self,
        *,
        agent_id: str,
        scoped_key: str,
        protocol: str,
        payload_hash: str,
        response: dict[str, Any],
    ) -> None:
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

    def _authorize_and_reserve(
        self,
        agent_id: str,
        *,
        amount: Decimal | int | str,
        currency: str,
        merchant: str,
        domain: str,
        category: str,
        idempotency_key: str,
        idem_prefix: str,
        task_id: str | None,
        trust_attestation: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> _StripeReservationContext:
        policy = self._budget.get_policy(agent_id)
        if policy.kill_switch:
            raise PermissionError("Kill switch is active")
        amount_micros = amount if isinstance(amount, int) else to_micros(amount)
        if approval_id is not None or ap2_mandate_jwt is not None:
            return self._authorize_with_mandate(
                policy,
                amount_micros=amount_micros,
                currency=currency,
                merchant=merchant,
                idempotency_key=idempotency_key,
                idem_prefix=idem_prefix,
                task_id=task_id,
                approval_id=approval_id,
                ap2_mandate_jwt=ap2_mandate_jwt,
            )
        return self._authorize_direct(
            policy,
            amount_micros=amount_micros,
            currency=currency,
            merchant=merchant,
            domain=domain,
            category=category,
            idempotency_key=idempotency_key,
            idem_prefix=idem_prefix,
            task_id=task_id,
            trust_attestation=trust_attestation,
        )

    @staticmethod
    def _build_stripe_metadata(
        agent_id: str,
        ctx: _StripeReservationContext,
        *,
        merchant: str,
        idempotency_key: str,
        task_id: str | None,
    ) -> dict[str, str]:
        metadata = {
            "perkfold_agent_id": agent_id,
            "perkfold_reservation_id": ctx.reservation_id,
            "perkfold_merchant": merchant,
            "perkfold_idempotency_key": idempotency_key,
        }
        if task_id:
            metadata["perkfold_task_id"] = task_id
        if ctx.mandate_id:
            metadata["perkfold_mandate_id"] = ctx.mandate_id
        return metadata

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
    ) -> str | None:
        try:
            _, _, receipt = self._ledger.settle(
                reservation_id,
                protocol=protocol,
                merchant=merchant,
                mandate_id=mandate_id,
                mandate_hash=mandate_hash,
                receipt_url=receipt_url,
                actual_amount_micros=actual_amount_micros,
                metadata=metadata,
            )
            return receipt.receipt_hash
        except InvalidReservationStateError as exc:
            if "settled" in str(exc).lower():
                return None
            raise

    async def pay_stripe(
        self,
        agent_id: str,
        *,
        amount: Decimal | int | str,
        currency: str,
        merchant: str,
        domain: str = "api.stripe.com",
        idempotency_key: str,
        payment_method: str | None = None,
        customer: str | None = None,
        confirm: bool = True,
        description: str | None = None,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        """Authorize spend via PolicyEngine/AP2, charge Stripe PaymentIntent, and reconcile."""
        gateway = self._require_gateway()
        ctx, cached, payload_hash = await asyncio.to_thread(
            self._prepare_stripe_call,
            agent_id,
            amount=amount,
            currency=currency,
            merchant=merchant,
            domain=domain,
            category=category,
            idempotency_key=idempotency_key,
            idem_prefix="stripe:pi",
            protocol="stripe_payment_intent",
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )
        if cached is not None:
            return cached
        assert ctx is not None
        metadata = self._build_stripe_metadata(
            agent_id,
            ctx,
            merchant=merchant,
            idempotency_key=idempotency_key,
            task_id=task_id,
        )
        try:
            result = await gateway.create_payment_intent(
                amount_minor=ctx.amount_minor,
                currency=ctx.currency,
                idempotency_key=f"perkfold:{agent_id}:pi:{idempotency_key}",
                payment_method=payment_method,
                customer=customer,
                confirm=confirm,
                description=description,
                metadata=metadata,
            )
        except Exception:
            if ctx.release_on_error:
                await asyncio.to_thread(self._ledger.release, ctx.reservation_id)
            raise

        settled = False
        receipt_hash: str | None = None
        client_secret = result.client_secret
        if result.status in {"succeeded", "requires_capture"}:
            receipt_hash = await asyncio.to_thread(
                self._settle_idempotent,
                ctx.reservation_id,
                protocol="stripe_payment_intent",
                merchant=merchant,
                mandate_id=ctx.mandate_id,
                mandate_hash=ctx.mandate_hash,
                receipt_url=result.receipt_url,
                actual_amount_micros=ctx.amount_micros,
                metadata={
                    "stripe_payment_intent_id": result.payment_intent_id,
                    "stripe_status": result.status,
                    "latest_charge_id": result.latest_charge_id,
                    "livemode": result.livemode,
                },
            )
            settled = True
            client_secret = None
        elif result.status == "canceled" and ctx.release_on_error:
            await asyncio.to_thread(self._ledger.release, ctx.reservation_id)

        response = {
            "agent_id": agent_id,
            "payment_intent_id": result.payment_intent_id,
            "status": result.status,
            "settled": settled,
            "amount_micros": ctx.amount_micros,
            "amount_minor": result.amount_minor,
            "currency": result.currency,
            "reservation_id": ctx.reservation_id,
            "receipt_url": result.receipt_url,
            "receipt_hash": receipt_hash,
            "client_secret": client_secret,
            "livemode": result.livemode,
        }
        await asyncio.to_thread(
            self._save_idempotency,
            agent_id=agent_id,
            scoped_key=f"stripe:pi:{idempotency_key}",
            protocol="stripe_payment_intent",
            payload_hash=payload_hash,
            response=response,
        )
        return response

    async def issue_stripe_virtual_card(
        self,
        agent_id: str,
        *,
        amount: Decimal | int | str,
        currency: str,
        merchant: str,
        domain: str = "issuing.stripe.com",
        idempotency_key: str,
        cardholder_id: str | None = None,
        spending_limit_interval: str = "all_time",
        allowed_categories: list[str] | None = None,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        """Authorize spend and issue a capped Stripe Issuing virtual card."""
        gateway = self._require_gateway()
        resolved_cardholder = (cardholder_id or self._default_cardholder_id or "").strip()
        if not resolved_cardholder:
            raise ValueError(
                "cardholder_id is required (or configure PERKFOLD_STRIPE_CARDHOLDER_ID)"
            )

        ctx, cached, payload_hash = await asyncio.to_thread(
            self._prepare_stripe_call,
            agent_id,
            amount=amount,
            currency=currency,
            merchant=merchant,
            domain=domain,
            category=category,
            idempotency_key=idempotency_key,
            idem_prefix="stripe:card",
            protocol="stripe_issuing",
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )
        if cached is not None:
            return cached
        assert ctx is not None
        metadata = self._build_stripe_metadata(
            agent_id,
            ctx,
            merchant=merchant,
            idempotency_key=idempotency_key,
            task_id=task_id,
        )
        metadata["perkfold_single_use"] = "true"
        try:
            card = await gateway.create_virtual_card(
                cardholder_id=resolved_cardholder,
                amount_minor=ctx.amount_minor,
                currency=ctx.currency,
                idempotency_key=f"perkfold:{agent_id}:card:{idempotency_key}",
                spending_limit_interval=spending_limit_interval,
                allowed_categories=allowed_categories,
                metadata=metadata,
            )
        except Exception:
            if ctx.release_on_error:
                await asyncio.to_thread(self._ledger.release, ctx.reservation_id)
            raise

        response = {
            "agent_id": agent_id,
            "card_id": card.card_id,
            "status": card.status,
            "brand": card.brand,
            "last4": card.last4,
            "exp_month": card.exp_month,
            "exp_year": card.exp_year,
            "spending_limit_micros": ctx.amount_micros,
            "spending_limit_minor": card.spending_limit_minor,
            "spending_limit_interval": card.spending_limit_interval,
            "currency": card.currency,
            "reservation_id": ctx.reservation_id,
            "livemode": card.livemode,
        }
        await asyncio.to_thread(
            self._save_idempotency,
            agent_id=agent_id,
            scoped_key=f"stripe:card:{idempotency_key}",
            protocol="stripe_issuing",
            payload_hash=payload_hash,
            response=response,
        )
        return response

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
        receipt_hash = self._settle_idempotent(
            reservation_id,
            protocol="stripe_payment_intent",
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
        receipt_hash = self._settle_idempotent(
            reservation_id,
            protocol="stripe_issuing",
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

    def reconcile_webhook_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Reconcile verified Stripe webhook events against ledger reservations."""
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
