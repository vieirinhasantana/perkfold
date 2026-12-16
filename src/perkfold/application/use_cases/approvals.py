"""Approval workflow, AP2 mandate issuance, and scoped ACP credential use cases."""

from __future__ import annotations

import contextlib
import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ap2 import AP2MandatePayload, MandateType, sign_mandate, verify_mandate
from core_auth import MLDSAKeyPair, RevocationStore, sign_jwt
from core_ledger import InsufficientBudgetError, to_micros

from perkfold.application.idempotency_locks import (
    KeyedThreadLock,
    approve_reservation_atomic,
    reserve_with_payload_hash,
    settle_with_payload_hash,
)
from perkfold.application.use_cases.budget import BudgetUseCases, expire_stale_holds
from perkfold.domain.entities import (
    ApprovalRecord,
    HoldExpiredInsufficientBudgetError,
    IdempotencyMismatchError,
    IdempotencyRecord,
    PolicyChangedReapprovalRequiredError,
    PolicyDecision,
    compute_ledger_payload_hash,
    compute_payload_hash,
    compute_policy_hash,
)
from perkfold.domain.policy_engine import PolicyEngine
from perkfold.domain.ports import LedgerPort, PerkfoldRepository


class ApprovalUseCases:
    """Orchestrates deterministic approvals, human escalations, AP2 mandates, and credentials."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        budget: BudgetUseCases,
        signing_key: MLDSAKeyPair,
        revocation_store: RevocationStore | None = None,
        issuer: str = "perkfold-oss",
    ) -> None:
        self._ledger = ledger
        self._store = store
        self._budget = budget
        self._signing_key = signing_key
        self._revocation_store = revocation_store
        self._issuer = issuer
        self._flight_locks = KeyedThreadLock()

    def _sign_and_store_mandate(self, payload: AP2MandatePayload) -> tuple[str, str, str]:
        signed = sign_mandate(payload, self._signing_key, issuer=self._issuer)
        self._store.save_mandate(
            mandate_id=payload.mandate_id,
            agent_id=payload.agent_id,
            mandate_type=payload.mandate_type.value,
            mandate_hash=signed.hash,
            max_amount=payload.max_amount_micros,
            expires_at=payload.expires_at,
            signed_jwt=signed.jwt,
        )
        return payload.mandate_id, signed.hash, signed.jwt

    def issue_intent_mandate(
        self,
        agent_id: str,
        *,
        max_amount: Decimal | int | str,
        currency: str,
        allowed_domains: list[str] | None = None,
        expires_in_seconds: int = 3600,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Issue and store a signed AP2 INTENT mandate for downstream Cart/Payment mandates."""
        if self._budget.get_policy(agent_id).kill_switch:
            raise PermissionError("Kill switch is active")
        now = datetime.now(UTC)
        payload = AP2MandatePayload(
            mandate_id=f"mnd_{uuid.uuid4().hex[:12]}",
            mandate_type=MandateType.INTENT,
            agent_id=agent_id,
            max_amount_micros=to_micros(max_amount),
            currency=currency.upper(),
            allowed_domains=list(allowed_domains or []),
            task_id=task_id,
            issued_at=now,
            expires_at=now + timedelta(seconds=max(60, expires_in_seconds)),
        )
        mandate_id, mandate_hash, jwt_token = self._sign_and_store_mandate(payload)
        return {
            "mandate_id": mandate_id,
            "mandate_type": MandateType.INTENT.value,
            "mandate_hash": mandate_hash,
            "ap2_mandate_jwt": jwt_token,
            "expires_at": payload.expires_at.isoformat(),
        }

    def issue_cart_mandate(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        amount: Decimal | int | str,
        currency: str,
        parent_intent_jwt: str,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Issue a signed AP2 CART mandate chained cryptographically to an INTENT mandate."""
        if self._budget.get_policy(agent_id).kill_switch:
            raise PermissionError("Kill switch is active")
        parent = verify_mandate(
            parent_intent_jwt,
            self._signing_key,
            expected_type=MandateType.INTENT,
            expected_agent_id=agent_id,
            revocation_store=self._revocation_store,
        )
        amount_micros = to_micros(amount)
        if amount_micros > parent.max_amount_micros:
            raise PermissionError("Cart amount exceeds parent Intent mandate cap")
        if currency.upper() != parent.currency.upper():
            raise PermissionError("Cart currency does not match parent Intent mandate")
        if parent.allowed_domains and domain.lower() not in {
            d.lower() for d in parent.allowed_domains
        }:
            raise PermissionError(f"Domain {domain!r} not allowed by parent Intent mandate")

        now = datetime.now(UTC)
        payload = AP2MandatePayload(
            mandate_id=f"mnd_{uuid.uuid4().hex[:12]}",
            mandate_type=MandateType.CART,
            agent_id=agent_id,
            max_amount_micros=amount_micros,
            currency=currency.upper(),
            merchant=merchant,
            allowed_domains=[domain],
            parent_mandate_hash=parent.mandate_hash(),
            task_id=task_id,
            issued_at=now,
            expires_at=min(parent.expires_at, now + timedelta(minutes=30)),
        )
        mandate_id, mandate_hash, jwt_token = self._sign_and_store_mandate(payload)
        return {
            "mandate_id": mandate_id,
            "mandate_type": MandateType.CART.value,
            "mandate_hash": mandate_hash,
            "parent_mandate_hash": payload.parent_mandate_hash,
            "ap2_mandate_jwt": jwt_token,
            "expires_at": payload.expires_at.isoformat(),
        }

    def _issue_ap2_mandate(
        self,
        *,
        agent_id: str,
        merchant: str,
        domain: str,
        amount_micros: int,
        currency: str,
        task_id: str | None,
        parent_mandate_hash: str | None = None,
    ) -> tuple[str, str]:
        now = datetime.now(UTC)
        mandate_id = f"mnd_{uuid.uuid4().hex[:12]}"
        payload = AP2MandatePayload(
            mandate_id=mandate_id,
            mandate_type=MandateType.PAYMENT,
            agent_id=agent_id,
            max_amount_micros=amount_micros,
            currency=currency.upper(),
            merchant=merchant,
            allowed_domains=[domain],
            parent_mandate_hash=parent_mandate_hash,
            task_id=task_id,
            issued_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        _, _, jwt_token = self._sign_and_store_mandate(payload)
        return mandate_id, jwt_token

    def _save_denied_approval(
        self,
        *,
        approval_id: str,
        agent_id: str,
        merchant: str,
        domain: str,
        category: str,
        amount_micros: int,
        currency: str,
        idempotency_key: str,
        policy_hash: str,
        payload_hash: str,
        context_id: str | None,
        task_id: str | None,
        webhook_url: str | None,
        reason: str,
        now: datetime,
    ) -> ApprovalRecord:
        return self._store.save_approval(
            ApprovalRecord(
                id=approval_id,
                agent_id=agent_id,
                merchant=merchant,
                domain=domain,
                category=category,
                amount_micros=amount_micros,
                currency=currency.upper(),
                status=PolicyDecision.DENIED.value,
                idempotency_key=idempotency_key,
                policy_hash=policy_hash,
                payload_hash=payload_hash,
                context_id=context_id,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=reason,
                created_at=now,
                updated_at=now,
            )
        )

    @staticmethod
    def _match_existing_approval(
        existing: ApprovalRecord, *, payload_hash: str, idempotency_key: str
    ) -> ApprovalRecord:
        existing_hash = existing.payload_hash or compute_payload_hash(
            agent_id=existing.agent_id,
            merchant=existing.merchant,
            domain=existing.domain,
            amount_micros=existing.amount_micros,
            currency=existing.currency,
            protocol="approval",
            policy_hash=existing.policy_hash or "",
        )
        if existing_hash != payload_hash:
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                "already used with a different payload"
            )
        return existing

    def _validate_parent_mandate(
        self,
        parent_mandate_jwt: str,
        *,
        agent_id: str,
        domain: str,
        amount_micros: int,
        currency: str,
    ) -> str:
        parent = verify_mandate(
            parent_mandate_jwt,
            self._signing_key,
            expected_agent_id=agent_id,
            revocation_store=self._revocation_store,
        )
        if parent.mandate_type not in (MandateType.INTENT, MandateType.CART):
            raise PermissionError("Parent mandate must be INTENT or CART")
        if amount_micros > parent.max_amount_micros:
            raise PermissionError("Requested amount exceeds parent mandate cap")
        if currency.upper() != parent.currency.upper():
            raise PermissionError("Currency does not match parent mandate")
        if parent.allowed_domains and domain.lower() not in {
            d.lower() for d in parent.allowed_domains
        }:
            raise PermissionError(f"Domain {domain!r} not allowed by parent mandate")
        return parent.mandate_hash()

    def request_approval(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        amount: Decimal | int | str,
        currency: str,
        idempotency_key: str,
        category: str = "",
        task_id: str | None = None,
        context_id: str | None = None,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
        trust_attestation: str | None = None,
        webhook_url: str | None = None,
        parent_mandate_jwt: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        with self._flight_locks.hold(f"{agent_id}:{idempotency_key}"):
            return self._request_approval_locked(
                agent_id,
                merchant=merchant,
                domain=domain,
                amount=amount,
                currency=currency,
                idempotency_key=idempotency_key,
                category=category,
                task_id=task_id,
                context_id=context_id,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                trust_attestation=trust_attestation,
                webhook_url=webhook_url,
                parent_mandate_jwt=parent_mandate_jwt,
                now=now,
            )

    def _request_approval_locked(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        amount: Decimal | int | str,
        currency: str,
        idempotency_key: str,
        category: str = "",
        task_id: str | None = None,
        context_id: str | None = None,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
        trust_attestation: str | None = None,
        webhook_url: str | None = None,
        parent_mandate_jwt: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        now_dt = now or datetime.now(UTC)
        amount_micros = to_micros(amount)
        policy = self._budget.get_policy(agent_id)
        policy_hash = compute_policy_hash(policy)
        eff_ctx = context_id if context_id is not None else task_id
        payload_hash = compute_payload_hash(
            agent_id=agent_id,
            merchant=merchant,
            domain=domain,
            amount_micros=amount_micros,
            currency=currency,
            protocol="approval",
            policy_hash=policy_hash,
        )
        expire_stale_holds(self._store, self._ledger, now=now_dt)
        existing = self._store.get_approval_by_idempotency_key(
            idempotency_key, agent_id=agent_id
        )
        if existing is not None:
            return self._match_existing_approval(
                existing, payload_hash=payload_hash, idempotency_key=idempotency_key
            )

        approval_id = f"apr_{uuid.uuid4().hex[:12]}"
        parent_hash: str | None = None
        if parent_mandate_jwt is not None:
            try:
                parent_hash = self._validate_parent_mandate(
                    parent_mandate_jwt,
                    agent_id=agent_id,
                    domain=domain,
                    amount_micros=amount_micros,
                    currency=currency,
                )
            except Exception as exc:
                return self._save_denied_approval(
                    approval_id=approval_id,
                    agent_id=agent_id,
                    merchant=merchant,
                    domain=domain,
                    category=category,
                    amount_micros=amount_micros,
                    currency=currency,
                    idempotency_key=idempotency_key,
                    policy_hash=policy_hash,
                    payload_hash=payload_hash,
                    context_id=eff_ctx,
                    task_id=task_id,
                    webhook_url=webhook_url,
                    reason=str(exc),
                    now=now_dt,
                )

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

        if check.decision == PolicyDecision.DENIED:
            return self._save_denied_approval(
                approval_id=approval_id,
                agent_id=agent_id,
                merchant=merchant,
                domain=domain,
                category=category,
                amount_micros=amount_micros,
                currency=currency,
                idempotency_key=idempotency_key,
                policy_hash=policy_hash,
                payload_hash=payload_hash,
                context_id=eff_ctx,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=check.reason,
                now=now_dt,
            )

        expires_at = now_dt + timedelta(seconds=policy.reservation_ttl_seconds)
        ledger_hash = compute_ledger_payload_hash(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=currency,
            payee=merchant,
            protocol="approval",
            policy_hash=policy_hash,
        )
        try:
            reservation = reserve_with_payload_hash(
                self._ledger,
                agent_id=agent_id,
                amount_micros=amount_micros,
                currency=currency.upper(),
                idempotency_key=idempotency_key,
                daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
                protocol="approval",
                payload_hash=ledger_hash,
                policy_hash=policy_hash,
                payee=merchant,
                context_id=eff_ctx,
                duplicate_intent_window_seconds=policy.duplicate_intent_window_seconds,
                allow_repeat=allow_repeat,
                request_nonce=request_nonce,
                task_id=task_id,
                merchant=merchant,
                expires_at=expires_at,
                now=now_dt,
            )
        except InsufficientBudgetError as exc:
            return self._save_denied_approval(
                approval_id=approval_id,
                agent_id=agent_id,
                merchant=merchant,
                domain=domain,
                category=category,
                amount_micros=amount_micros,
                currency=currency,
                idempotency_key=idempotency_key,
                policy_hash=policy_hash,
                payload_hash=payload_hash,
                context_id=eff_ctx,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=str(exc),
                now=now_dt,
            )

        mandate_id: str | None = None
        mandate_jwt: str | None = None
        if check.decision == PolicyDecision.APPROVED:
            approve_reservation_atomic(
                self._ledger,
                reservation.id,
                agent_id=agent_id,
                amount_micros=amount_micros,
                currency=currency.upper(),
                payee=merchant,
                approval_id=approval_id,
                current_policy_hash=policy_hash,
                daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
                ttl_seconds=policy.reservation_ttl_seconds,
                late=False,
                task_id=task_id,
                now=now_dt,
            )
            mandate_id, mandate_jwt = self._issue_ap2_mandate(
                agent_id=agent_id,
                merchant=merchant,
                domain=domain,
                amount_micros=amount_micros,
                currency=currency.upper(),
                task_id=task_id,
                parent_mandate_hash=parent_hash,
            )

        return self._store.save_approval(
            ApprovalRecord(
                id=approval_id,
                agent_id=agent_id,
                merchant=merchant,
                domain=domain,
                category=category,
                amount_micros=amount_micros,
                currency=currency.upper(),
                status=check.decision.value,
                reservation_id=reservation.id,
                mandate_id=mandate_id,
                mandate_jwt=mandate_jwt,
                idempotency_key=idempotency_key,
                policy_hash=policy_hash,
                payload_hash=payload_hash,
                context_id=eff_ctx,
                expires_at=expires_at,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=check.reason,
                created_at=now_dt,
                updated_at=now_dt,
            )
        )

    def _invalidate_for_policy_change(
        self, record: ApprovalRecord, *, now_dt: datetime, detail: str
    ) -> None:
        if record.reservation_id is not None:
            with contextlib.suppress(Exception):
                self._ledger.release(record.reservation_id, now=now_dt)
        record.status = PolicyDecision.DENIED.value
        record.reason = f"POLICY_CHANGED_REAPPROVAL_REQUIRED: {detail}"
        record.updated_at = now_dt
        self._store.save_approval(record)
        raise PolicyChangedReapprovalRequiredError(record.reason)

    def _approve_or_rereserve(
        self,
        record: ApprovalRecord,
        *,
        policy: Any,
        current_policy_hash: str,
        late: bool,
        now_dt: datetime,
    ) -> str:
        if record.policy_hash and record.policy_hash != current_policy_hash:
            self._invalidate_for_policy_change(
                record, now_dt=now_dt, detail="Active policy changed before human approval"
            )
        try:
            return approve_reservation_atomic(
                self._ledger,
                record.reservation_id,
                agent_id=record.agent_id,
                amount_micros=record.amount_micros,
                currency=record.currency,
                payee=record.merchant,
                approval_id=record.id,
                current_policy_hash=current_policy_hash,
                daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
                ttl_seconds=policy.reservation_ttl_seconds,
                late=late,
                task_id=record.task_id,
                now=now_dt,
            )
        except PolicyChangedReapprovalRequiredError as exc:
            record.status = PolicyDecision.DENIED.value
            record.reason = str(exc)
            record.updated_at = now_dt
            self._store.save_approval(record)
            raise
        except HoldExpiredInsufficientBudgetError as exc:
            record.status = "expired"
            record.reason = str(exc)
            record.updated_at = now_dt
            self._store.save_approval(record)
            raise

    def _deny_approval(
        self,
        record: ApprovalRecord,
        *,
        kill_switch: bool,
        late: bool,
        reason: str | None,
        now_dt: datetime,
    ) -> ApprovalRecord:
        if late:
            expire_stale_holds(None, self._ledger, now=now_dt)
        elif record.reservation_id is not None:
            self._ledger.release(record.reservation_id, now=now_dt)
        record.status = PolicyDecision.DENIED.value
        record.reason = "Kill switch active" if kill_switch else (reason or "Denied by human")
        record.updated_at = now_dt
        return self._store.save_approval(record)

    def resolve_approval(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        prev_status = self._store.claim_approval_resolution(approval_id)
        if prev_status is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        record = self._store.get_approval(approval_id)
        assert record is not None

        now_dt = now or datetime.now(UTC)
        late = prev_status == "expired" or (
            record.expires_at is not None and record.expires_at <= now_dt
        )
        try:
            policy = self._budget.get_policy(record.agent_id)
            if not approved or policy.kill_switch:
                return self._deny_approval(
                    record,
                    kill_switch=policy.kill_switch,
                    late=late,
                    reason=reason,
                    now_dt=now_dt,
                )

            current_policy_hash = compute_policy_hash(policy)
            record.reservation_id = self._approve_or_rereserve(
                record,
                policy=policy,
                current_policy_hash=current_policy_hash,
                late=late,
                now_dt=now_dt,
            )
            record.expires_at = now_dt + timedelta(seconds=policy.reservation_ttl_seconds)

            mandate_id, mandate_jwt = self._issue_ap2_mandate(
                agent_id=record.agent_id,
                merchant=record.merchant,
                domain=record.domain,
                amount_micros=record.amount_micros,
                currency=record.currency,
                task_id=record.task_id,
            )
            record.status = PolicyDecision.APPROVED.value
            record.mandate_id = mandate_id
            record.mandate_jwt = mandate_jwt
            record.reason = (
                "Re-reserved after TTL and approved by human"
                if late
                else (reason or "Approved by human")
            )
            record.updated_at = now_dt
            return self._store.save_approval(record)
        except (HoldExpiredInsufficientBudgetError, PolicyChangedReapprovalRequiredError):
            raise
        except Exception:
            self._store.release_approval_resolution_claim(approval_id, prev_status)
            raise

    @staticmethod
    def _assert_approval_consumable(approval: ApprovalRecord, agent_id: str) -> None:
        if approval.agent_id != agent_id:
            raise PermissionError("Approval belongs to a different agent")
        if approval.status not in (PolicyDecision.APPROVED.value, "settled"):
            raise PermissionError(f"Approval status is {approval.status!r}")

    def _resolve_approved_mandate(
        self,
        agent_id: str,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> tuple[Any, ApprovalRecord]:
        if approval_id is not None:
            resolved_approval = self._store.get_approval(approval_id)
            if resolved_approval is None:
                raise KeyError(f"Approval {approval_id!r} not found")
            self._assert_approval_consumable(resolved_approval, agent_id)
            if ap2_mandate_jwt is not None and ap2_mandate_jwt != resolved_approval.mandate_jwt:
                raise PermissionError(
                    "Provided ap2_mandate_jwt does not match approved reservation"
                )
            if not resolved_approval.mandate_jwt:
                raise PermissionError("Approved reservation is missing payment mandate")
            mandate = self._verify_payment_mandate(agent_id, resolved_approval.mandate_jwt)
            return mandate, resolved_approval

        if not ap2_mandate_jwt:
            raise ValueError("Provide approval_id or ap2_mandate_jwt")
        mandate = self._verify_payment_mandate(agent_id, ap2_mandate_jwt)
        resolved_approval = self._store.get_approval_by_mandate_id(mandate.mandate_id)
        if resolved_approval is None:
            raise PermissionError("Payment mandate is not bound to an approved reservation")
        self._assert_approval_consumable(resolved_approval, agent_id)
        return mandate, resolved_approval

    def _verify_payment_mandate(self, agent_id: str, mandate_token: str) -> Any:
        mandate = verify_mandate(
            mandate_token,
            self._signing_key,
            expected_type=MandateType.PAYMENT,
            expected_agent_id=agent_id,
            revocation_store=self._revocation_store,
        )
        if self._revocation_store is not None and self._revocation_store.is_revoked(
            mandate.mandate_id
        ):
            raise PermissionError("Mandate has been revoked")
        return mandate

    def _assert_mandate_matches_approval(
        self, mandate: Any, resolved_approval: ApprovalRecord, *, current_policy_hash: str
    ) -> str:
        if resolved_approval.reservation_id is None:
            raise PermissionError("Approved reservation is missing")
        if (
            resolved_approval.policy_hash
            and resolved_approval.policy_hash != current_policy_hash
        ):
            self._invalidate_for_policy_change(
                resolved_approval,
                now_dt=datetime.now(UTC),
                detail="Active policy changed before credential settlement",
            )
        if mandate.max_amount_micros != resolved_approval.amount_micros:
            raise PermissionError("Mandate amount does not match approved reservation")
        if mandate.currency.upper() != resolved_approval.currency.upper():
            raise PermissionError("Mandate currency does not match approved reservation")
        if mandate.merchant != resolved_approval.merchant:
            raise PermissionError("Mandate payee does not match approved reservation")
        if resolved_approval.domain not in mandate.allowed_domains:
            raise PermissionError("Mandate domain does not match approved reservation")
        expected_hash = compute_payload_hash(
            agent_id=resolved_approval.agent_id,
            merchant=resolved_approval.merchant,
            domain=resolved_approval.domain,
            amount_micros=resolved_approval.amount_micros,
            currency=resolved_approval.currency,
            protocol="approval",
            policy_hash=resolved_approval.policy_hash or "",
        )
        if (
            resolved_approval.payload_hash is not None
            and resolved_approval.payload_hash != expected_hash
        ):
            raise PermissionError("Approval payload_hash does not match approved reservation")
        return expected_hash

    def _settle_approval_for_credential(
        self,
        mandate: Any,
        resolved_approval: ApprovalRecord,
        *,
        idempotency_key: str,
        current_policy_hash: str,
    ) -> None:
        assert resolved_approval.reservation_id is not None
        ledger_hash = compute_ledger_payload_hash(
            agent_id=resolved_approval.agent_id,
            amount_micros=resolved_approval.amount_micros,
            currency=resolved_approval.currency,
            payee=resolved_approval.merchant,
            protocol="acp",
            policy_hash=resolved_approval.policy_hash or "",
        )
        settled_res, settled_tx, _ = settle_with_payload_hash(
            self._ledger,
            resolved_approval.reservation_id,
            protocol="acp",
            merchant=resolved_approval.merchant,
            mandate_id=mandate.mandate_id,
            mandate_hash=mandate.mandate_hash(),
            actual_amount_micros=resolved_approval.amount_micros,
            idempotency_key=idempotency_key,
            payload_hash=ledger_hash,
            expected_policy_hash=current_policy_hash,
        )
        if (
            settled_res.amount_micros != resolved_approval.amount_micros
            or (settled_res.merchant or "") != resolved_approval.merchant
            or settled_tx.protocol != "acp"
        ):
            raise PermissionError("Reservation settlement binding mismatch")

    def issue_credential(
        self,
        agent_id: str,
        *,
        idempotency_key: str,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        with self._flight_locks.hold(f"{agent_id}:{idempotency_key}"):
            return self._issue_credential_locked(
                agent_id,
                idempotency_key=idempotency_key,
                approval_id=approval_id,
                ap2_mandate_jwt=ap2_mandate_jwt,
            )

    def _issue_credential_locked(
        self,
        agent_id: str,
        *,
        idempotency_key: str,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        expire_stale_holds(self._store, self._ledger)
        policy = self._budget.get_policy(agent_id)
        if policy.kill_switch:
            raise PermissionError("Kill switch is active")
        current_policy_hash = compute_policy_hash(policy)

        mandate, resolved_approval = self._resolve_approved_mandate(
            agent_id, approval_id, ap2_mandate_jwt
        )
        approval_hash = self._assert_mandate_matches_approval(
            mandate, resolved_approval, current_policy_hash=current_policy_hash
        )

        payload_hash = compute_payload_hash(
            agent_id=agent_id,
            merchant=f"{resolved_approval.merchant}|{resolved_approval.id}|{approval_hash}",
            domain=resolved_approval.domain,
            amount_micros=resolved_approval.amount_micros,
            currency=resolved_approval.currency,
            protocol="acp",
            policy_hash=current_policy_hash,
        )
        existing_rec = self._store.get_idempotency_record(agent_id, idempotency_key)
        if existing_rec is not None:
            if existing_rec.payload_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return existing_rec.response

        if not self._store.claim_approval_settlement(resolved_approval.id):
            raise PermissionError(f"Approval {resolved_approval.id!r} has already been settled")

        now_dt = datetime.now(UTC)
        ttl_seconds = policy.credential_ttl_seconds
        expires_at_dt = now_dt + timedelta(seconds=ttl_seconds)
        jti = f"cred_{uuid.uuid4().hex[:12]}"
        try:
            self._settle_approval_for_credential(
                mandate,
                resolved_approval,
                idempotency_key=idempotency_key,
                current_policy_hash=current_policy_hash,
            )
            credential_token = sign_jwt(
                {
                    "jti": jti,
                    "single_use": True,
                    "approval_id": resolved_approval.id,
                    "reservation_id": resolved_approval.reservation_id,
                    "payload_hash": approval_hash,
                    "mandate_id": mandate.mandate_id,
                    "max_amount_micros": resolved_approval.amount_micros,
                    "currency": resolved_approval.currency,
                    "merchant": resolved_approval.merchant,
                    "idempotency_key": idempotency_key,
                    "expires_at": expires_at_dt.isoformat(),
                },
                self._signing_key,
                issuer=self._issuer,
                subject=agent_id,
                expires_in_seconds=ttl_seconds,
            )
            response = {
                "agent_id": agent_id,
                "approval_id": resolved_approval.id,
                "reservation_id": resolved_approval.reservation_id,
                "payload_hash": approval_hash,
                "mandate_id": mandate.mandate_id,
                "jti": jti,
                "single_use": True,
                "ttl_seconds": ttl_seconds,
                "expires_at": expires_at_dt.isoformat(),
                "max_amount_micros": resolved_approval.amount_micros,
                "currency": resolved_approval.currency,
                "credential_token": credential_token,
                "acp_payload": {
                    "protocol": "acp",
                    "token": credential_token,
                    "jti": jti,
                    "single_use": True,
                    "approval_id": resolved_approval.id,
                    "reservation_id": resolved_approval.reservation_id,
                    "payload_hash": approval_hash,
                    "ttl_seconds": ttl_seconds,
                    "expires_at": expires_at_dt.isoformat(),
                    "max_amount_micros": resolved_approval.amount_micros,
                    "currency": resolved_approval.currency,
                    "merchant": resolved_approval.merchant,
                },
            }
            self._store.finalize_approval_settlement(resolved_approval.id)
            self._store.save_idempotency_record(
                IdempotencyRecord(
                    agent_id=agent_id,
                    idempotency_key=idempotency_key,
                    protocol="acp",
                    payload_hash=payload_hash,
                    response=response,
                    created_at=now_dt,
                )
            )
            return response
        except Exception:
            self._store.release_approval_settlement_claim(resolved_approval.id)
            raise
