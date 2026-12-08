"""Approval workflow, AP2 mandate issuance, and scoped ACP credential use cases."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ap2 import AP2MandatePayload, MandateType, sign_mandate, verify_mandate
from core_auth import MLDSAKeyPair, RevocationStore, sign_jwt
from core_ledger import InsufficientBudgetError, InvalidReservationStateError, to_micros

from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyMismatchError,
    IdempotencyRecord,
    PolicyDecision,
    compute_payload_hash,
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
        payload_hash: str,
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
                payload_hash=payload_hash,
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
            merchant=existing.merchant,
            domain=existing.domain,
            amount_micros=existing.amount_micros,
            currency=existing.currency,
            protocol="approval",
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
        trust_attestation: str | None = None,
        webhook_url: str | None = None,
        parent_mandate_jwt: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        now_dt = now or datetime.now(UTC)
        amount_micros = to_micros(amount)
        payload_hash = compute_payload_hash(
            merchant=merchant,
            domain=domain,
            amount_micros=amount_micros,
            currency=currency,
            protocol="approval",
        )
        self._store.expire_stale_approvals(now=now_dt)
        existing = self._store.get_approval_by_idempotency_key(
            idempotency_key, agent_id=agent_id
        )
        if existing is not None:
            return self._match_existing_approval(
                existing, payload_hash=payload_hash, idempotency_key=idempotency_key
            )

        policy = self._budget.get_policy(agent_id)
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
                    payload_hash=payload_hash,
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
                payload_hash=payload_hash,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=check.reason,
                now=now_dt,
            )

        expires_at = now_dt + timedelta(seconds=policy.reservation_ttl_seconds)
        try:
            reservation = self._ledger.reserve(
                agent_id=agent_id,
                amount_micros=amount_micros,
                currency=currency.upper(),
                idempotency_key=f"{agent_id}:apr:{idempotency_key}",
                daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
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
                payload_hash=payload_hash,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=str(exc),
                now=now_dt,
            )

        mandate_id: str | None = None
        mandate_jwt: str | None = None
        if check.decision == PolicyDecision.APPROVED:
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
                payload_hash=payload_hash,
                expires_at=expires_at,
                task_id=task_id,
                webhook_url=webhook_url,
                reason=check.reason,
                created_at=now_dt,
                updated_at=now_dt,
            )
        )

    def resolve_approval(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        record = self._store.get_approval(approval_id)
        if record is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        if record.status != PolicyDecision.PENDING_HUMAN.value:
            raise ValueError(f"Approval {approval_id!r} is already {record.status!r}")

        now_dt = now or datetime.now(UTC)
        if record.expires_at is not None and record.expires_at <= now_dt:
            record.status = "expired"
            record.reason = "Reservation TTL expired"
            record.updated_at = now_dt
            self._store.save_approval(record)
            expire_fn = getattr(self._ledger, "expire_stale_reservations", None)
            if callable(expire_fn):
                expire_fn(now=now_dt)
            raise ValueError(f"Approval {approval_id!r} has expired")

        policy = self._budget.get_policy(record.agent_id)
        if not approved or policy.kill_switch:
            if record.reservation_id is not None:
                self._ledger.release(record.reservation_id, now=now_dt)
            record.status = PolicyDecision.DENIED.value
            record.reason = (
                "Kill switch active" if policy.kill_switch else (reason or "Denied by human")
            )
            record.updated_at = now_dt
            return self._store.save_approval(record)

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
        record.reason = reason or "Approved by human"
        record.updated_at = now_dt
        return self._store.save_approval(record)

    def _resolve_approved_mandate(
        self,
        agent_id: str,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> tuple[str, ApprovalRecord | None]:
        resolved_approval: ApprovalRecord | None = None
        mandate_token = ap2_mandate_jwt
        if approval_id is not None:
            resolved_approval = self._store.get_approval(approval_id)
            if resolved_approval is None:
                raise KeyError(f"Approval {approval_id!r} not found")
            if resolved_approval.agent_id != agent_id:
                raise PermissionError("Approval belongs to a different agent")
            if resolved_approval.status != PolicyDecision.APPROVED.value:
                raise PermissionError(f"Approval status is {resolved_approval.status!r}")
            mandate_token = resolved_approval.mandate_jwt
        if not mandate_token:
            raise ValueError("Provide approval_id or ap2_mandate_jwt")
        return mandate_token, resolved_approval

    def issue_credential(
        self,
        agent_id: str,
        *,
        idempotency_key: str,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        policy = self._budget.get_policy(agent_id)
        if policy.kill_switch:
            raise PermissionError("Kill switch is active")

        mandate_token, resolved_approval = self._resolve_approved_mandate(
            agent_id, approval_id, ap2_mandate_jwt
        )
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

        target_merchant = mandate.merchant or "checkout"
        target_domain = resolved_approval.domain if resolved_approval else target_merchant
        payload_hash = compute_payload_hash(
            merchant=target_merchant,
            domain=target_domain,
            amount_micros=mandate.max_amount_micros,
            currency=mandate.currency,
            protocol="acp",
        )
        scoped_key = f"acp:{idempotency_key}"
        existing_rec = self._store.get_idempotency_record(agent_id, scoped_key)
        if existing_rec is not None:
            if existing_rec.payload_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return existing_rec.response

        now_dt = datetime.now(UTC)
        ttl_seconds = policy.credential_ttl_seconds
        expires_at_dt = now_dt + timedelta(seconds=ttl_seconds)
        jti = f"cred_{uuid.uuid4().hex[:12]}"
        credential_token = sign_jwt(
            {
                "jti": jti,
                "single_use": True,
                "mandate_id": mandate.mandate_id,
                "max_amount_micros": mandate.max_amount_micros,
                "currency": mandate.currency,
                "merchant": mandate.merchant,
                "idempotency_key": idempotency_key,
                "expires_at": expires_at_dt.isoformat(),
            },
            self._signing_key,
            issuer=self._issuer,
            subject=agent_id,
            expires_in_seconds=ttl_seconds,
        )
        if resolved_approval and resolved_approval.reservation_id:
            try:
                self._ledger.settle(
                    resolved_approval.reservation_id,
                    protocol="acp",
                    merchant=target_merchant,
                    mandate_id=mandate.mandate_id,
                    mandate_hash=mandate.mandate_hash(),
                    actual_amount_micros=mandate.max_amount_micros,
                )
            except InvalidReservationStateError as exc:
                if "settled" not in str(exc).lower():
                    raise

        response = {
            "agent_id": agent_id,
            "mandate_id": mandate.mandate_id,
            "jti": jti,
            "single_use": True,
            "ttl_seconds": ttl_seconds,
            "expires_at": expires_at_dt.isoformat(),
            "max_amount_micros": mandate.max_amount_micros,
            "currency": mandate.currency,
            "credential_token": credential_token,
            "acp_payload": {
                "protocol": "acp",
                "token": credential_token,
                "jti": jti,
                "single_use": True,
                "ttl_seconds": ttl_seconds,
                "expires_at": expires_at_dt.isoformat(),
                "max_amount_micros": mandate.max_amount_micros,
                "currency": mandate.currency,
                "merchant": mandate.merchant,
            },
        }
        self._store.save_idempotency_record(
            IdempotencyRecord(
                agent_id=agent_id,
                idempotency_key=scoped_key,
                protocol="acp",
                payload_hash=payload_hash,
                response=response,
                created_at=now_dt,
            )
        )
        return response
