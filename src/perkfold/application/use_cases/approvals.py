"""Approval workflow, AP2 mandate issuance, and scoped ACP credential use cases."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ap2 import AP2MandatePayload, MandateType, sign_mandate, verify_mandate
from core_auth import Ed25519KeyPair, sign_jwt
from core_ledger import InsufficientBudgetError, to_micros

from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.domain.entities import ApprovalRecord, PolicyDecision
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
        signing_key: Ed25519KeyPair,
    ) -> None:
        self._ledger = ledger
        self._store = store
        self._budget = budget
        self._signing_key = signing_key

    def _issue_ap2_mandate(
        self,
        *,
        agent_id: str,
        merchant: str,
        domain: str,
        amount_micros: int,
        currency: str,
        task_id: str | None,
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
            task_id=task_id,
            issued_at=now,
            expires_at=now + timedelta(minutes=15),
        )
        signed = sign_mandate(payload, self._signing_key, issuer="perkfold-oss")
        self._store.save_mandate(
            mandate_id=mandate_id,
            agent_id=agent_id,
            mandate_type=MandateType.PAYMENT.value,
            mandate_hash=signed.hash,
            max_amount=amount_micros,
            expires_at=payload.expires_at,
            signed_jwt=signed.jwt,
        )
        return mandate_id, signed.jwt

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
                task_id=task_id,
                webhook_url=webhook_url,
                reason=reason,
                created_at=now,
                updated_at=now,
            )
        )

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
    ) -> ApprovalRecord:
        existing = self._store.get_approval_by_idempotency_key(idempotency_key)
        if existing is not None:
            return existing

        policy = self._budget.get_policy(agent_id)
        amount_micros = to_micros(amount)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=currency,
            domain=domain,
            category=category,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
        )
        now = datetime.now(UTC)
        approval_id = f"apr_{uuid.uuid4().hex[:12]}"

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
                task_id=task_id,
                webhook_url=webhook_url,
                reason=check.reason,
                now=now,
            )

        try:
            reservation = self._ledger.reserve(
                agent_id=agent_id,
                amount_micros=amount_micros,
                currency=currency.upper(),
                idempotency_key=f"apr:{idempotency_key}",
                daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
                task_id=task_id,
                merchant=merchant,
                expires_at=now + timedelta(minutes=30),
                now=now,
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
                task_id=task_id,
                webhook_url=webhook_url,
                reason=str(exc),
                now=now,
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
                task_id=task_id,
                webhook_url=webhook_url,
                reason=check.reason,
                created_at=now,
                updated_at=now,
            )
        )

    def resolve_approval(
        self, approval_id: str, *, approved: bool, reason: str | None = None
    ) -> ApprovalRecord:
        record = self._store.get_approval(approval_id)
        if record is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        if record.status != PolicyDecision.PENDING_HUMAN.value:
            raise ValueError(f"Approval {approval_id!r} is already {record.status!r}")

        policy = self._budget.get_policy(record.agent_id)
        now = datetime.now(UTC)
        if not approved or policy.kill_switch:
            if record.reservation_id is not None:
                self._ledger.release(record.reservation_id, now=now)
            record.status = PolicyDecision.DENIED.value
            record.reason = (
                "Kill switch active" if policy.kill_switch else (reason or "Denied by human")
            )
            record.updated_at = now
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
        record.updated_at = now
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
        if self._budget.get_policy(agent_id).kill_switch:
            raise PermissionError("Kill switch is active")

        mandate_token, resolved_approval = self._resolve_approved_mandate(
            agent_id, approval_id, ap2_mandate_jwt
        )
        mandate = verify_mandate(
            mandate_token,
            self._signing_key,
            expected_type=MandateType.PAYMENT,
            expected_agent_id=agent_id,
        )
        credential_token = sign_jwt(
            {
                "jti": f"cred_{uuid.uuid4().hex[:12]}",
                "mandate_id": mandate.mandate_id,
                "max_amount_micros": mandate.max_amount_micros,
                "currency": mandate.currency,
                "merchant": mandate.merchant,
                "idempotency_key": idempotency_key,
            },
            self._signing_key,
            issuer="perkfold-oss",
            subject=agent_id,
            expires_in_seconds=900,
        )
        if resolved_approval and resolved_approval.reservation_id:
            self._ledger.settle(
                resolved_approval.reservation_id,
                protocol="acp",
                merchant=mandate.merchant or "checkout",
                mandate_id=mandate.mandate_id,
                mandate_hash=mandate.mandate_hash(),
                actual_amount_micros=mandate.max_amount_micros,
            )

        return {
            "agent_id": agent_id,
            "mandate_id": mandate.mandate_id,
            "max_amount_micros": mandate.max_amount_micros,
            "currency": mandate.currency,
            "credential_token": credential_token,
            "acp_payload": {
                "protocol": "acp",
                "token": credential_token,
                "max_amount_micros": mandate.max_amount_micros,
                "currency": mandate.currency,
                "merchant": mandate.merchant,
            },
        }
