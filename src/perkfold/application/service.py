"""Application service facade composing Perkfold use cases."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from core_auth import MLDSAKeyPair, PublicKeyInput, RevocationStore

from perkfold.application.use_cases.approvals import ApprovalUseCases
from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.application.use_cases.mpp_sessions import MPPSessionUseCases
from perkfold.application.use_cases.universal_payments import UniversalPaymentUseCase
from perkfold.application.use_cases.x402_payments import X402PaymentUseCase
from perkfold.domain.entities import (
    ApprovalRecord,
    MPPSessionRecord,
    PolicyCheckResult,
    SpendPolicy,
)
from perkfold.domain.ports import (
    LedgerPort,
    PaymentConnectorRegistry,
    PerkfoldRepository,
    X402PaymentGateway,
)


class PerkfoldService:
    """Deterministic spend control and payment orchestration outside the LLM."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        default_policy: SpendPolicy | None = None,
        signing_key: MLDSAKeyPair | None = None,
        trust_public_key: PublicKeyInput | None = None,
        x402_gateway: X402PaymentGateway | None = None,
        connector_registry: PaymentConnectorRegistry | None = None,
        default_org_id: str = "local",
        revocation_store: RevocationStore | None = None,
        issuer: str = "perkfold-oss",
    ) -> None:
        self.ledger = ledger
        self.store = store
        self.default_policy = default_policy or SpendPolicy()
        self.signing_key = signing_key or MLDSAKeyPair.generate()
        self.trust_public_key = trust_public_key
        self._budget = BudgetUseCases(
            ledger=ledger,
            store=store,
            default_policy=self.default_policy,
            trust_public_key=trust_public_key,
            default_org_id=default_org_id,
        )
        self._approvals = ApprovalUseCases(
            ledger=ledger,
            store=store,
            budget=self._budget,
            signing_key=self.signing_key,
            revocation_store=revocation_store,
            issuer=issuer,
        )
        self._mpp = MPPSessionUseCases(ledger=ledger, store=store, budget=self._budget)
        self._x402 = X402PaymentUseCase(
            ledger=ledger, budget=self._budget, gateway=x402_gateway, store=store
        )
        self._universal = UniversalPaymentUseCase(
            ledger=ledger,
            store=store,
            budget=self._budget,
            signing_key=self.signing_key,
            registry=connector_registry,
            revocation_store=revocation_store,
        )

    def upsert_policy(self, policy: SpendPolicy) -> SpendPolicy:
        return self._budget.upsert_policy(policy)

    def get_policy(self, agent_id: str) -> SpendPolicy:
        return self._budget.get_policy(agent_id)

    def set_kill_switch(self, agent_id: str, enabled: bool) -> SpendPolicy:
        return self._budget.set_kill_switch(agent_id, enabled)

    def get_budget(self, agent_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        return self._budget.get_budget(agent_id, now=now)

    def check_policy(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        amount: Decimal | int | str,
        currency: str,
        category: str = "",
        trust_attestation: str | None = None,
        now: datetime | None = None,
    ) -> PolicyCheckResult:
        return self._budget.check_policy(
            agent_id,
            merchant=merchant,
            domain=domain,
            amount=amount,
            currency=currency,
            category=category,
            trust_attestation=trust_attestation,
            now=now,
        )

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
        return self._approvals.issue_intent_mandate(
            agent_id,
            max_amount=max_amount,
            currency=currency,
            allowed_domains=allowed_domains,
            expires_in_seconds=expires_in_seconds,
            task_id=task_id,
        )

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
        return self._approvals.issue_cart_mandate(
            agent_id,
            merchant=merchant,
            domain=domain,
            amount=amount,
            currency=currency,
            parent_intent_jwt=parent_intent_jwt,
            task_id=task_id,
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
        context_id: str | None = None,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
        trust_attestation: str | None = None,
        webhook_url: str | None = None,
        parent_mandate_jwt: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        return self._approvals.request_approval(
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

    def list_approvals(
        self,
        *,
        agent_id: str | None = None,
        status: str | None = None,
        now: datetime | None = None,
    ) -> list[ApprovalRecord]:
        self.expire_pending_reservations(now=now)
        return self.store.list_approvals(agent_id=agent_id, status=status)

    def expire_pending_reservations(self, *, now: datetime | None = None) -> int:
        self.store.expire_stale_approvals(now=now)
        expire_fn = getattr(self.ledger, "expire_stale_reservations", None) or getattr(
            self.ledger, "expire_reservations", None
        )
        if callable(expire_fn):
            try:
                return int(expire_fn(now=now))
            except TypeError:
                return int(expire_fn())
        return 0

    def resolve_approval(
        self,
        approval_id: str,
        *,
        approved: bool,
        reason: str | None = None,
        now: datetime | None = None,
    ) -> ApprovalRecord:
        return self._approvals.resolve_approval(
            approval_id, approved=approved, reason=reason, now=now
        )

    def issue_credential(
        self,
        agent_id: str,
        *,
        idempotency_key: str,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        return self._approvals.issue_credential(
            agent_id,
            idempotency_key=idempotency_key,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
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
        return await self._x402.pay_x402(
            agent_id,
            url=url,
            idempotency_key=idempotency_key,
            method=method,
            body=body,
            domain=domain,
            category=category,
            task_id=task_id,
            context_id=context_id,
            allow_repeat=allow_repeat,
            request_nonce=request_nonce,
            trust_attestation=trust_attestation,
            transport=transport,
            approval_id=approval_id,
        )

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
        return self._mpp.open_mpp_session(
            agent_id,
            merchant=merchant,
            domain=domain,
            max_amount=max_amount,
            currency=currency,
            idempotency_key=idempotency_key,
            task_id=task_id,
        )

    def charge_mpp_session(
        self,
        session_id: str,
        *,
        amount: Decimal | int | str,
        agent_id: str | None = None,
    ) -> MPPSessionRecord:
        return self._mpp.charge_mpp_session(session_id, amount=amount, agent_id=agent_id)

    def close_mpp_session(
        self, session_id: str, *, agent_id: str | None = None
    ) -> dict[str, Any]:
        return self._mpp.close_mpp_session(session_id, agent_id=agent_id)

    def reconcile_stripe_webhook(self, event: dict[str, Any]) -> dict[str, Any]:
        """Reconcile verified Stripe webhook events against held ledger reservations."""
        return self._universal.reconcile_stripe_webhook(event)

    def list_rails(self) -> list[dict[str, Any]]:
        """List all registered payment rails available for universal payment execution."""
        return self._universal.list_rails()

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
        """Execute a policy-checked payment on any registered connector rail."""
        return await self._universal.pay(
            agent_id,
            rail=rail,
            amount=amount,
            currency=currency,
            recipient=recipient,
            domain=domain,
            idempotency_key=idempotency_key,
            category=category,
            description=description,
            params=params,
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
            dry_run=dry_run,
        )

    def export_transactions_csv(self, agent_id: str | None = None) -> str:
        return self.ledger.export_transactions_csv(agent_id=agent_id)
