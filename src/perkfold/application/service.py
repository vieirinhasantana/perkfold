"""Application service facade composing Perkfold use cases."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from core_auth import MLDSAKeyPair, PublicKeyInput, RevocationStore

from perkfold.application.use_cases.approvals import ApprovalUseCases
from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.application.use_cases.crypto_payments import CryptoPaymentUseCase
from perkfold.application.use_cases.mpp_sessions import MPPSessionUseCases
from perkfold.application.use_cases.stripe_payments import StripePaymentUseCase
from perkfold.application.use_cases.x402_payments import X402PaymentUseCase
from perkfold.domain.entities import (
    ApprovalRecord,
    MPPSessionRecord,
    PolicyCheckResult,
    SpendPolicy,
)
from perkfold.domain.ports import (
    CryptoPaymentGateway,
    LedgerPort,
    PerkfoldRepository,
    StripePaymentGateway,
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
        stripe_gateway: StripePaymentGateway | None = None,
        stripe_default_cardholder_id: str | None = None,
        crypto_gateway: CryptoPaymentGateway | None = None,
        evm_default_network: str = "base-sepolia",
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
        self._stripe = StripePaymentUseCase(
            ledger=ledger,
            store=store,
            budget=self._budget,
            signing_key=self.signing_key,
            gateway=stripe_gateway,
            revocation_store=revocation_store,
            default_cardholder_id=stripe_default_cardholder_id,
        )
        self._crypto = CryptoPaymentUseCase(
            ledger=ledger,
            store=store,
            budget=self._budget,
            signing_key=self.signing_key,
            gateway=crypto_gateway,
            revocation_store=revocation_store,
            default_network=evm_default_network,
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
        self.store.expire_stale_approvals(now=now)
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
        trust_attestation: str | None = None,
        transport: Any = None,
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
            trust_attestation=trust_attestation,
            transport=transport,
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
        self, session_id: str, *, amount: Decimal | int | str
    ) -> MPPSessionRecord:
        return self._mpp.charge_mpp_session(session_id, amount=amount)

    def close_mpp_session(self, session_id: str) -> dict[str, Any]:
        return self._mpp.close_mpp_session(session_id)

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
        return await self._stripe.pay_stripe(
            agent_id,
            amount=amount,
            currency=currency,
            merchant=merchant,
            domain=domain,
            idempotency_key=idempotency_key,
            payment_method=payment_method,
            customer=customer,
            confirm=confirm,
            description=description,
            category=category,
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )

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
        return await self._stripe.issue_stripe_virtual_card(
            agent_id,
            amount=amount,
            currency=currency,
            merchant=merchant,
            domain=domain,
            idempotency_key=idempotency_key,
            cardholder_id=cardholder_id,
            spending_limit_interval=spending_limit_interval,
            allowed_categories=allowed_categories,
            category=category,
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )

    def reconcile_stripe_webhook(self, event: dict[str, Any]) -> dict[str, Any]:
        return self._stripe.reconcile_webhook_event(event)

    async def pay_crypto(
        self,
        agent_id: str,
        *,
        to_address: str,
        amount: Decimal | int | str,
        idempotency_key: str,
        asset: str = "USDC",
        network: str | None = None,
        token_contract: str | None = None,
        decimals: int = 6,
        domain: str = "base.org",
        category: str = "",
        wait_for_receipt: bool = False,
        task_id: str | None = None,
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        return await self._crypto.pay_crypto(
            agent_id,
            to_address=to_address,
            amount=amount,
            idempotency_key=idempotency_key,
            asset=asset,
            network=network,
            token_contract=token_contract,
            decimals=decimals,
            domain=domain,
            category=category,
            wait_for_receipt=wait_for_receipt,
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )

    def export_transactions_csv(self, agent_id: str | None = None) -> str:
        return self.ledger.export_transactions_csv(agent_id=agent_id)
