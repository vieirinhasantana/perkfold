"""A2A skill handler registrations for perkfold-oss."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from core_a2a import A2AServer, InputRequired, TaskEnvelope, TaskRecord

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import PolicyDecision
from perkfold.domain.ports import ApprovalNotifier

logger = logging.getLogger(__name__)


def _register_payment_skills(a2a: A2AServer, service: PerkfoldService) -> None:
    @a2a.skill(
        id="pay-x402",
        name="Pay x402",
        description="Execute an HTTP 402-protected request after PolicyEngine authorization.",
        require_idempotency=True,
    )
    async def pay_x402_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        raw_body = envelope.input.get("body")
        body = raw_body if isinstance(raw_body, dict) else None
        return await service.pay_x402(
            envelope.caller_agent_id,
            url=str(envelope.input["url"]),
            idempotency_key=str(envelope.idempotency_key),
            method=str(envelope.input.get("method", "GET")),
            body=body,
            domain=envelope.input.get("domain"),
            category=str(envelope.input.get("category", "")),
            task_id=task.task_id,
            trust_attestation=envelope.trust_attestation,
        )

    @a2a.skill(
        id="open-mpp-session",
        name="Open MPP Session",
        description="Open a pre-authorized streaming micropayment session (MPP).",
        require_idempotency=True,
    )
    async def open_mpp_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        sess = await asyncio.to_thread(
            service.open_mpp_session,
            envelope.caller_agent_id,
            merchant=str(envelope.input["merchant"]),
            domain=str(envelope.input["domain"]),
            max_amount=str(envelope.input["max_amount"]),
            currency=str(envelope.input["currency"]),
            idempotency_key=str(envelope.idempotency_key),
            task_id=task.task_id,
        )
        return sess.model_dump(mode="json")

    @a2a.skill(
        id="charge-mpp-session",
        name="Charge MPP Session",
        description="Charge an incremental amount against an open MPP session.",
    )
    async def charge_mpp_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        sess = await asyncio.to_thread(
            service.charge_mpp_session,
            str(envelope.input["session_id"]),
            amount=str(envelope.input["amount"]),
        )
        return sess.model_dump(mode="json")

    @a2a.skill(
        id="close-mpp-session",
        name="Close MPP Session",
        description="Close an MPP session, settling spend and releasing unused budget.",
    )
    async def close_mpp_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        return await asyncio.to_thread(
            service.close_mpp_session, str(envelope.input["session_id"])
        )


def _register_stripe_skills(a2a: A2AServer, service: PerkfoldService) -> None:
    @a2a.skill(
        id="pay-stripe",
        name="Pay Stripe",
        description="Authorize spend and create a Stripe PaymentIntent.",
        require_idempotency=True,
    )
    async def pay_stripe_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        return await service.pay_stripe(
            envelope.caller_agent_id,
            amount=str(envelope.input["amount"]),
            currency=str(envelope.input.get("currency", "USD")),
            merchant=str(envelope.input["merchant"]),
            domain=str(envelope.input.get("domain", "api.stripe.com")),
            idempotency_key=str(envelope.idempotency_key),
            payment_method=envelope.input.get("payment_method"),
            customer=envelope.input.get("customer"),
            confirm=bool(envelope.input.get("confirm", True)),
            description=envelope.input.get("description"),
            category=str(envelope.input.get("category", "")),
            task_id=task.task_id,
            trust_attestation=envelope.trust_attestation,
            approval_id=envelope.input.get("approval_id"),
            ap2_mandate_jwt=envelope.input.get("ap2_mandate_jwt"),
        )

    @a2a.skill(
        id="issue-stripe-virtual-card",
        name="Issue Stripe Virtual Card",
        description="Authorize spend and issue a capped Stripe Issuing virtual card.",
        require_idempotency=True,
    )
    async def issue_stripe_virtual_card_skill(
        envelope: TaskEnvelope, task: TaskRecord
    ) -> dict[str, Any]:
        raw_cats = envelope.input.get("allowed_categories")
        allowed_categories = (
            [str(cat) for cat in raw_cats] if isinstance(raw_cats, list) else None
        )
        return await service.issue_stripe_virtual_card(
            envelope.caller_agent_id,
            amount=str(envelope.input["amount"]),
            currency=str(envelope.input.get("currency", "USD")),
            merchant=str(envelope.input["merchant"]),
            domain=str(envelope.input.get("domain", "issuing.stripe.com")),
            idempotency_key=str(envelope.idempotency_key),
            cardholder_id=envelope.input.get("cardholder_id"),
            spending_limit_interval=str(
                envelope.input.get("spending_limit_interval", "all_time")
            ),
            allowed_categories=allowed_categories,
            category=str(envelope.input.get("category", "")),
            task_id=task.task_id,
            trust_attestation=envelope.trust_attestation,
            approval_id=envelope.input.get("approval_id"),
            ap2_mandate_jwt=envelope.input.get("ap2_mandate_jwt"),
        )


def _register_crypto_skills(a2a: A2AServer, service: PerkfoldService) -> None:
    @a2a.skill(
        id="pay-crypto",
        name="Pay Crypto",
        description="Authorize spend and execute an EVM ERC-20 transfer (e.g. USDC).",
        require_idempotency=True,
    )
    async def pay_crypto_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        return await service.pay_crypto(
            envelope.caller_agent_id,
            to_address=str(envelope.input["to_address"]),
            amount=str(envelope.input["amount"]),
            idempotency_key=str(envelope.idempotency_key),
            asset=str(envelope.input.get("asset", "USDC")),
            network=envelope.input.get("network"),
            token_contract=envelope.input.get("token_contract"),
            decimals=int(envelope.input.get("decimals", 6)),
            domain=str(envelope.input.get("domain", "base.org")),
            category=str(envelope.input.get("category", "")),
            wait_for_receipt=bool(envelope.input.get("wait_for_receipt", False)),
            task_id=task.task_id,
            trust_attestation=envelope.trust_attestation,
            approval_id=envelope.input.get("approval_id"),
            ap2_mandate_jwt=envelope.input.get("ap2_mandate_jwt"),
        )


def register_a2a_skills(
    a2a: A2AServer,
    service: PerkfoldService,
    *,
    approval_notifier: ApprovalNotifier | None = None,
    default_approval_webhook_url: str | None = None,
) -> None:
    """Register all Perkfold A2A skills onto an A2AServer."""

    @a2a.skill(
        id="budget-status",
        name="Budget Status",
        description="Query daily committed spend and available budget for caller_agent_id.",
    )
    async def budget_status(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        return await asyncio.to_thread(service.get_budget, envelope.caller_agent_id)

    @a2a.skill(
        id="check-policy",
        name="Check Policy",
        description="Evaluate spend rules deterministically without reserving budget.",
    )
    async def check_policy_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        res = await asyncio.to_thread(
            service.check_policy,
            envelope.caller_agent_id,
            merchant=str(envelope.input["merchant"]),
            domain=str(envelope.input["domain"]),
            amount=str(envelope.input["amount"]),
            currency=str(envelope.input["currency"]),
            category=str(envelope.input.get("category", "")),
            trust_attestation=envelope.trust_attestation,
        )
        return res.model_dump(mode="json")

    @a2a.skill(
        id="request-approval",
        name="Request Approval",
        description="Reserve funds against daily_hard_cap and request approval / AP2 mandate.",
        require_idempotency=True,
    )
    async def request_approval_skill(
        envelope: TaskEnvelope, task: TaskRecord
    ) -> dict[str, Any] | InputRequired:
        if "approved" in envelope.input and "approval_id" in envelope.input:
            resolved = await asyncio.to_thread(
                service.resolve_approval,
                str(envelope.input["approval_id"]),
                approved=bool(envelope.input["approved"]),
            )
            return resolved.model_dump(mode="json")

        target_hook = envelope.webhook_url or default_approval_webhook_url
        rec = await asyncio.to_thread(
            service.request_approval,
            envelope.caller_agent_id,
            merchant=str(envelope.input["merchant"]),
            domain=str(envelope.input["domain"]),
            amount=str(envelope.input["amount"]),
            currency=str(envelope.input["currency"]),
            idempotency_key=str(envelope.idempotency_key),
            category=str(envelope.input.get("category", "")),
            task_id=task.task_id,
            trust_attestation=envelope.trust_attestation,
            webhook_url=target_hook,
            parent_mandate_jwt=envelope.input.get("parent_mandate_jwt"),
        )
        if rec.status == PolicyDecision.PENDING_HUMAN.value:
            if approval_notifier is not None and target_hook:
                try:
                    await approval_notifier.notify_pending_approval(rec, target_url=target_hook)
                except Exception as exc:
                    logger.warning("Pending approval webhook failed for %s: %s", rec.id, exc)
            return InputRequired(
                prompt="Human approval required for spend above automatic threshold.",
                metadata={"approval_id": rec.id, "reservation_id": rec.reservation_id},
            )
        return rec.model_dump(mode="json")

    @a2a.skill(
        id="issue-credential",
        name="Issue Credential",
        description="Issue a single-use scoped credential from an approved AP2 mandate.",
        require_idempotency=True,
    )
    async def issue_credential_skill(
        envelope: TaskEnvelope, task: TaskRecord
    ) -> dict[str, Any]:
        return await asyncio.to_thread(
            service.issue_credential,
            envelope.caller_agent_id,
            idempotency_key=str(envelope.idempotency_key),
            approval_id=envelope.input.get("approval_id"),
            ap2_mandate_jwt=envelope.input.get("ap2_mandate_jwt"),
        )

    @a2a.skill(
        id="pay-crypto",
        name="Pay Crypto",
        description="Authorize spend and execute an EVM ERC-20 transfer (e.g. USDC).",
        require_idempotency=True,
    )
    async def pay_crypto_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        return await service.pay_crypto(
            envelope.caller_agent_id,
            to_address=str(envelope.input["to_address"]),
            amount=str(envelope.input["amount"]),
            idempotency_key=str(envelope.idempotency_key),
            asset=str(envelope.input.get("asset", "USDC")),
            network=envelope.input.get("network"),
            token_contract=envelope.input.get("token_contract"),
            decimals=int(envelope.input.get("decimals", 6)),
            domain=str(envelope.input.get("domain", "base.org")),
            category=str(envelope.input.get("category", "")),
            wait_for_receipt=bool(envelope.input.get("wait_for_receipt", False)),
            task_id=task.task_id,
            trust_attestation=envelope.trust_attestation,
            approval_id=envelope.input.get("approval_id"),
            ap2_mandate_jwt=envelope.input.get("ap2_mandate_jwt"),
        )

    _register_payment_skills(a2a, service)
    _register_stripe_skills(a2a, service)
    _register_crypto_skills(a2a, service)
