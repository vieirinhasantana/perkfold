"""MCP tool registrations for perkfold-oss."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Any

from core_mcp import DualTransportMCPServer

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import PolicyDecision
from perkfold.domain.ports import ApprovalNotifier

logger = logging.getLogger(__name__)


async def _notify_if_pending(
    notifier: ApprovalNotifier | None,
    rec: Any,
    webhook_url: str | None,
) -> None:
    if (
        notifier is not None
        and rec.status == PolicyDecision.PENDING_HUMAN.value
        and webhook_url
    ):
        try:
            await notifier.notify_pending_approval(rec, target_url=webhook_url)
        except Exception as exc:
            logger.warning("Pending approval notification failed for %s: %s", rec.id, exc)


def _register_stripe_tools(
    mcp: DualTransportMCPServer,
    service: PerkfoldService,
    resolve_agent_id: Callable[[], str],
) -> None:
    @mcp.tool()
    async def perkfold_pay_stripe(
        amount: str,
        currency: str,
        merchant: str,
        idempotency_key: str,
        domain: str = "api.stripe.com",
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
        """Authorize via PolicyEngine/AP2 and create a Stripe PaymentIntent."""
        return await service.pay_stripe(
            resolve_agent_id(),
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

    @mcp.tool()
    async def perkfold_issue_stripe_virtual_card(
        amount: str,
        currency: str,
        merchant: str,
        idempotency_key: str,
        domain: str = "issuing.stripe.com",
        cardholder_id: str | None = None,
        spending_limit_interval: str = "all_time",
        allowed_categories: list[str] | None = None,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        """Authorize via PolicyEngine/AP2 and issue a capped Stripe Issuing virtual card."""
        return await service.issue_stripe_virtual_card(
            resolve_agent_id(),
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

    @mcp.tool()
    async def perkfold_pay_crypto(
        to_address: str,
        amount: str,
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
        """Authorize via PolicyEngine/AP2 and send an ERC-20 crypto transfer (e.g. USDC)."""
        return await service.pay_crypto(
            resolve_agent_id(),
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


def register_mcp_tools(
    mcp: DualTransportMCPServer,
    service: PerkfoldService,
    resolve_agent_id: Callable[[], str],
    *,
    approval_notifier: ApprovalNotifier | None = None,
    default_approval_webhook_url: str | None = None,
) -> None:
    """Register all Perkfold spend-control, AP2, x402, and MPP MCP tools."""

    @mcp.tool()
    async def perkfold_get_budget() -> dict[str, Any]:
        """Query available budget, daily spend, and pending holds for the active agent."""
        agent_id = resolve_agent_id()
        return await asyncio.to_thread(service.get_budget, agent_id)

    @mcp.tool()
    async def perkfold_check_policy(
        merchant: str,
        domain: str,
        amount: str,
        currency: str,
        category: str = "",
        trust_attestation: str | None = None,
    ) -> dict[str, Any]:
        """Dry-run policy evaluation outside the LLM."""
        agent_id = resolve_agent_id()
        decision = await asyncio.to_thread(
            service.check_policy,
            agent_id,
            merchant=merchant,
            domain=domain,
            amount=amount,
            currency=currency,
            category=category,
            trust_attestation=trust_attestation,
        )
        return decision.model_dump(mode="json")

    @mcp.tool()
    async def perkfold_issue_intent_mandate(
        max_amount: str,
        currency: str,
        allowed_domains: list[str] | None = None,
        expires_in_seconds: int = 3600,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Issue a signed AP2 INTENT mandate for downstream cart/payment chaining."""
        agent_id = resolve_agent_id()
        return await asyncio.to_thread(
            service.issue_intent_mandate,
            agent_id,
            max_amount=max_amount,
            currency=currency,
            allowed_domains=allowed_domains,
            expires_in_seconds=expires_in_seconds,
            task_id=task_id,
        )

    @mcp.tool()
    async def perkfold_issue_cart_mandate(
        merchant: str,
        domain: str,
        amount: str,
        currency: str,
        parent_intent_jwt: str,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Issue a signed AP2 CART mandate chained to an INTENT mandate."""
        agent_id = resolve_agent_id()
        return await asyncio.to_thread(
            service.issue_cart_mandate,
            agent_id,
            merchant=merchant,
            domain=domain,
            amount=amount,
            currency=currency,
            parent_intent_jwt=parent_intent_jwt,
            task_id=task_id,
        )

    @mcp.tool()
    async def perkfold_request_approval(
        merchant: str,
        domain: str,
        amount: str,
        currency: str,
        idempotency_key: str,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
        parent_mandate_jwt: str | None = None,
        webhook_url: str | None = None,
    ) -> dict[str, Any]:
        """Reserve funds immediately against daily_hard_cap and request approval / AP2 mandate."""
        agent_id = resolve_agent_id()
        target_hook = webhook_url or default_approval_webhook_url
        rec = await asyncio.to_thread(
            service.request_approval,
            agent_id,
            merchant=merchant,
            domain=domain,
            amount=amount,
            currency=currency,
            idempotency_key=idempotency_key,
            category=category,
            task_id=task_id,
            trust_attestation=trust_attestation,
            webhook_url=target_hook,
            parent_mandate_jwt=parent_mandate_jwt,
        )
        await _notify_if_pending(approval_notifier, rec, target_hook)
        return {
            "approval_id": rec.id,
            "status": rec.status,
            "ap2_mandate_jwt": rec.mandate_jwt,
            "reason": rec.reason,
        }

    @mcp.tool()
    async def perkfold_issue_credential(
        idempotency_key: str,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        """Issue a scoped single-use payment credential from an approved request or AP2 JWT."""
        agent_id = resolve_agent_id()
        return await asyncio.to_thread(
            service.issue_credential,
            agent_id,
            idempotency_key=idempotency_key,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )

    @mcp.tool()
    async def perkfold_pay_x402(
        url: str,
        idempotency_key: str,
        method: str = "GET",
        body: dict[str, Any] | None = None,
        domain: str | None = None,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
    ) -> dict[str, Any]:
        """Call an x402-protected HTTP endpoint after PolicyEngine authorization."""
        return await service.pay_x402(
            resolve_agent_id(),
            url=url,
            idempotency_key=idempotency_key,
            method=method,
            body=body,
            domain=domain,
            category=category,
            task_id=task_id,
            trust_attestation=trust_attestation,
        )

    @mcp.tool()
    async def perkfold_open_mpp_session(
        merchant: str,
        domain: str,
        max_amount: str,
        currency: str,
        idempotency_key: str,
        task_id: str | None = None,
    ) -> dict[str, Any]:
        """Open a pre-authorized streaming micropayment session (MPP)."""
        agent_id = resolve_agent_id()
        sess = await asyncio.to_thread(
            service.open_mpp_session,
            agent_id,
            merchant=merchant,
            domain=domain,
            max_amount=max_amount,
            currency=currency,
            idempotency_key=idempotency_key,
            task_id=task_id,
        )
        return sess.model_dump(mode="json")

    @mcp.tool()
    async def perkfold_charge_mpp_session(session_id: str, amount: str) -> dict[str, Any]:
        """Charge an incremental amount against an open MPP session."""
        sess = await asyncio.to_thread(service.charge_mpp_session, session_id, amount=amount)
        return sess.model_dump(mode="json")

    @mcp.tool()
    async def perkfold_close_mpp_session(session_id: str) -> dict[str, Any]:
        """Close an MPP session, settling actual spend and releasing unused budget."""
        return await asyncio.to_thread(service.close_mpp_session, session_id)

    _register_stripe_tools(mcp, service, resolve_agent_id)
