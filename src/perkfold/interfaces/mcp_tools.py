"""MCP tool registrations for perkfold-oss."""

from __future__ import annotations

import asyncio
from collections.abc import Callable
from typing import Any

from core_mcp import DualTransportMCPServer

from perkfold.application.service import PerkfoldService


def register_mcp_tools(
    mcp: DualTransportMCPServer,
    service: PerkfoldService,
    resolve_agent_id: Callable[[], str],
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
    async def perkfold_request_approval(
        merchant: str,
        domain: str,
        amount: str,
        currency: str,
        idempotency_key: str,
        category: str = "",
        task_id: str | None = None,
        trust_attestation: str | None = None,
    ) -> dict[str, Any]:
        """Reserve funds immediately against daily_hard_cap and request approval / AP2 mandate."""
        agent_id = resolve_agent_id()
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
        )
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
    async def perkfold_close_mpp_session(session_id: str) -> dict[str, Any]:
        """Close an MPP session, settling actual spend and releasing unused budget."""
        return await asyncio.to_thread(service.close_mpp_session, session_id)
