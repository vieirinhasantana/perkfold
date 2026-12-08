"""Local OSS REST endpoints for perkfold-oss."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

from core_auth import RevocationStore
from core_ledger import IdempotencyConflictError, InsufficientBudgetError
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import PlainTextResponse

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import SpendPolicy
from perkfold.domain.ports import CryptoGatewayError, StripeGatewayError
from perkfold.infrastructure.gateways.stripe_gateway import verify_stripe_webhook_signature
from perkfold.interfaces.schemas import (
    ApprovalDecisionBody,
    ApprovalRequestBody,
    CryptoTransferBody,
    KillSwitchBody,
    RevocationBody,
    StripePaymentBody,
    StripeVirtualCardBody,
)

_STRIPE_HTTP_STATUS_MAP: tuple[tuple[type[Exception], int], ...] = (
    (IdempotencyConflictError, 409),
    (PermissionError, 403),
    (KeyError, 404),
    (ValueError, 400),
    (InsufficientBudgetError, 402),
    (StripeGatewayError, 502),
    (CryptoGatewayError, 502),
    (RuntimeError, 503),
)


async def _execute_stripe_endpoint(call: Callable[[], Awaitable[dict[str, Any]]]) -> dict[str, Any]:
    try:
        return await call()
    except Exception as exc:
        for exc_type, status_code in _STRIPE_HTTP_STATUS_MAP:
            if isinstance(exc, exc_type):
                raise HTTPException(status_code=status_code, detail=str(exc)) from exc
        raise


def _register_stripe_routes(router: APIRouter, service: PerkfoldService) -> None:
    @router.post("/stripe/payment-intents")
    async def create_stripe_payment_intent(body: StripePaymentBody) -> dict[str, Any]:
        return await _execute_stripe_endpoint(
            lambda: service.pay_stripe(
                body.agent_id,
                amount=body.amount,
                currency=body.currency,
                merchant=body.merchant,
                domain=body.domain,
                idempotency_key=body.idempotency_key,
                payment_method=body.payment_method,
                customer=body.customer,
                confirm=body.confirm,
                description=body.description,
                category=body.category,
                task_id=body.task_id,
                trust_attestation=body.trust_attestation,
                approval_id=body.approval_id,
                ap2_mandate_jwt=body.ap2_mandate_jwt,
            )
        )

    @router.post("/stripe/virtual-cards")
    async def create_stripe_virtual_card(body: StripeVirtualCardBody) -> dict[str, Any]:
        return await _execute_stripe_endpoint(
            lambda: service.issue_stripe_virtual_card(
                body.agent_id,
                amount=body.amount,
                currency=body.currency,
                merchant=body.merchant,
                domain=body.domain,
                idempotency_key=body.idempotency_key,
                cardholder_id=body.cardholder_id,
                spending_limit_interval=body.spending_limit_interval,
                allowed_categories=body.allowed_categories or None,
                category=body.category,
                task_id=body.task_id,
                trust_attestation=body.trust_attestation,
                approval_id=body.approval_id,
                ap2_mandate_jwt=body.ap2_mandate_jwt,
            )
        )


    @router.post("/crypto/transfers")
    async def create_crypto_transfer(body: CryptoTransferBody) -> dict[str, Any]:
        return await _execute_stripe_endpoint(
            lambda: service.pay_crypto(
                body.agent_id,
                to_address=body.to_address,
                amount=body.amount,
                idempotency_key=body.idempotency_key,
                asset=body.asset,
                network=body.network,
                token_contract=body.token_contract,
                decimals=body.decimals,
                domain=body.domain,
                category=body.category,
                wait_for_receipt=body.wait_for_receipt,
                task_id=body.task_id,
                trust_attestation=body.trust_attestation,
                approval_id=body.approval_id,
                ap2_mandate_jwt=body.ap2_mandate_jwt,
            )
        )


def build_stripe_webhook_router(
    service: PerkfoldService, *, webhook_secret: str | None
) -> APIRouter:
    """Build /webhooks/stripe endpoint verified strictly via Stripe-Signature HMAC."""
    router = APIRouter(prefix="/webhooks", tags=["perkfold-webhooks"])

    @router.post("/stripe")
    async def stripe_webhook(request: Request) -> dict[str, Any]:
        if not webhook_secret:
            raise HTTPException(
                status_code=503,
                detail="Stripe webhook secret is not configured",
            )
        raw_body = await request.body()
        sig_header = request.headers.get("stripe-signature", "")
        try:
            verify_stripe_webhook_signature(
                raw_body, sig_header, webhook_secret=webhook_secret
            )
            event = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not isinstance(event, dict):
            raise HTTPException(
                status_code=400, detail="Stripe webhook payload must be a JSON object"
            )
        return await asyncio.to_thread(service.reconcile_stripe_webhook, event)

    return router


def _register_revocation_routes(
    router: APIRouter, revocation_store: RevocationStore | None
) -> None:
    if revocation_store is None:
        return

    @router.post("/revocations")
    async def revoke_item(body: RevocationBody) -> dict[str, str | None]:
        await asyncio.to_thread(revocation_store.revoke, body.item_id, reason=body.reason)
        return {"revoked": body.item_id, "reason": body.reason}

    @router.get("/revocations")
    async def list_revocations() -> dict[str, list[str]]:
        items = await asyncio.to_thread(revocation_store.list_revoked)
        return {"revoked_ids": items}


def build_oss_router(
    service: PerkfoldService,
    *,
    revocation_store: RevocationStore | None = None,
) -> APIRouter:
    """Build local OSS REST endpoints for approvals, kill switch, revocations, and CSV export."""
    router = APIRouter(prefix="/oss", tags=["perkfold-oss"])

    @router.post("/approvals")
    async def create_approval(body: ApprovalRequestBody) -> dict[str, Any]:
        rec = await _execute_stripe_endpoint(
            lambda: asyncio.to_thread(
                lambda: service.request_approval(
                    body.agent_id,
                    merchant=body.merchant,
                    domain=body.domain,
                    amount=body.amount,
                    currency=body.currency,
                    idempotency_key=body.idempotency_key,
                    category=body.category,
                    task_id=body.task_id,
                    trust_attestation=body.trust_attestation,
                    webhook_url=body.webhook_url,
                    parent_mandate_jwt=body.parent_mandate_jwt,
                ).model_dump(mode="json")
            )
        )
        return rec

    @router.post("/approvals/{approval_id}/decision")
    async def decide_approval(
        approval_id: str, body: ApprovalDecisionBody
    ) -> dict[str, Any]:
        try:
            rec = await asyncio.to_thread(
                service.resolve_approval,
                approval_id,
                approved=body.approved,
                reason=body.reason,
            )
            return rec.model_dump(mode="json")
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @router.get("/approvals")
    async def list_approvals(
        agent_id: str | None = None, status: str | None = None
    ) -> list[dict[str, Any]]:
        rows = await asyncio.to_thread(
            service.list_approvals, agent_id=agent_id, status=status
        )
        return [r.model_dump(mode="json") for r in rows]

    @router.get("/policies/{agent_id}")
    async def get_policy(agent_id: str) -> dict[str, Any]:
        pol = await asyncio.to_thread(service.get_policy, agent_id)
        return pol.model_dump(mode="json")

    @router.put("/policies/{agent_id}")
    async def put_policy(agent_id: str, policy: SpendPolicy) -> dict[str, Any]:
        updated = policy.model_copy(update={"agent_id": agent_id})
        saved = await asyncio.to_thread(service.upsert_policy, updated)
        return saved.model_dump(mode="json")

    @router.post("/reservations/expire")
    async def expire_reservations() -> dict[str, int]:
        count = await asyncio.to_thread(service.expire_pending_reservations)
        return {"expired": count}

    @router.post("/kill-switch")
    async def set_kill_switch(body: KillSwitchBody) -> dict[str, Any]:
        updated = await asyncio.to_thread(service.set_kill_switch, body.agent_id, body.enabled)
        return {"agent_id": updated.agent_id, "kill_switch": updated.kill_switch}

    @router.get("/transactions/export.csv", response_class=PlainTextResponse)
    async def export_csv(agent_id: str | None = None) -> PlainTextResponse:
        csv_text = await asyncio.to_thread(service.export_transactions_csv, agent_id=agent_id)
        return PlainTextResponse(content=csv_text, media_type="text/csv")

    _register_stripe_routes(router, service)
    _register_revocation_routes(router, revocation_store)
    return router
