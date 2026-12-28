"""Local OSS REST endpoints for perkfold-oss."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

from core_auth import RevocationStore
from core_ledger import IdempotencyConflictError, InsufficientBudgetError
from core_mcp import MCPAuthContext, TokenVerifier
from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import (
    DuplicateIntentWindowError,
    HoldExpiredInsufficientBudgetError,
    IdempotencyMismatchError,
    PolicyChangedReapprovalRequiredError,
    SpendPolicy,
)
from perkfold.domain.ports import ConnectorExecutionError, CryptoGatewayError, StripeGatewayError
from perkfold.infrastructure.gateways.ssrf_guard import assert_safe_outbound_url
from perkfold.infrastructure.gateways.stripe_gateway import verify_stripe_webhook_signature
from perkfold.interfaces.admin_middleware import verify_admin_authorization
from perkfold.interfaces.schemas import (
    AdminDecisionBody,
    ApprovalDecisionBody,
    ApprovalRequestBody,
    KillSwitchBody,
    RevocationBody,
    UniversalPaymentBody,
)


def _extract_credential(authorization: str | None, x_api_key: str | None) -> str | None:
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
        if token:
            return token
    return (x_api_key or "").strip() or None


def _admin_guard(admin_secret: str | None) -> Callable[..., Awaitable[None]]:
    cleaned_secret = (admin_secret or "").strip() or None

    async def require_admin(request: Request) -> None:
        if getattr(request.state, "perkfold_admin_authenticated", False):
            return
        if verify_admin_authorization(request.headers.get("authorization"), cleaned_secret):
            return
        raise HTTPException(
            status_code=401,
            detail="Admin authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return require_admin


async def _resolve_approval_or_http_error(
    service: PerkfoldService,
    approval_id: str,
    *,
    approved: bool,
    reason: str | None,
) -> dict[str, Any]:
    try:
        rec = await asyncio.to_thread(
            service.resolve_approval,
            approval_id,
            approved=approved,
            reason=reason,
        )
        return rec.model_dump(mode="json")
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except (
        HoldExpiredInsufficientBudgetError,
        PolicyChangedReapprovalRequiredError,
    ) as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
            headers={"X-Perkfold-Error-Code": exc.code},
        ) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


def _agent_guard(
    token_verifier: TokenVerifier | None, *, require_auth: bool
) -> Callable[..., Awaitable[MCPAuthContext | None]]:
    async def require_agent(
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None),
    ) -> MCPAuthContext | None:
        credential = _extract_credential(authorization, x_api_key)
        if not require_auth:
            if credential is not None and token_verifier is not None:
                return await token_verifier.verify_token(credential)
            return None
        if credential is None or token_verifier is None:
            raise HTTPException(
                status_code=401,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Bearer"},
            )
        verified = await token_verifier.verify_token(credential)
        if verified is None:
            raise HTTPException(
                status_code=401,
                detail="Token verification failed",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return verified

    return require_agent


def _enforce_agent_scope(
    auth: MCPAuthContext | None, requested_agent_id: str | None
) -> str | None:
    if auth is None or not auth.agent_id:
        return requested_agent_id
    auth_agent = auth.agent_id.strip()
    if (
        requested_agent_id is not None
        and requested_agent_id.strip()
        and requested_agent_id.strip() != auth_agent
    ):
        raise HTTPException(
            status_code=403,
            detail=(
                f"Authenticated agent {auth_agent!r} is not allowed to act as "
                f"{requested_agent_id!r}"
            ),
        )
    return auth_agent

_STRIPE_HTTP_STATUS_MAP: tuple[tuple[type[Exception], int], ...] = (
    (IdempotencyConflictError, 409),
    (PermissionError, 403),
    (KeyError, 404),
    (ValueError, 400),
    (InsufficientBudgetError, 402),
    (StripeGatewayError, 502),
    (CryptoGatewayError, 502),
    (ConnectorExecutionError, 502),
    (RuntimeError, 503),
)


async def _execute_stripe_endpoint(call: Callable[[], Awaitable[dict[str, Any]]]) -> dict[str, Any]:
    try:
        return await call()
    except (
        IdempotencyMismatchError,
        DuplicateIntentWindowError,
        PolicyChangedReapprovalRequiredError,
    ) as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc),
            headers={"X-Perkfold-Error-Code": exc.code},
        ) from exc
    except Exception as exc:
        for exc_type, status_code in _STRIPE_HTTP_STATUS_MAP:
            if isinstance(exc, exc_type):
                raise HTTPException(status_code=status_code, detail=str(exc)) from exc
        raise


def _register_payment_rail_routes(
    router: APIRouter,
    service: PerkfoldService,
    *,
    agent_guard: Callable[..., Awaitable[MCPAuthContext | None]],
) -> None:
    agent_dep = Depends(agent_guard)

    @router.get("/rails", dependencies=[agent_dep])
    async def list_payment_rails() -> dict[str, list[dict[str, Any]]]:
        return {"rails": await asyncio.to_thread(service.list_rails)}

    @router.post("/payments")
    async def create_universal_payment(
        body: UniversalPaymentBody,
        auth: MCPAuthContext | None = agent_dep,
    ) -> dict[str, Any]:
        effective_agent_id = _enforce_agent_scope(auth, body.agent_id) or body.agent_id
        return await _execute_stripe_endpoint(
            lambda: service.pay(
                effective_agent_id,
                rail=body.rail,
                amount=body.amount,
                currency=body.currency,
                recipient=body.recipient,
                domain=body.domain,
                idempotency_key=body.idempotency_key,
                category=body.category,
                description=body.description,
                params=body.params,
                task_id=body.task_id,
                context_id=body.context_id,
                allow_repeat=body.allow_repeat,
                request_nonce=body.request_nonce,
                trust_attestation=body.trust_attestation,
                approval_id=body.approval_id,
                ap2_mandate_jwt=body.ap2_mandate_jwt,
                tool_name=body.tool_name,
                merchant_class=body.merchant_class,
                environment=body.environment,
                agent_group=body.agent_group,
                final_sale=body.final_sale,
                dry_run=body.dry_run,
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
    router: APIRouter,
    revocation_store: RevocationStore | None,
    *,
    admin_guard: Callable[..., Awaitable[None]],
) -> None:
    if revocation_store is None:
        return

    @router.post("/revocations", dependencies=[Depends(admin_guard)])
    async def revoke_item(body: RevocationBody) -> dict[str, str | None]:
        await asyncio.to_thread(revocation_store.revoke, body.item_id, reason=body.reason)
        return {"revoked": body.item_id, "reason": body.reason}

    @router.get("/revocations", dependencies=[Depends(admin_guard)])
    async def list_revocations() -> dict[str, list[str]]:
        items = await asyncio.to_thread(revocation_store.list_revoked)
        return {"revoked_ids": items}


def build_oss_router(
    service: PerkfoldService,
    *,
    revocation_store: RevocationStore | None = None,
    admin_secret: str | None = None,
    require_auth: bool = False,
    token_verifier: TokenVerifier | None = None,
) -> APIRouter:
    """Build local OSS REST endpoints for approvals, kill switch, revocations, and CSV export."""
    router = APIRouter(prefix="/oss", tags=["perkfold-oss"])
    admin_guard = _admin_guard(admin_secret)
    agent_guard = _agent_guard(token_verifier, require_auth=require_auth)

    agent_dep = Depends(agent_guard)

    @router.post("/approvals")
    async def create_approval(
        body: ApprovalRequestBody,
        auth: MCPAuthContext | None = agent_dep,
    ) -> dict[str, Any]:
        effective_agent_id = _enforce_agent_scope(auth, body.agent_id) or body.agent_id
        if body.webhook_url:
            try:
                assert_safe_outbound_url(
                    body.webhook_url, resolve_dns=False, error_cls=ValueError, label="webhook"
                )
            except ValueError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        rec = await _execute_stripe_endpoint(
            lambda: asyncio.to_thread(
                lambda: service.request_approval(
                    effective_agent_id,
                    merchant=body.merchant,
                    domain=body.domain,
                    amount=body.amount,
                    currency=body.currency,
                    idempotency_key=body.idempotency_key,
                    category=body.category,
                    task_id=body.task_id,
                    context_id=body.context_id,
                    allow_repeat=body.allow_repeat,
                    request_nonce=body.request_nonce,
                    trust_attestation=body.trust_attestation,
                    webhook_url=body.webhook_url,
                    parent_mandate_jwt=body.parent_mandate_jwt,
                ).model_dump(mode="json")
            )
        )
        return rec

    @router.post("/approvals/{approval_id}/decision", dependencies=[Depends(admin_guard)])
    async def decide_approval(
        approval_id: str, body: ApprovalDecisionBody
    ) -> dict[str, Any]:
        return await _resolve_approval_or_http_error(
            service, approval_id, approved=body.approved, reason=body.reason
        )

    @router.get("/approvals")
    async def list_approvals(
        agent_id: str | None = None,
        status: str | None = None,
        auth: MCPAuthContext | None = agent_dep,
    ) -> list[dict[str, Any]]:
        scoped_agent_id = _enforce_agent_scope(auth, agent_id)
        rows = await asyncio.to_thread(
            service.list_approvals, agent_id=scoped_agent_id, status=status
        )
        return [r.model_dump(mode="json") for r in rows]

    @router.get("/policies/{agent_id}", dependencies=[Depends(admin_guard)])
    async def get_policy(agent_id: str) -> dict[str, Any]:
        pol = await asyncio.to_thread(service.get_policy, agent_id)
        return pol.model_dump(mode="json")

    @router.put("/policies/{agent_id}", dependencies=[Depends(admin_guard)])
    async def put_policy(agent_id: str, policy: SpendPolicy) -> dict[str, Any]:
        updated = policy.model_copy(update={"agent_id": agent_id})
        saved = await asyncio.to_thread(service.upsert_policy, updated)
        return saved.model_dump(mode="json")

    @router.post("/reservations/expire", dependencies=[Depends(admin_guard)])
    async def expire_reservations() -> dict[str, int]:
        count = await asyncio.to_thread(service.expire_pending_reservations)
        return {"expired": count}

    @router.post("/kill-switch", dependencies=[Depends(admin_guard)])
    async def set_kill_switch(body: KillSwitchBody) -> dict[str, Any]:
        updated = await asyncio.to_thread(service.set_kill_switch, body.agent_id, body.enabled)
        return {"agent_id": updated.agent_id, "kill_switch": updated.kill_switch}

    @router.get(
        "/transactions/export.csv",
        response_class=PlainTextResponse,
        dependencies=[Depends(admin_guard)],
    )
    async def export_csv(agent_id: str | None = None) -> PlainTextResponse:
        csv_text = await asyncio.to_thread(service.export_transactions_csv, agent_id=agent_id)
        return PlainTextResponse(content=csv_text, media_type="text/csv")

    _register_payment_rail_routes(router, service, agent_guard=agent_guard)
    _register_revocation_routes(
        router, revocation_store, admin_guard=admin_guard
    )
    return router


def build_admin_router(
    service: PerkfoldService, *, admin_secret: str | None
) -> APIRouter:
    """Build explicit /admin control-plane endpoints guarded by PERKFOLD_ADMIN_SECRET."""
    router = APIRouter(prefix="/admin", tags=["perkfold-admin"])
    admin_guard = _admin_guard(admin_secret)

    @router.post("/approve", dependencies=[Depends(admin_guard)])
    async def approve(body: AdminDecisionBody) -> dict[str, Any]:
        return await _resolve_approval_or_http_error(
            service, body.approval_id, approved=True, reason=body.reason
        )

    @router.post("/deny", dependencies=[Depends(admin_guard)])
    async def deny(body: AdminDecisionBody) -> dict[str, Any]:
        return await _resolve_approval_or_http_error(
            service, body.approval_id, approved=False, reason=body.reason
        )

    @router.put("/policy", dependencies=[Depends(admin_guard)])
    async def put_policy(policy: SpendPolicy) -> dict[str, Any]:
        saved = await asyncio.to_thread(service.upsert_policy, policy)
        return saved.model_dump(mode="json")

    @router.post("/kill-switch", dependencies=[Depends(admin_guard)])
    async def set_kill_switch(body: KillSwitchBody) -> dict[str, Any]:
        updated = await asyncio.to_thread(service.set_kill_switch, body.agent_id, body.enabled)
        return {"agent_id": updated.agent_id, "kill_switch": updated.kill_switch}

    return router
