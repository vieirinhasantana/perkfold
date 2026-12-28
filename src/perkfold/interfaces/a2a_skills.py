"""A2A skill handler registrations for perkfold-oss."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from core_a2a import A2AServer, InputRequired, TaskEnvelope, TaskRecord

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import PolicyDecision
from perkfold.domain.ports import ApprovalNotifier
from perkfold.infrastructure.gateways.ssrf_guard import assert_safe_outbound_url

logger = logging.getLogger(__name__)


def _resolve_a2a_context_id(envelope: TaskEnvelope) -> str:
    raw = envelope.input.get("context_id") or envelope.context_id
    return str(raw).strip() if raw else ""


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
            context_id=_resolve_a2a_context_id(envelope),
            allow_repeat=bool(envelope.input.get("allow_repeat", False)),
            request_nonce=envelope.input.get("request_nonce"),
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
            agent_id=envelope.caller_agent_id,
        )
        return sess.model_dump(mode="json")

    @a2a.skill(
        id="close-mpp-session",
        name="Close MPP Session",
        description="Close an MPP session, settling spend and releasing unused budget.",
    )
    async def close_mpp_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        return await asyncio.to_thread(
            service.close_mpp_session,
            str(envelope.input["session_id"]),
            agent_id=envelope.caller_agent_id,
        )


def _register_universal_skills(a2a: A2AServer, service: PerkfoldService) -> None:
    @a2a.skill(
        id="list-rails",
        name="List Payment Rails",
        description="List all configured payment rails and supported currencies.",
    )
    async def list_rails_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        del envelope, task
        return {"rails": await asyncio.to_thread(service.list_rails)}

    @a2a.skill(
        id="pay",
        name="Pay via Connector Rail",
        description="Authorize spend and settle through any registered payment connector rail.",
        require_idempotency=True,
    )
    async def universal_pay_skill(envelope: TaskEnvelope, task: TaskRecord) -> dict[str, Any]:
        raw_params = envelope.input.get("params")
        params = raw_params if isinstance(raw_params, dict) else None
        return await service.pay(
            envelope.caller_agent_id,
            rail=str(envelope.input["rail"]),
            amount=str(envelope.input["amount"]),
            currency=str(envelope.input["currency"]),
            recipient=str(envelope.input["recipient"]),
            domain=str(envelope.input["domain"]),
            idempotency_key=str(envelope.idempotency_key),
            category=str(envelope.input.get("category", "")),
            description=envelope.input.get("description"),
            params=params,
            task_id=task.task_id,
            context_id=_resolve_a2a_context_id(envelope),
            allow_repeat=bool(envelope.input.get("allow_repeat", False)),
            request_nonce=envelope.input.get("request_nonce"),
            trust_attestation=envelope.trust_attestation,
            approval_id=envelope.input.get("approval_id"),
            ap2_mandate_jwt=envelope.input.get("ap2_mandate_jwt"),
            tool_name=str(envelope.input.get("tool_name", "")),
            merchant_class=str(envelope.input.get("merchant_class", "")),
            environment=str(envelope.input.get("environment", "")),
            agent_group=str(envelope.input.get("agent_group", "")),
            final_sale=bool(envelope.input.get("final_sale", False)),
            dry_run=bool(envelope.input.get("dry_run", False)),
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
        if "approved" in envelope.input:
            raise PermissionError(
                "Approval decisions require admin control-plane authentication "
                "(/admin/approve or /admin/deny)."
            )

        if envelope.webhook_url:
            assert_safe_outbound_url(
                envelope.webhook_url,
                resolve_dns=False,
                error_cls=ValueError,
                label="webhook",
            )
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
            context_id=_resolve_a2a_context_id(envelope),
            allow_repeat=bool(envelope.input.get("allow_repeat", False)),
            request_nonce=envelope.input.get("request_nonce"),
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

    _register_payment_skills(a2a, service)
    _register_universal_skills(a2a, service)
