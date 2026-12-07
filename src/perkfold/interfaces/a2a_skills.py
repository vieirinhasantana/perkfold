"""A2A skill handler registrations for perkfold-oss."""

from __future__ import annotations

import asyncio
from typing import Any

from core_a2a import A2AServer, InputRequired, TaskEnvelope, TaskRecord

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import PolicyDecision


def register_a2a_skills(a2a: A2AServer, service: PerkfoldService) -> None:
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
            webhook_url=envelope.webhook_url,
        )
        if rec.status == PolicyDecision.PENDING_HUMAN.value:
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
