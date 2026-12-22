"""A2A webhook notification adapter for pending human spend approvals."""

from __future__ import annotations

from datetime import UTC, datetime

import httpx
from core_a2a import TaskRecord, TaskState, TaskTransition, WebhookDispatcher, uuid7
from core_auth import MLDSAKeyPair

from perkfold.domain.entities import ApprovalRecord
from perkfold.infrastructure.gateways.ssrf_guard import assert_safe_outbound_url


class A2AApprovalNotifier:
    """Dispatches INPUT_REQUIRED A2A TaskRecord webhooks when human approval is needed."""

    def __init__(
        self,
        *,
        webhook_dispatcher: WebhookDispatcher | None = None,
        hmac_secret: str | None = None,
        signing_key: MLDSAKeyPair | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._enforce_dns = transport is None and webhook_dispatcher is None
        self._dispatcher = webhook_dispatcher or WebhookDispatcher(
            hmac_secret=hmac_secret,
            signing_key=signing_key,
            transport=transport,
        )

    async def aclose(self) -> None:
        """Close the underlying WebhookDispatcher HTTP client if supported."""
        aclose = getattr(self._dispatcher, "aclose", None)
        if callable(aclose):
            await aclose()

    async def notify_pending_approval(
        self, record: ApprovalRecord, *, target_url: str
    ) -> bool:
        """Send an A2A INPUT_REQUIRED webhook payload to notify a human approver."""
        assert_safe_outbound_url(
            target_url,
            resolve_dns=self._enforce_dns,
            error_cls=ValueError,
            label="webhook",
        )
        now = datetime.now(UTC)
        task = TaskRecord(
            task_id=record.task_id or uuid7(),
            context_id=record.id,
            caller_agent_id=record.agent_id,
            skill_id="request-approval",
            state=TaskState.INPUT_REQUIRED,
            input={
                "approval_id": record.id,
                "agent_id": record.agent_id,
                "merchant": record.merchant,
                "domain": record.domain,
                "category": record.category,
                "amount_micros": record.amount_micros,
                "currency": record.currency,
                "reservation_id": record.reservation_id,
            },
            webhook_url=target_url,
            history=[
                TaskTransition(
                    from_state=None,
                    to_state=TaskState.INPUT_REQUIRED,
                    timestamp=now,
                    reason=record.reason,
                )
            ],
            created_at=now,
            updated_at=now,
        )
        return await self._dispatcher.dispatch(task)
