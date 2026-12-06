"""HTTP request/response DTO schemas for perkfold-oss."""

from __future__ import annotations

from pydantic import BaseModel


class ApprovalDecisionBody(BaseModel):
    """Payload for POST /oss/approvals/{approval_id}/decision."""

    approved: bool
    reason: str | None = None


class KillSwitchBody(BaseModel):
    """Payload for POST /oss/kill-switch."""

    agent_id: str
    enabled: bool
