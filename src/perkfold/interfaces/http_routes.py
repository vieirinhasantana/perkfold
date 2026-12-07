"""Local OSS REST endpoints for perkfold-oss."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException
from fastapi.responses import PlainTextResponse

from perkfold.application.service import PerkfoldService
from perkfold.interfaces.schemas import ApprovalDecisionBody, KillSwitchBody


def build_oss_router(service: PerkfoldService) -> APIRouter:
    """Build local OSS REST endpoints for human approvals, kill switch, and CSV export."""
    router = APIRouter(prefix="/oss", tags=["perkfold-oss"])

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

    @router.post("/kill-switch")
    async def set_kill_switch(body: KillSwitchBody) -> dict[str, Any]:
        updated = await asyncio.to_thread(service.set_kill_switch, body.agent_id, body.enabled)
        return {"agent_id": updated.agent_id, "kill_switch": updated.kill_switch}

    @router.get("/transactions/export.csv", response_class=PlainTextResponse)
    async def export_csv(agent_id: str | None = None) -> PlainTextResponse:
        csv_text = await asyncio.to_thread(service.export_transactions_csv, agent_id=agent_id)
        return PlainTextResponse(content=csv_text, media_type="text/csv")

    return router
