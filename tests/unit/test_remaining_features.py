"""Unit/integration tests for remaining Perkfold spec features."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

import httpx
import pytest
from core_a2a import WebhookDispatcher

from perkfold import PolicyLimits, PolicyRules, SpendPolicy, create_app
from perkfold.infrastructure.gateways.approval_notifier import A2AApprovalNotifier

_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


async def test_perkfold_ap2_chaining_revocation_and_idempotent_credential() -> None:
    app = create_app(
        policy=SpendPolicy(
            agent_id="chain-agent",
            rules=PolicyRules(allowed_domains=["api.example.com"]),
        )
    )
    svc = app.state.service
    rev_store = app.state.revocation_store

    intent = svc.issue_intent_mandate(
        "chain-agent",
        max_amount="40.00",
        currency="USD",
        allowed_domains=["api.example.com"],
    )
    assert intent["mandate_type"] == "intent"

    cart = svc.issue_cart_mandate(
        "chain-agent",
        merchant="API Store",
        domain="api.example.com",
        amount="25.00",
        currency="USD",
        parent_intent_jwt=intent["ap2_mandate_jwt"],
    )
    assert cart["mandate_type"] == "cart"
    assert cart["parent_mandate_hash"] == intent["mandate_hash"]

    # Exceeding parent cart cap -> denied approval
    over_cap = svc.request_approval(
        "chain-agent",
        merchant="API Store",
        domain="api.example.com",
        amount="30.00",
        currency="USD",
        idempotency_key="apr-over-1",
        parent_mandate_jwt=cart["ap2_mandate_jwt"],
    )
    assert over_cap.status == "denied"
    assert "cap" in over_cap.reason.lower()

    # Within cart cap -> approved with chained payment mandate
    ok_apr = svc.request_approval(
        "chain-agent",
        merchant="API Store",
        domain="api.example.com",
        amount="20.00",
        currency="USD",
        idempotency_key="apr-ok-1",
        parent_mandate_jwt=cart["ap2_mandate_jwt"],
    )
    assert ok_apr.status == "approved"
    assert ok_apr.mandate_jwt is not None

    # Idempotent issue_credential does not crash on re-call
    cred1 = svc.issue_credential(
        "chain-agent", idempotency_key="cred-k1", approval_id=ok_apr.id
    )
    cred2 = svc.issue_credential(
        "chain-agent", idempotency_key="cred-k1", approval_id=ok_apr.id
    )
    assert cred1["mandate_id"] == cred2["mandate_id"]

    # Revoking mandate blocks credential issuance
    rev_store.revoke(cred1["mandate_id"], reason="compromised")
    with pytest.raises((PermissionError, Exception)):
        svc.issue_credential("chain-agent", idempotency_key="cred-k2", approval_id=ok_apr.id)

    await app.state.container.aclose()


async def test_perkfold_rest_ops_mpp_x402_a2a_and_approval_webhook() -> None:
    webhook_payloads: list[dict[str, Any]] = []

    def mock_http(request: httpx.Request) -> httpx.Response:
        if "hooks.example.com" in str(request.url):
            webhook_payloads.append({"url": str(request.url), "body": request.content})
            return httpx.Response(200, json={"received": True})
        return httpx.Response(200, json={"paid_resource": "ok"})

    transport = httpx.MockTransport(mock_http)
    notifier = A2AApprovalNotifier(
        webhook_dispatcher=WebhookDispatcher(transport=transport, allow_private_hosts=True)
    )
    policy = SpendPolicy(
        agent_id="ops-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="25.00",
            daily_hard_cap="200.00",
            require_human_above="25.00",
        ),
        rules=PolicyRules(allowed_domains=["api.example.com", "hooks.example.com"]),
    )
    app = create_app(
        policy=policy,
        approval_notifier=notifier,
        approval_webhook_url="https://hooks.example.com/approvals",
        x402_transport=transport,
        admin_secret="test-admin-secret",
    )

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 1. Trigger pending_human via MCP and confirm webhook dispatch
        mcp_apr = await client.post(
            "/mcp",
            headers=_MCP_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_request_approval",
                    "arguments": {
                        "merchant": "Big Vendor",
                        "domain": "api.example.com",
                        "amount": "50.00",
                        "currency": "USD",
                        "idempotency_key": "apr-human-1",
                    },
                },
            },
        )
        assert mcp_apr.status_code == 200
        assert len(webhook_payloads) == 1

        # 2. List approvals via REST
        listed = await client.get("/oss/approvals?agent_id=ops-agent&status=pending_human")
        assert listed.status_code == 200
        assert len(listed.json()) == 1

        # 3. Get and update policy dynamically via REST
        admin_headers = {"Authorization": "Bearer test-admin-secret"}
        pol_get = await client.get("/oss/policies/ops-agent", headers=admin_headers)
        assert pol_get.status_code == 200
        updated_pol = pol_get.json()
        updated_pol["limits"]["daily_hard_cap"] = 500.0
        pol_put = await client.put(
            "/oss/policies/ops-agent", json=updated_pol, headers=admin_headers
        )
        assert pol_put.status_code == 200
        assert Decimal(str(pol_put.json()["limits"]["daily_hard_cap"])) == Decimal("500.00")

        # 4. A2A MPP open -> MCP charge -> A2A close
        open_res = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "ops-agent",
                "skill_id": "open-mpp-session",
                "idempotency_key": "mpp-a2a-1",
                "input": {
                    "merchant": "StreamAPI",
                    "domain": "api.example.com",
                    "max_amount": "15.00",
                    "currency": "USD",
                },
            },
        )
        assert open_res.status_code == 200
        sess_id = open_res.json()["output"]["id"]

        charge_mcp = await client.post(
            "/mcp",
            headers=_MCP_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_charge_mpp_session",
                    "arguments": {"session_id": sess_id, "amount": "4.00"},
                },
            },
        )
        assert charge_mcp.status_code == 200

        close_res = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "ops-agent",
                "skill_id": "close-mpp-session",
                "input": {"session_id": sess_id},
            },
        )
        assert close_res.status_code == 200
        assert close_res.json()["output"]["session"]["spent_micros"] == 4_000_000

        # 5. A2A pay-x402 skill (plain 200 target)
        x402_res = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "ops-agent",
                "skill_id": "pay-x402",
                "idempotency_key": "x402-a2a-1",
                "input": {"url": "https://api.example.com/resource"},
            },
        )
        assert x402_res.status_code == 200
        assert x402_res.json()["output"]["status_code"] == 200

        # 6. Expire past reservation via REST
        app.state.ledger.reserve(
            agent_id="ops-agent",
            amount_micros=1_000_000,
            currency="USD",
            idempotency_key="exp-hold-1",
            expires_at=datetime.now(UTC) - timedelta(minutes=5),
        )
        exp_resp = await client.post(
            "/oss/reservations/expire",
            headers={"Authorization": "Bearer test-admin-secret"},
        )
        assert exp_resp.status_code == 200
        assert exp_resp.json()["expired"] >= 1
