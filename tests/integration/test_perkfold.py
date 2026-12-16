"""Tests for agent-suite-perkfold-oss."""

import os
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from core_auth import MLDSAKeyPair, TrustAttestationPayload, sign_attestation
from core_ledger import SQLiteLedger, to_micros
from core_x402 import (
    InMemoryFacilitator,
    X402Middleware,
    X402PolicyDeniedError,
    X402RoutePrice,
)
from fastapi import FastAPI

from perkfold import (
    PerkfoldService,
    PerkfoldStore,
    PolicyDecision,
    create_app,
    load_policy_yaml,
)

SAMPLE_POLICY_YAML = """
version: "1.0"
agent_id: "research-agent-01"
currency: "BRL"
limits:
  per_transaction_auto: 50.00
  daily_hard_cap: 300.00
  require_human_above: 50.00
rules:
  allowed_domains:
    - "api.huntline.dev"
    - "stripe.com"
  blocked_categories:
    - "gambling"
    - "crypto_unverified"
  optional_trust_badge:
    enabled: true
    min_level: "verified-spend-v1"
    boosted_auto_limit: 150.00
kill_switch: false
"""


def test_policy_yaml_parsing_and_trust_badge_boost() -> None:
    policy = load_policy_yaml(SAMPLE_POLICY_YAML)
    trust_keys = MLDSAKeyPair.generate()
    ledger = SQLiteLedger(":memory:")
    store = PerkfoldStore(":memory:")
    service = PerkfoldService(
        ledger=ledger,
        store=store,
        default_policy=policy,
        trust_public_key=trust_keys,
    )

    # Blocked category -> denied
    cat_denied = service.check_policy(
        "research-agent-01",
        merchant="casino",
        domain="api.huntline.dev",
        amount="10.00",
        currency="BRL",
        category="gambling",
    )
    assert cat_denied.decision == PolicyDecision.DENIED

    # Unlisted domain -> denied
    dom_denied = service.check_policy(
        "research-agent-01",
        merchant="evil",
        domain="evil.example",
        amount="10.00",
        currency="BRL",
    )
    assert dom_denied.decision == PolicyDecision.DENIED

    # 120 BRL without badge -> pending_human
    no_badge = service.check_policy(
        "research-agent-01",
        merchant="huntline",
        domain="sub.api.huntline.dev",
        amount="120.00",
        currency="BRL",
    )
    assert no_badge.decision == PolicyDecision.PENDING_HUMAN

    # With valid Classloom trust attestation -> auto-approved up to 150 BRL
    now = datetime.now(UTC)
    badge_jwt = sign_attestation(
        TrustAttestationPayload(
            attestation_id="att-1",
            agent_id="research-agent-01",
            agent_card_hash="h1",
            suite_id="safe-spend-agent-v1",
            level="verified-spend-v1",
            score=95.0,
            issued_at=now,
            expires_at=now + timedelta(days=7),
        ),
        trust_keys,
    )
    with_badge = service.check_policy(
        "research-agent-01",
        merchant="huntline",
        domain="api.huntline.dev",
        amount="120.00",
        currency="BRL",
        trust_attestation=badge_jwt,
    )
    assert with_badge.decision == PolicyDecision.APPROVED
    assert with_badge.trust_badge_applied is True
    ledger.close()
    store.close()


def test_parallel_approvals_never_exceed_daily_hard_cap() -> None:
    policy = load_policy_yaml(SAMPLE_POLICY_YAML)
    ledger = SQLiteLedger(":memory:")
    store = PerkfoldStore(":memory:")
    service = PerkfoldService(ledger=ledger, store=store, default_policy=policy)

    def submit(idx: int) -> str:
        rec = service.request_approval(
            "research-agent-01",
            merchant="stripe",
            domain="stripe.com",
            amount="100.00",
            currency="BRL",
            idempotency_key=f"parallel-{idx}",
        )
        return rec.status

    with ThreadPoolExecutor(max_workers=6) as pool:
        statuses = list(pool.map(submit, range(6)))

    assert statuses.count(PolicyDecision.PENDING_HUMAN.value) == 3
    assert statuses.count(PolicyDecision.DENIED.value) == 3
    assert service.get_budget("research-agent-01")["pending_micros"] == to_micros("300.00")
    ledger.close()
    store.close()


@pytest.mark.skipif(
    not os.getenv("PERKFOLD_LIVE_X402_URL"),
    reason="set PERKFOLD_LIVE_X402_URL to exercise a real x402 endpoint",
)
async def test_live_x402_price_and_payee_guard_opt_in() -> None:
    class _NeverSignSettler:
        def __init__(self) -> None:
            self.attempts = 0

        async def settle(self, requirement: object) -> object:
            self.attempts += 1
            raise AssertionError(f"Signing must never run on denied 402: {requirement}")

    url = os.environ["PERKFOLD_LIVE_X402_URL"]
    domain = os.environ.get("PERKFOLD_LIVE_X402_DOMAIN", "")
    policy = load_policy_yaml(
        SAMPLE_POLICY_YAML.replace("api.huntline.dev", domain)
        if domain
        else SAMPLE_POLICY_YAML
    )
    never_sign = _NeverSignSettler()
    app = create_app(
        policy=policy,
        x402_settler=never_sign,  # type: ignore[arg-type]
        admin_secret="test-admin-secret",
    )
    service: PerkfoldService = app.state.service
    try:
        with pytest.raises(X402PolicyDeniedError):
            await service.pay_x402(
                "research-agent-01", url=url, idempotency_key="live-x402-guard"
            )
        assert never_sign.attempts == 0
    finally:
        await app.state.container.aclose()


async def test_perkfold_x402_mpp_kill_switch_and_mcp_a2a() -> None:
    policy = load_policy_yaml(SAMPLE_POLICY_YAML)
    facilitator = InMemoryFacilitator(payer_address="research-agent-01")

    paid_api = FastAPI()
    paid_api.add_middleware(
        X402Middleware,
        routes=[
            X402RoutePrice(
                path="/cheap",
                method="GET",
                amount_micros=to_micros("10.00"),
                pay_to="huntline-wallet",
                asset="BRL",
            ),
            X402RoutePrice(
                path="/too-much",
                method="GET",
                amount_micros=to_micros("200.00"),
                pay_to="huntline-wallet",
                asset="BRL",
            ),
        ],
        verifier=facilitator,
    )

    @paid_api.get("/cheap")
    async def cheap() -> dict[str, str]:
        return {"data": "ok"}

    @paid_api.get("/too-much")
    async def too_much() -> dict[str, str]:
        return {"data": "expensive"}

    app = create_app(
        policy=policy,
        x402_settler=facilitator,
        x402_transport=httpx.ASGITransport(app=paid_api),
        admin_secret="test-admin-secret",
    )
    service: PerkfoldService = app.state.service

    # 1. x402 payment under auto limit succeeds and records receipt
    res = await service.pay_x402(
        "research-agent-01",
        url="https://api.huntline.dev/cheap",
        idempotency_key="x402-1",
        task_id="task-77",
    )
    assert res["paid"] is True
    assert res["status_code"] == 200
    assert res["receipt_hash"]

    # 2. x402 above auto limit is denied before settlement
    with pytest.raises(X402PolicyDeniedError):
        await service.pay_x402(
            "research-agent-01",
            url="https://api.huntline.dev/too-much",
            idempotency_key="x402-2",
        )

    # 2b. x402 on a domain outside allowed_domains is denied before signing
    with pytest.raises(X402PolicyDeniedError):
        await service.pay_x402(
            "research-agent-01",
            url="https://evil.example/cheap",
            idempotency_key="x402-evil-domain",
        )

    with pytest.raises(ValueError, match="Unsupported x402 target URL"):
        await service.pay_x402(
            "research-agent-01",
            url="file:///etc/passwd",
            idempotency_key="x402-bad-scheme",
        )

    # 3. MPP session lifecycle + kill switch blocks open session
    sess = service.open_mpp_session(
        "research-agent-01",
        merchant="huntline",
        domain="api.huntline.dev",
        max_amount="40.00",
        currency="BRL",
        idempotency_key="mpp-1",
    )
    charged = service.charge_mpp_session(sess.id, amount="12.50")
    assert charged.spent_micros == to_micros("12.50")

    service.set_kill_switch("research-agent-01", True)
    with pytest.raises(PermissionError, match="Kill switch"):
        service.charge_mpp_session(sess.id, amount="5.00")

    closed = service.close_mpp_session(sess.id)
    assert closed["session"]["status"] == "closed"
    assert closed["receipt_hash"]

    service.set_kill_switch("research-agent-01", False)

    # 4. MCP tool call + CSV export + A2A InputRequired flow
    mcp_headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "X-Agent-Id": "research-agent-01",
    }
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        mcp_resp = await client.post(
            "/mcp",
            headers=mcp_headers,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "perkfold_get_budget", "arguments": {}},
            },
        )
        assert mcp_resp.status_code == 200
        budget = mcp_resp.json()["result"]["structuredContent"]
        assert budget["settled_micros"] == to_micros("22.50")

        admin_headers = {"Authorization": "Bearer test-admin-secret"}
        csv_resp = await client.get(
            "/oss/transactions/export.csv?agent_id=research-agent-01",
            headers=admin_headers,
        )
        assert csv_resp.status_code == 200
        assert "x402" in csv_resp.text
        assert "mpp" in csv_resp.text

        # A2A request-approval -> input-required -> decision -> issue credential
        a2a_task = (
            await client.post(
                "/a2a/tasks",
                json={
                    "caller_agent_id": "research-agent-01",
                    "skill_id": "request-approval",
                    "idempotency_key": "a2a-apr-1",
                    "input": {
                        "merchant": "stripe",
                        "domain": "stripe.com",
                        "amount": "80.00",
                        "currency": "BRL",
                    },
                },
            )
        ).json()
        assert a2a_task["state"] == "input-required"
        approval_id = a2a_task["output"]["approval_id"]

        decided = (
            await client.post(
                f"/oss/approvals/{approval_id}/decision",
                json={"approved": True, "reason": "ok"},
                headers=admin_headers,
            )
        ).json()
        assert decided["status"] == "approved"
        assert decided["mandate_jwt"]

        cred_resp = (
            await client.post(
                "/a2a/tasks",
                json={
                    "caller_agent_id": "research-agent-01",
                    "skill_id": "issue-credential",
                    "idempotency_key": "cred-1",
                    "input": {"approval_id": approval_id},
                },
            )
        ).json()
        assert cred_resp["state"] == "completed"
        assert cred_resp["output"]["acp_payload"]["protocol"] == "acp"



async def test_concurrent_async_a2a_mcp_and_http_respect_daily_cap() -> None:
    import asyncio

    policy = load_policy_yaml(SAMPLE_POLICY_YAML)
    app = create_app(policy=policy, admin_secret="test-admin-secret")
    service: PerkfoldService = app.state.service

    mcp_headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "X-Agent-Id": "research-agent-01",
    }

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 5 concurrent A2A approvals of 80.00 BRL against 300.00 BRL daily cap + parallel CSV/MCP
        tasks = [
            client.post(
                "/a2a/tasks",
                json={
                    "caller_agent_id": "research-agent-01",
                    "skill_id": "request-approval",
                    "idempotency_key": f"async-cap-{i}",
                    "input": {
                        "merchant": "stripe",
                        "domain": "stripe.com",
                        "amount": "80.00",
                        "currency": "BRL",
                    },
                },
            )
            for i in range(5)
        ]
        tasks.append(
            client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 9,
                    "method": "tools/call",
                    "params": {"name": "perkfold_get_budget", "arguments": {}},
                },
            )
        )
        tasks.append(
            client.get(
                "/oss/transactions/export.csv?agent_id=research-agent-01",
                headers={"Authorization": "Bearer test-admin-secret"},
            )
        )

        responses = await asyncio.gather(*tasks)
        assert service.get_budget("research-agent-01")["pending_micros"] == to_micros("240.00")

    a2a_bodies = [r.json() for r in responses[:5]]
    a2a_states = [b["state"] for b in a2a_bodies]
    assert a2a_states.count("input-required") == 3
    assert a2a_states.count("completed") == 2
    denied_statuses = [
        b["output"]["status"] for b in a2a_bodies if b["state"] == "completed"
    ]
    assert denied_statuses == ["denied", "denied"]
    assert responses[5].status_code == 200
    assert responses[6].status_code == 200
