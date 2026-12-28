"""Regression tests for the 4 Perkfold security audit fixes.

Covers:
1. [HIGH] Cross-agent impersonation / IDOR protection on REST `/oss/*` routes.
2. [HIGH] Owner (`agent_id`) enforcement on `charge_mpp_session` and `close_mpp_session`
   across service, MCP, and A2A layers.
3. [MEDIUM] Anti-SSRF URL validation, pre-flight `allowed_domains` + `kill_switch` checks,
   and cross-host redirect blocking in `perkfold_pay_x402`.
4. [MEDIUM] Fail-closed `allowed_domains` behavior in `PolicyEngine` / `domain_matches`.
"""

from __future__ import annotations

import httpx
import pytest
from core_mcp import MCPAuthContext
from core_x402 import X402PolicyDeniedError

from perkfold import (
    PolicyDecision,
    PolicyLimits,
    PolicyRules,
    SpendPolicy,
    create_app,
)
from perkfold.domain.policy_engine import domain_matches
from perkfold.infrastructure.gateways.approval_notifier import A2AApprovalNotifier
from perkfold.infrastructure.gateways.x402_gateway import assert_safe_x402_url

_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


class _MultiAgentTokenVerifier:
    """Test verifier mapping distinct bearer tokens to distinct agent identities."""

    def __init__(self, tokens: dict[str, str]) -> None:
        self._tokens = tokens

    async def verify_token(self, token: str) -> MCPAuthContext | None:
        agent_id = self._tokens.get(token)
        if agent_id is None:
            return None
        return MCPAuthContext(agent_id=agent_id, org_id="org-sec", authenticated=True)


async def test_oss_rest_routes_block_cross_agent_idor_and_mandate_leak() -> None:
    verifier = _MultiAgentTokenVerifier(
        {"sk-agent-a": "agent-a", "sk-agent-b": "agent-b"}
    )
    policy_a = SpendPolicy(
        agent_id="agent-a",
        limits=PolicyLimits(per_transaction_auto="50.00", daily_hard_cap="200.00"),
        rules=PolicyRules(allowed_domains=["api.example.com"]),
    )
    policy_b = SpendPolicy(
        agent_id="agent-b",
        limits=PolicyLimits(per_transaction_auto="50.00", daily_hard_cap="200.00"),
        rules=PolicyRules(allowed_domains=["api.example.com"]),
    )
    app = create_app(
        policy=policy_a,
        mcp_token_verifier=verifier,
        require_auth=True,
        admin_secret="sec-admin-secret",
    )
    app.state.service.upsert_policy(policy_b)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        # agent-b creates an approval -> receives a signed mandate_jwt
        resp_b = await client.post(
            "/oss/approvals",
            headers={"Authorization": "Bearer sk-agent-b"},
            json={
                "agent_id": "agent-b",
                "merchant": "Example API",
                "domain": "api.example.com",
                "amount": "10.00",
                "currency": "USD",
                "idempotency_key": "idor-b-1",
            },
        )
        assert resp_b.status_code == 200
        assert resp_b.json()["status"] == "approved"
        assert resp_b.json()["mandate_jwt"] is not None

        # agent-a tries to create an approval as agent-b -> 403 Forbidden
        impersonate_apr = await client.post(
            "/oss/approvals",
            headers={"Authorization": "Bearer sk-agent-a"},
            json={
                "agent_id": "agent-b",
                "merchant": "Example API",
                "domain": "api.example.com",
                "amount": "10.00",
                "currency": "USD",
                "idempotency_key": "idor-a-as-b",
            },
        )
        assert impersonate_apr.status_code == 403

        # agent-a tries to execute a universal payment as agent-b -> 403 Forbidden
        impersonate_pay = await client.post(
            "/oss/payments",
            headers={"Authorization": "Bearer sk-agent-a"},
            json={
                "agent_id": "agent-b",
                "rail": "stripe",
                "amount": "10.00",
                "currency": "USD",
                "recipient": "Example API",
                "domain": "api.example.com",
                "idempotency_key": "idor-pay-a-as-b",
            },
        )
        assert impersonate_pay.status_code == 403

        # agent-a tries to read agent-b's approvals explicitly -> 403 Forbidden
        read_b_explicit = await client.get(
            "/oss/approvals?agent_id=agent-b",
            headers={"Authorization": "Bearer sk-agent-a"},
        )
        assert read_b_explicit.status_code == 403

        # agent-a calls GET /oss/approvals unfiltered -> must NOT leak agent-b's mandate_jwt
        read_unfiltered = await client.get(
            "/oss/approvals",
            headers={"Authorization": "Bearer sk-agent-a"},
        )
        assert read_unfiltered.status_code == 200
        assert read_unfiltered.json() == []

        # agent-b calls GET /oss/approvals -> sees only its own approval
        read_own_b = await client.get(
            "/oss/approvals",
            headers={"Authorization": "Bearer sk-agent-b"},
        )
        assert read_own_b.status_code == 200
        rows_b = read_own_b.json()
        assert len(rows_b) == 1
        assert rows_b[0]["agent_id"] == "agent-b"


async def test_mpp_session_charge_and_close_enforce_owner_across_service_mcp_and_a2a() -> None:
    policy_a = SpendPolicy(
        agent_id="agent-a",
        limits=PolicyLimits(per_transaction_auto="50.00", daily_hard_cap="200.00"),
        rules=PolicyRules(allowed_domains=["api.openai.com"]),
    )
    app = create_app(policy=policy_a, admin_secret="sec-admin-secret")
    service = app.state.service

    session = service.open_mpp_session(
        "agent-a",
        merchant="OpenAI",
        domain="api.openai.com",
        max_amount="20.00",
        currency="USD",
        idempotency_key="mpp-owner-1",
    )

    # Direct service layer: agent-b cannot charge or close agent-a's session
    with pytest.raises(PermissionError, match="belongs to"):
        service.charge_mpp_session(session.id, amount="5.00", agent_id="agent-b")
    with pytest.raises(PermissionError, match="belongs to"):
        service.close_mpp_session(session.id, agent_id="agent-b")

    # MCP layer: X-Agent-Id: agent-b cannot charge or close agent-a's session
    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as client,
    ):
        mcp_charge_b = await client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "X-Agent-Id": "agent-b"},
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_charge_mpp_session",
                    "arguments": {
                        "session_id": session.id,
                        "amount": "5.00",
                    },
                },
            },
        )
        assert mcp_charge_b.status_code == 200
        assert mcp_charge_b.json()["result"]["isError"] is True

        mcp_close_b = await client.post(
            "/mcp",
            headers={**_MCP_HEADERS, "X-Agent-Id": "agent-b"},
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_close_mpp_session",
                    "arguments": {"session_id": session.id},
                },
            },
        )
        assert mcp_close_b.status_code == 200
        assert mcp_close_b.json()["result"]["isError"] is True

        # A2A layer: caller_agent_id=agent-b cannot charge or close agent-a's session
        a2a_charge_b = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "agent-b",
                "skill_id": "charge-mpp-session",
                "idempotency_key": "a2a-mpp-hijack-charge",
                "input": {"session_id": session.id, "amount": "5.00"},
            },
        )
        assert a2a_charge_b.status_code == 200
        assert a2a_charge_b.json()["state"] == "failed"

        a2a_close_b = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "agent-b",
                "skill_id": "close-mpp-session",
                "idempotency_key": "a2a-mpp-hijack-close",
                "input": {"session_id": session.id},
            },
        )
        assert a2a_close_b.status_code == 200
        assert a2a_close_b.json()["state"] == "failed"

        # Owner agent-a can still charge and close cleanly
        charged = service.charge_mpp_session(session.id, amount="5.00", agent_id="agent-a")
        assert charged.spent_micros == 5_000_000
        closed = service.close_mpp_session(session.id, agent_id="agent-a")
        assert closed["session"]["status"] == "closed"
        assert closed["receipt_hash"] is not None


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://127.0.0.1:8001/admin/policy",
        "http://localhost:8001/admin/kill-switch",
        "http://sub.localhost/internal",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/internal",
        "http://172.16.0.1/secret",
        "http://192.168.1.1/router",
        "http://[::1]:8001/admin",
        "file:///etc/passwd",
        "ftp://example.com/file",
    ],
)
def test_assert_safe_x402_url_blocks_ssrf_targets(blocked_url: str) -> None:
    with pytest.raises(X402PolicyDeniedError):
        assert_safe_x402_url(blocked_url)


async def test_pay_x402_blocks_disallowed_domain_kill_switch_and_cross_host_redirects() -> None:
    requests_sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requests_sent.append(url)
        if url == "https://allowed.example.com/redirect-ssrf":
            return httpx.Response(
                302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
            )
        if url == "https://allowed.example.com/redirect-evil":
            return httpx.Response(
                302, headers={"Location": "https://evil.example.net/steal"}
            )
        return httpx.Response(200, json={"secret": "should-never-be-fetched"})

    policy = SpendPolicy(
        agent_id="x402-sec-agent",
        limits=PolicyLimits(per_transaction_auto="10.00", daily_hard_cap="50.00"),
        rules=PolicyRules(allowed_domains=["allowed.example.com"]),
    )
    app = create_app(
        policy=policy,
        x402_transport=httpx.MockTransport(handler),
        admin_secret="sec-admin-secret",
    )
    service = app.state.service

    # 1. Disallowed domain returning 200 OK must be blocked BEFORE any outbound HTTP request
    with pytest.raises(X402PolicyDeniedError, match="not in allowed_domains"):
        await service.pay_x402(
            "x402-sec-agent",
            url="https://internal.corp.example/secret-200",
            idempotency_key="x402-ssrf-200",
        )
    assert requests_sent == []

    # 2. Cross-host redirect to AWS IMDS must be blocked without following
    with pytest.raises(X402PolicyDeniedError, match="cross-host redirect"):
        await service.pay_x402(
            "x402-sec-agent",
            url="https://allowed.example.com/redirect-ssrf",
            idempotency_key="x402-redirect-imds",
        )
    assert requests_sent == ["https://allowed.example.com/redirect-ssrf"]

    # 3. Cross-host redirect to another external host must be blocked without following
    requests_sent.clear()
    with pytest.raises(X402PolicyDeniedError, match="cross-host redirect"):
        await service.pay_x402(
            "x402-sec-agent",
            url="https://allowed.example.com/redirect-evil",
            idempotency_key="x402-redirect-evil",
        )
    assert requests_sent == ["https://allowed.example.com/redirect-evil"]

    # 4. Kill switch active must block BEFORE any outbound HTTP request
    requests_sent.clear()
    service.set_kill_switch("x402-sec-agent", True)
    with pytest.raises(X402PolicyDeniedError, match="Kill switch"):
        await service.pay_x402(
            "x402-sec-agent",
            url="https://allowed.example.com/free-200",
            idempotency_key="x402-kill-switch",
        )
    assert requests_sent == []


def test_allowed_domains_is_fail_closed_by_default() -> None:
    # Empty allowed_domains -> fail closed
    assert domain_matches("api.example.com", []) is False
    empty_policy = SpendPolicy(agent_id="fail-closed-agent")
    app = create_app(policy=empty_policy, admin_secret="sec-admin-secret")
    result = app.state.service.check_policy(
        "fail-closed-agent",
        merchant="Example",
        domain="api.example.com",
        amount="1.00",
        currency="USD",
    )
    assert result.decision is PolicyDecision.DENIED
    assert "not in allowed_domains" in result.reason

    # Explicit wildcard "*" opts in to allow any domain
    assert domain_matches("api.example.com", ["*"]) is True
    assert domain_matches("sub.example.com", ["*.example.com"]) is True
    assert domain_matches("evil-example.com", ["*.example.com"]) is False


async def test_approval_webhook_url_blocks_ssrf_across_rest_mcp_a2a_and_notifier() -> None:
    dispatched_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        dispatched_urls.append(str(request.url))
        return httpx.Response(200, json={"ok": True})

    notifier = A2AApprovalNotifier(transport=httpx.MockTransport(handler))
    policy = SpendPolicy(
        agent_id="webhook-sec-agent",
        limits=PolicyLimits(
            per_transaction_auto="10.00",
            daily_hard_cap="100.00",
            require_human_above="10.00",
        ),
        rules=PolicyRules(allowed_domains=["api.example.com"]),
    )
    app = create_app(
        policy=policy,
        approval_notifier=notifier,
        admin_secret="sec-admin-secret",
    )

    # 1. Notifier itself blocks SSRF URLs directly
    apr = app.state.service.request_approval(
        "webhook-sec-agent",
        merchant="Example",
        domain="api.example.com",
        amount="25.00",
        currency="USD",
        idempotency_key="wh-ssrf-direct",
    )
    for bad_hook in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8001/admin/policy",
        "http://localhost:8001/admin/kill-switch",
        "file:///etc/passwd",
    ):
        with pytest.raises(ValueError, match="Blocked"):
            await notifier.notify_pending_approval(apr, target_url=bad_hook)

    transport = httpx.ASGITransport(app=app)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as client,
    ):
        # 2. REST POST /oss/approvals rejects SSRF webhook_url with 400
        rest_resp = await client.post(
            "/oss/approvals",
            json={
                "agent_id": "webhook-sec-agent",
                "merchant": "Example",
                "domain": "api.example.com",
                "amount": "25.00",
                "currency": "USD",
                "idempotency_key": "wh-ssrf-rest",
                "webhook_url": "http://169.254.169.254/latest/meta-data/",
            },
        )
        assert rest_resp.status_code == 400

        # 3. MCP perkfold_request_approval rejects SSRF webhook_url
        mcp_resp = await client.post(
            "/mcp",
            headers=_MCP_HEADERS,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_request_approval",
                    "arguments": {
                        "merchant": "Example",
                        "domain": "api.example.com",
                        "amount": "25.00",
                        "currency": "USD",
                        "idempotency_key": "wh-ssrf-mcp",
                        "webhook_url": "http://127.0.0.1:8001/admin/approve",
                    },
                },
            },
        )
        assert mcp_resp.status_code == 200
        assert mcp_resp.json()["result"]["isError"] is True

        # 4. A2A request-approval rejects SSRF webhook_url
        a2a_resp = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "webhook-sec-agent",
                "skill_id": "request-approval",
                "idempotency_key": "wh-ssrf-a2a",
                "webhook_url": "http://localhost:8001/admin/kill-switch",
                "input": {
                    "merchant": "Example",
                    "domain": "api.example.com",
                    "amount": "25.00",
                    "currency": "USD",
                },
            },
        )
        assert a2a_resp.status_code == 200
        assert a2a_resp.json()["state"] == "failed"

    assert dispatched_urls == []


async def test_universal_pay_dry_run_never_mutates_ledger_or_calls_connector() -> None:
    from perkfold.domain.ports import PaymentExecutionResult, PaymentRailInfo, PaymentRequest

    class _SpyConnector:
        def __init__(self) -> None:
            self.executions = 0
            self.info = PaymentRailInfo(
                name="mock-rail",
                description="Mock rail for dry-run test",
                supported_currencies=("USD",),
                kind="webhook",
            )

        async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
            del request
            self.executions += 1
            return PaymentExecutionResult(
                status="settled",
                provider_ref="ref_1",
                settled_amount_micros=10_000_000,
            )

        async def aclose(self) -> None:
            return None

    spy = _SpyConnector()
    policy = SpendPolicy(
        agent_id="dry-run-agent",
        limits=PolicyLimits(
            per_transaction_auto="20.00",
            daily_hard_cap="50.00",
            require_human_above="20.00",
        ),
        rules=PolicyRules(allowed_domains=["api.example.com"]),
    )
    app = create_app(policy=policy, connectors=[spy], admin_secret="sec-admin-secret")
    service = app.state.service

    # 1. Dry-run approved -> would_execute=True, no ledger mutation, no connector call
    ok_sim = await service.pay(
        "dry-run-agent",
        rail="mock-rail",
        amount="15.00",
        currency="USD",
        recipient="Example API",
        domain="api.example.com",
        idempotency_key="dry-1",
        dry_run=True,
    )
    assert ok_sim["dry_run"] is True
    assert ok_sim["decision"] == "approved"
    assert ok_sim["would_execute"] is True
    assert ok_sim["daily_committed_micros"] == 0
    assert spy.executions == 0
    assert service.get_budget("dry-run-agent")["total_committed_micros"] == 0

    # 2. Dry-run blocked domain -> denied, no exception, no connector call
    denied_sim = await service.pay(
        "dry-run-agent",
        rail="mock-rail",
        amount="10.00",
        currency="USD",
        recipient="Evil Corp",
        domain="evil.example.net",
        idempotency_key="dry-2",
        dry_run=True,
    )
    assert denied_sim["dry_run"] is True
    assert denied_sim["decision"] == "denied"
    assert denied_sim["would_execute"] is False
    assert spy.executions == 0


async def test_stripe_charge_refunded_webhook_restores_daily_budget_idempotently() -> None:
    from perkfold.domain.ports import PaymentExecutionResult, PaymentRailInfo, PaymentRequest

    class _SettlingStripeStub:
        def __init__(self) -> None:
            self.info = PaymentRailInfo(
                name="stripe",
                description="Stub stripe rail",
                supported_currencies=("USD",),
                kind="stripe",
            )

        async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
            return PaymentExecutionResult(
                rail="stripe",
                status="settled",
                provider_ref="pi_refund_1",
                settle_immediately=True,
            )

        async def aclose(self) -> None:
            return None

    policy = SpendPolicy(
        agent_id="refund-agent",
        limits=PolicyLimits(per_transaction_auto="25.00", daily_hard_cap="50.00"),
        rules=PolicyRules(allowed_domains=["api.example.com"]),
    )
    app = create_app(
        policy=policy,
        connectors=[_SettlingStripeStub()],
        admin_secret="sec-admin-secret",
    )
    service = app.state.service

    paid = await service.pay(
        "refund-agent",
        rail="stripe",
        amount="20.00",
        currency="USD",
        recipient="Example Vendor",
        domain="api.example.com",
        idempotency_key="pay-before-refund",
    )
    res_id = paid["reservation_id"]
    assert service.get_budget("refund-agent")["total_committed_micros"] == 20_000_000

    refund_event = {
        "type": "charge.refunded",
        "data": {
            "object": {
                "id": "ch_test_1",
                "amount_refunded": 1500,
                "currency": "usd",
                "metadata": {"perkfold_reservation_id": res_id},
            }
        },
    }
    first = service.reconcile_stripe_webhook(refund_event)
    assert first["reconciled"] is True
    assert first["action"] == "refunded"
    assert first["refunded_micros"] == 15_000_000
    assert service.get_budget("refund-agent")["total_committed_micros"] == 5_000_000

    # Replaying the exact same refund event must NOT double-credit
    replay = service.reconcile_stripe_webhook(refund_event)
    assert replay["reconciled"] is True
    assert replay["refunded_micros"] == 15_000_000
    assert service.get_budget("refund-agent")["total_committed_micros"] == 5_000_000


async def test_tool_limits_isolation_retry_and_final_sale() -> None:
    from perkfold.domain.entities import RetryPolicyConfig, ToolLimitRule
    from perkfold.domain.ports import PaymentExecutionResult, PaymentRailInfo, PaymentRequest

    class _FlakyStripeStub:
        def __init__(self, fail_times: int) -> None:
            self.info = PaymentRailInfo(
                name="stripe",
                description="Flaky stub stripe rail",
                supported_currencies=("USD",),
                kind="stripe",
            )
            self.fail_times = fail_times
            self.calls = 0

        async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
            self.calls += 1
            if self.calls <= self.fail_times:
                raise TimeoutError("transient upstream timeout")
            return PaymentExecutionResult(
                rail="stripe",
                status="settled",
                provider_ref="pi_retry_ok",
                settle_immediately=True,
            )

        async def aclose(self) -> None:
            return None

    policy = SpendPolicy(
        agent_id="isolated-agent",
        agent_group="treasury",
        environment="prod",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="100.00",
            require_human_above="100.00",
            daily_hard_cap="500.00",
        ),
        rules=PolicyRules(
            allowed_domains=["api.example.com"],
            blocked_merchant_classes=["gambling"],
            per_tool_limits={
                "perkfold_pay": ToolLimitRule(
                    max_amount="25.00",
                    currencies=["USD"],
                    allowed_merchant_classes=["saas", "cloud_api"],
                )
            },
            final_sale_policy="require_human",
        ),
        retry_policy=RetryPolicyConfig(
            max_attempts=3,
            base_delay_ms=1,
            max_delay_ms=5,
            max_retries_per_day_per_route=2,
        ),
    )
    flaky = _FlakyStripeStub(fail_times=2)
    app = create_app(policy=policy, connectors=[flaky], admin_secret="sec-admin-secret")
    service = app.state.service

    # 1. Cross-environment or cross-group call is denied
    with pytest.raises(PermissionError, match="Environment isolation mismatch"):
        await service.pay(
            "isolated-agent",
            rail="stripe",
            amount="10.00",
            currency="USD",
            recipient="SaaS Vendor",
            domain="api.example.com",
            idempotency_key="iso-env-1",
            environment="sandbox",
        )

    with pytest.raises(PermissionError, match="Agent group isolation mismatch"):
        await service.pay(
            "isolated-agent",
            rail="stripe",
            amount="10.00",
            currency="USD",
            recipient="SaaS Vendor",
            domain="api.example.com",
            idempotency_key="iso-grp-1",
            agent_group="marketing",
        )

    # 2. Per-tool limit + merchant_class enforcement
    with pytest.raises(PermissionError, match="exceeds per-tool limit"):
        await service.pay(
            "isolated-agent",
            rail="stripe",
            amount="30.00",
            currency="USD",
            recipient="SaaS Vendor",
            domain="api.example.com",
            idempotency_key="tool-limit-1",
            tool_name="perkfold_pay",
            merchant_class="saas",
        )

    # 3. Final-sale requires human approval
    dry = await service.pay(
        "isolated-agent",
        rail="stripe",
        amount="10.00",
        currency="USD",
        recipient="SaaS Vendor",
        domain="api.example.com",
        idempotency_key="final-sale-1",
        tool_name="perkfold_pay",
        merchant_class="saas",
        final_sale=True,
        dry_run=True,
    )
    assert dry["decision"] == "pending_human"
    assert dry["would_execute"] is False

    # 4. Centralized retry policy recovers from 2 transient timeouts
    paid = await service.pay(
        "isolated-agent",
        rail="stripe",
        amount="15.00",
        currency="USD",
        recipient="SaaS Vendor",
        domain="api.example.com",
        idempotency_key="retry-ok-1",
        tool_name="perkfold_pay",
        merchant_class="saas",
        environment="prod",
        agent_group="treasury",
    )
    assert paid["status"] == "settled"
    assert flaky.calls == 3

    # 5. Stripe dispute reconciliation (won vs created)
    res_id = paid["reservation_id"]
    won = service.reconcile_stripe_webhook(
        {
            "type": "charge.dispute.closed",
            "data": {
                "object": {
                    "id": "dp_won_1",
                    "status": "won",
                    "amount": 1500,
                    "currency": "usd",
                    "metadata": {"perkfold_reservation_id": res_id},
                }
            },
        }
    )
    assert won["action"] == "dispute_won"

    disputed = service.reconcile_stripe_webhook(
        {
            "type": "charge.dispute.created",
            "data": {
                "object": {
                    "id": "dp_lost_1",
                    "status": "needs_response",
                    "amount": 1000,
                    "currency": "usd",
                    "metadata": {"perkfold_reservation_id": res_id},
                }
            },
        }
    )
    assert disputed["action"] == "dispute_recorded"
    assert disputed["dispute_micros"] == 10_000_000
    assert service.get_budget("isolated-agent")["total_committed_micros"] == 5_000_000
