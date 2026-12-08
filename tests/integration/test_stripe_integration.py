"""Integration tests for Perkfold native Stripe PaymentIntents, Issuing, and webhooks."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from urllib.parse import parse_qs

import httpx
from core_ledger import to_micros
from core_mcp import build_mcp_token_verifier

from perkfold import PerkfoldService, PolicyDecision, create_app, load_policy_yaml

STRIPE_POLICY_YAML = """
version: "1.0"
agent_id: "stripe-agent-01"
currency: "USD"
limits:
  per_transaction_auto: 50.00
  daily_hard_cap: 300.00
  require_human_above: 50.00
rules:
  allowed_domains:
    - "api.stripe.com"
    - "issuing.stripe.com"
  blocked_categories:
    - "gambling"
kill_switch: false
"""


def _sign_webhook(payload: bytes, secret: str) -> str:
    ts = int(time.time())
    signed = f"{ts}.".encode() + payload
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={ts},v1={digest}"


async def test_stripe_payment_intent_policy_settle_release_and_human_approval() -> None:
    policy = load_policy_yaml(STRIPE_POLICY_YAML)
    calls: list[dict[str, str]] = []

    def stripe_handler(request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
        calls.append({"path": request.url.path, "idem": request.headers.get("Idempotency-Key", "")})
        if form.get("payment_method") == "pm_card_chargeDeclined":
            return httpx.Response(
                402,
                json={
                    "error": {
                        "type": "card_error",
                        "code": "card_declined",
                        "message": "Card declined",
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "id": f"pi_{len(calls)}",
                "status": "succeeded",
                "amount": int(form["amount"]),
                "currency": form["currency"],
                "latest_charge": {
                    "id": f"ch_{len(calls)}",
                    "receipt_url": f"https://pay.stripe.com/receipts/ch_{len(calls)}",
                },
            },
        )

    app = create_app(
        policy=policy,
        stripe_secret_key="sk_test_123",
        stripe_transport=httpx.MockTransport(stripe_handler),
    )
    service: PerkfoldService = app.state.service

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 1. Auto-approved PaymentIntent settles ledger and records receipt_url
        ok = await client.post(
            "/oss/payments",
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "15.00",
                "currency": "USD",
                "recipient": "OpenAI Credits",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-ok-1",
                "params": {"payment_method": "pm_card_visa"},
            },
        )
        assert ok.status_code == 200
        ok_body = ok.json()
        assert ok_body["settled"] is True
        assert ok_body["provider_ref"] == "pi_1"
        assert ok_body["receipt_url"] == "https://pay.stripe.com/receipts/ch_1"
        assert ok_body["receipt_hash"]
        assert service.get_budget("stripe-agent-01")["settled_micros"] == to_micros("15.00")

        # 2. Policy-denied blocked category -> 403, zero Stripe HTTP calls, zero reservations
        denied = await client.post(
            "/oss/payments",
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "10.00",
                "currency": "USD",
                "recipient": "Casino",
                "domain": "api.stripe.com",
                "category": "gambling",
                "idempotency_key": "pi-denied-1",
            },
        )
        assert denied.status_code == 403
        assert len(calls) == 1
        assert service.get_budget("stripe-agent-01")["pending_micros"] == 0

        # 3. Upstream Stripe 402 card_declined -> 502 and reservation released
        declined = await client.post(
            "/oss/payments",
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "20.00",
                "currency": "USD",
                "recipient": "OpenAI Credits",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-declined-1",
                "params": {"payment_method": "pm_card_chargeDeclined"},
            },
        )
        assert declined.status_code == 502
        budget_after_fail = service.get_budget("stripe-agent-01")
        assert budget_after_fail["pending_micros"] == 0
        assert budget_after_fail["settled_micros"] == to_micros("15.00")

        # 4. Human approval flow above per_transaction_auto ($85 > $50)
        pending = service.request_approval(
            "stripe-agent-01",
            merchant="AWS Cloud",
            domain="api.stripe.com",
            amount="85.00",
            currency="USD",
            idempotency_key="apr-stripe-85",
        )
        assert pending.status == PolicyDecision.PENDING_HUMAN.value

        # Direct call without approval_id must be blocked by policy
        blocked_direct = await client.post(
            "/oss/payments",
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "85.00",
                "currency": "USD",
                "recipient": "AWS Cloud",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-unapproved-85",
            },
        )
        assert blocked_direct.status_code == 403

        resolved = service.resolve_approval(pending.id, approved=True, reason="ops approved")
        assert resolved.status == PolicyDecision.APPROVED.value

        paid_human = await client.post(
            "/oss/payments",
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "85.00",
                "currency": "USD",
                "recipient": "AWS Cloud",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-approved-85",
                "approval_id": pending.id,
                "params": {"payment_method": "pm_card_visa"},
            },
        )
        assert paid_human.status_code == 200
        assert paid_human.json()["settled"] is True
        budget_final = service.get_budget("stripe-agent-01")
        assert budget_final["pending_micros"] == 0
        assert budget_final["settled_micros"] == to_micros("100.00")


async def test_stripe_virtual_card_mcp_a2a_and_signed_webhook_reconciliation() -> None:
    policy = load_policy_yaml(STRIPE_POLICY_YAML)
    webhook_secret = "whsec_integration_test"

    def stripe_handler(request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
        assert request.url.path == "/v1/issuing/cards"
        return httpx.Response(
            200,
            json={
                "id": f"ic_{form['metadata[perkfold_idempotency_key]']}",
                "status": "active",
                "brand": "Visa",
                "last4": "8888",
                "exp_month": 11,
                "exp_year": 2029,
                "currency": form["currency"],
                "livemode": False,
            },
        )

    api_key = "pf-live-secret"
    app = create_app(
        policy=policy,
        stripe_secret_key="sk_test_issuing",
        stripe_webhook_secret=webhook_secret,
        stripe_default_cardholder_id="ich_default_01",
        stripe_transport=httpx.MockTransport(stripe_handler),
        require_auth=True,
        mcp_token_verifier=build_mcp_token_verifier(
            api_keys=[api_key],
            default_agent_id="stripe-agent-01",
        ),
    )
    service: PerkfoldService = app.state.service
    auth_headers = {"Authorization": f"Bearer {api_key}"}

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 1. REST Issuing virtual card via unified /oss/payments reserves $25.00
        card_resp = await client.post(
            "/oss/payments",
            headers=auth_headers,
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "25.00",
                "currency": "USD",
                "recipient": "Anthropic API",
                "domain": "issuing.stripe.com",
                "idempotency_key": "card-rest-1",
                "params": {
                    "mode": "virtual_card",
                    "spending_limit_interval": "per_authorization",
                },
            },
        )
        assert card_resp.status_code == 200
        card_data = card_resp.json()
        assert card_data["settled"] is False
        assert card_data["provider_ref"].endswith("card-rest-1")
        assert card_data["metadata"]["last4"] == "8888"
        res_id = card_data["reservation_id"]
        assert service.get_budget("stripe-agent-01")["pending_micros"] == to_micros("25.00")

        # 2. Bad webhook signature rejected with 400
        bad_wh = await client.post(
            "/webhooks/stripe",
            content=b'{"id":"evt_bad","type":"payment_intent.succeeded"}',
            headers={"Stripe-Signature": "t=1700000000,v1=deadbeef"},
        )
        assert bad_wh.status_code == 400

        # 3. Signed issuing_transaction.created settles actual $18.50 without Bearer auth
        evt_payload = json.dumps(
            {
                "id": "evt_issuing_1",
                "type": "issuing_transaction.created",
                "data": {
                    "object": {
                        "id": "ipi_tx_1",
                        "amount": -1850,
                        "currency": "usd",
                        "merchant_data": {"name": "Anthropic Billing"},
                        "card": {
                            "id": "ic_card-rest-1",
                            "metadata": {
                                "perkfold_reservation_id": res_id,
                                "perkfold_merchant": "Anthropic API",
                            },
                        },
                    }
                },
            }
        ).encode("utf-8")
        wh_resp = await client.post(
            "/webhooks/stripe",
            content=evt_payload,
            headers={"Stripe-Signature": _sign_webhook(evt_payload, webhook_secret)},
        )
        assert wh_resp.status_code == 200
        wh_body = wh_resp.json()
        assert wh_body["reconciled"] is True
        assert wh_body["action"] == "settled"
        assert wh_body["settled_micros"] == to_micros("18.50")

        budget = service.get_budget("stripe-agent-01")
        assert budget["settled_micros"] == to_micros("18.50")
        assert budget["pending_micros"] == 0

        # 4. MCP perkfold_pay issues another virtual card
        mcp_resp = await client.post(
            "/mcp",
            headers={
                **auth_headers,
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_pay",
                    "arguments": {
                        "rail": "stripe",
                        "amount": "12.00",
                        "currency": "USD",
                        "recipient": "Vercel",
                        "domain": "issuing.stripe.com",
                        "idempotency_key": "card-mcp-1",
                        "params": {"mode": "virtual_card"},
                    },
                },
            },
        )
        assert mcp_resp.status_code == 200
        mcp_card = mcp_resp.json()["result"]["structuredContent"]
        assert mcp_card["provider_ref"].endswith("card-mcp-1")

        # 5. A2A pay skill issues a virtual card
        a2a_resp = await client.post(
            "/a2a/tasks",
            headers=auth_headers,
            json={
                "caller_agent_id": "stripe-agent-01",
                "skill_id": "pay",
                "idempotency_key": "card-a2a-1",
                "input": {
                    "rail": "stripe",
                    "amount": "10.00",
                    "currency": "USD",
                    "recipient": "Linear",
                    "domain": "issuing.stripe.com",
                    "params": {"mode": "virtual_card"},
                },
            },
        )
        assert a2a_resp.status_code == 200
        a2a_body = a2a_resp.json()
        assert a2a_body["state"] == "completed"
        assert a2a_body["output"]["provider_ref"].endswith("card-a2a-1")


async def test_unconfigured_stripe_rail_and_webhook_return_404_and_503() -> None:
    app = create_app(policy=load_policy_yaml(STRIPE_POLICY_YAML))
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        resp = await client.post(
            "/oss/payments",
            json={
                "agent_id": "stripe-agent-01",
                "rail": "stripe",
                "amount": "5.00",
                "currency": "USD",
                "recipient": "OpenAI",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-unconfigured",
            },
        )
        assert resp.status_code == 404

        wh_resp = await client.post(
            "/webhooks/stripe",
            content=b"{}",
            headers={"Stripe-Signature": "t=1,v1=abc"},
        )
        assert wh_resp.status_code == 503
