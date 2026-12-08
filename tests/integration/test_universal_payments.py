"""Integration tests for universal PaymentConnectors (Pix YAML + Stripe + MCP/A2A/REST)."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

import httpx
from core_ledger import to_micros

from perkfold import PerkfoldService, PolicyDecision, create_app, load_policy_yaml

BRL_POLICY_YAML = """
version: "1.0"
agent_id: "br-agent-01"
currency: "BRL"
limits:
  per_transaction_auto: 50.00
  daily_hard_cap: 300.00
  require_human_above: 50.00
rules:
  allowed_domains:
    - "pix.psp.com.br"
    - "api.stripe.com"
  blocked_categories:
    - "gambling"
kill_switch: false
"""


async def test_universal_connectors_pix_yaml_stripe_mcp_a2a_and_rollback(
    tmp_path: Path, monkeypatch: object
) -> None:
    del monkeypatch
    secret = "pix_integration_hmac_secret"
    pix_yaml = tmp_path / "connectors.yaml"
    pix_yaml.write_text(
        f"""
connectors:
  - name: pix
    description: "Pix instant BRL connector"
    url: https://pix.psp.com.br/v1/transfers
    method: POST
    supported_currencies: ["BRL"]
    auth_type: hmac_sha256
    auth_secret: {secret}
    ref_field: e2e_id
""",
        encoding="utf-8",
    )

    pix_calls: list[dict[str, object]] = []
    should_fail = {"flag": False}

    def connector_handler(request: httpx.Request) -> httpx.Response:
        raw_bytes = request.content
        sig_hdr = request.headers["x-perkfold-signature"]
        ts_part, v1_part = sig_hdr.split(",")
        ts = ts_part.split("=", 1)[1]
        expected_v1 = hmac.new(
            secret.encode("utf-8"),
            f"{ts}.".encode() + raw_bytes,
            hashlib.sha256,
        ).hexdigest()
        assert hmac.compare_digest(v1_part.split("=", 1)[1], expected_v1)

        if should_fail["flag"]:
            return httpx.Response(502, json={"error": "pix gateway timeout"})

        payload = json.loads(raw_bytes.decode("utf-8"))
        pix_calls.append(payload)
        e2e = f"E2EPIX{len(pix_calls):04d}"
        return httpx.Response(
            200,
            json={
                "e2e_id": e2e,
                "status": "settled",
                "receipt_url": f"https://pix.psp.com.br/receipts/{e2e}",
            },
        )

    def stripe_handler(request: httpx.Request) -> httpx.Response:
        del request
        return httpx.Response(
            200,
            json={
                "id": "pi_univ_1",
                "status": "succeeded",
                "amount": 1000,
                "currency": "brl",
                "livemode": False,
                "latest_charge": {"id": "ch_univ_1"},
            },
        )

    app = create_app(
        policy=load_policy_yaml(BRL_POLICY_YAML),
        stripe_secret_key="sk_test_univ",
        stripe_transport=httpx.MockTransport(stripe_handler),
        connectors_config_path=pix_yaml,
        connector_transport=httpx.MockTransport(connector_handler),
        load_connector_plugins=False,
    )
    svc: PerkfoldService = app.state.service

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 1. Discover rails over REST, MCP, and A2A
        rails_res = await client.get("/oss/rails")
        assert rails_res.status_code == 200
        rail_names = [r["name"] for r in rails_res.json()["rails"]]
        assert set(rail_names) == {"stripe", "pix"}

        # 2. Execute R$ 35.00 Pix transfer + verify replay + 409 IDEMPOTENCY_MISMATCH
        pay_ok = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "35.00",
                "currency": "BRL",
                "recipient": "fornecedor@empresa.com.br",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-k-1",
            },
        )
        assert pay_ok.status_code == 200
        body_ok = pay_ok.json()
        assert body_ok["rail"] == "pix"
        assert body_ok["provider_ref"] == "E2EPIX0001"
        assert body_ok["receipt_hash"]
        assert len(pix_calls) == 1

        replay = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "35.00",
                "currency": "BRL",
                "recipient": "fornecedor@empresa.com.br",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-k-1",
            },
        )
        assert replay.status_code == 200
        assert replay.json() == body_ok
        assert len(pix_calls) == 1

        tamper = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "99.00",
                "currency": "BRL",
                "recipient": "fornecedor@empresa.com.br",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-k-1",
            },
        )
        assert tamper.status_code == 409
        assert "IDEMPOTENCY_MISMATCH" in tamper.json()["detail"]

        # 3. Validation & Policy enforcement: unknown rail (404), bad currency (400), denied (403)
        missing = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "unknown_rail",
                "amount": "10.00",
                "currency": "BRL",
                "recipient": "x",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-missing",
            },
        )
        assert missing.status_code == 404

        bad_ccy = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "10.00",
                "currency": "USD",
                "recipient": "x",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-bad-ccy",
            },
        )
        assert bad_ccy.status_code == 400

        blocked = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "10.00",
                "currency": "BRL",
                "recipient": "x",
                "domain": "evil-site.br",
                "idempotency_key": "pix-blocked",
            },
        )
        assert blocked.status_code == 403

        # 4. Upstream failure releases ledger reservation cleanly (502)
        should_fail["flag"] = True
        failed = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "20.00",
                "currency": "BRL",
                "recipient": "fornecedor@empresa.com.br",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-fail-1",
            },
        )
        assert failed.status_code == 502
        should_fail["flag"] = False
        b_after_fail = svc.get_budget("br-agent-01")
        assert b_after_fail["pending_micros"] == 0
        assert b_after_fail["settled_micros"] == to_micros("35.00")

        # 5. Human approval > R$50 (R$85.00 Pix)
        pending = svc.request_approval(
            "br-agent-01",
            merchant="cloud@fornecedor.br",
            domain="pix.psp.com.br",
            amount="85.00",
            currency="BRL",
            idempotency_key="pix-apr-85",
        )
        assert pending.status == PolicyDecision.PENDING_HUMAN.value
        svc.resolve_approval(pending.id, approved=True, reason="Approved BRL Pix")

        paid_human = await client.post(
            "/oss/payments",
            json={
                "agent_id": "br-agent-01",
                "rail": "pix",
                "amount": "85.00",
                "currency": "BRL",
                "recipient": "cloud@fornecedor.br",
                "domain": "pix.psp.com.br",
                "idempotency_key": "pix-85",
                "approval_id": pending.id,
            },
        )
        assert paid_human.status_code == 200
        assert paid_human.json()["provider_ref"] == "E2EPIX0002"
        assert svc.get_budget("br-agent-01")["settled_micros"] == to_micros("120.00")

        # 6. MCP perkfold_list_rails & perkfold_pay (Pix + Stripe)
        mcp_rails = await client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "perkfold_list_rails", "arguments": {}},
            },
        )
        assert mcp_rails.status_code == 200
        assert len(mcp_rails.json()["result"]["structuredContent"]["rails"]) == 2

        mcp_pay = await client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_pay",
                    "arguments": {
                        "rail": "pix",
                        "amount": "15.00",
                        "currency": "BRL",
                        "recipient": "mcp@pix.br",
                        "domain": "pix.psp.com.br",
                        "idempotency_key": "pix-mcp-1",
                    },
                },
            },
        )
        assert mcp_pay.status_code == 200
        assert mcp_pay.json()["result"]["structuredContent"]["provider_ref"] == "E2EPIX0003"

        # 7. A2A list-rails & pay skills (using Stripe universal rail adapter)
        a2a_rails = await client.post(
            "/a2a/tasks",
            json={"caller_agent_id": "br-agent-01", "skill_id": "list-rails", "input": {}},
        )
        assert a2a_rails.status_code == 200
        assert len(a2a_rails.json()["output"]["rails"]) == 2

        a2a_pay = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "br-agent-01",
                "skill_id": "pay",
                "idempotency_key": "stripe-univ-a2a-1",
                "input": {
                    "rail": "stripe",
                    "amount": "10.00",
                    "currency": "BRL",
                    "recipient": "saas-br",
                    "domain": "api.stripe.com",
                    "params": {"payment_method": "pm_card_visa"},
                },
            },
        )
        assert a2a_pay.status_code == 200
        assert a2a_pay.json()["state"] == "completed"
        assert a2a_pay.json()["output"]["provider_ref"] == "pi_univ_1"
