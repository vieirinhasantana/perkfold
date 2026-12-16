"""Tests for payment credential isolation and strict 1:1 approval-bound settlement."""

from __future__ import annotations

from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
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
    PolicyLimits,
    PolicyRules,
    SpendPolicy,
    create_app,
    create_app_from_env,
    validate_agent_runtime_env,
)

_DUMMY_HEX_KEY = "0x" + "ab" * 32


def test_agent_env_isolation_rejects_wallet_keys_card_tokens_and_admin_secret(
    tmp_path: Path,
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    # Checked-in .env.agent.example must always pass isolation validation
    validate_agent_runtime_env(repo_root / ".env.agent.example")

    # Forbidden variable names fail closed
    for bad_env in (
        {"PERKFOLD_ADMIN_SECRET": "admin-sec"},
        {"PERKFOLD_EVM_PRIVATE_KEY": _DUMMY_HEX_KEY},
        {"WALLET_PRIVATE_KEY": "secret-wallet"},
        {"PERKFOLD_STRIPE_PAYMENT_METHOD": "pm_123456"},
        {"CARD_TOKEN": "tok_visa_123"},
        {"STRIPE_SECRET_KEY": "sk_test_123"},
        {"DATABASE_URL": "postgresql://u:p@db/pf"},
    ):
        with pytest.raises(ValueError, match="Agent runtime"):
            validate_agent_runtime_env(environ=bad_env)

    # Renamed variables containing raw keys / card token prefixes also fail closed
    for leaked in (
        {"MY_CUSTOM_WALLET": _DUMMY_HEX_KEY},
        {"SAVED_CARD": "pm_card_visa"},
        {"CHECKOUT_TOKEN": "tok_visa"},
        {"GATEWAY_KEY": "sk_live_abc123"},
        {"SIGN_KEY": "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"},
    ):
        with pytest.raises(ValueError, match="forbidden"):
            validate_agent_runtime_env(environ=leaked)

    # create_app_from_env automatically fails closed when sibling .env.agent is contaminated
    server_env = tmp_path / ".env"
    server_env.write_text(
        "\n".join(
            [
                f"PERKFOLD_DB_PATH={tmp_path / 'pf.db'}",
                "PERKFOLD_ADMIN_SECRET=server-only-admin",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    agent_env = tmp_path / ".env.agent"
    agent_env.write_text(
        "PERKFOLD_URL=http://perkfold:8001\nPERKFOLD_ADMIN_SECRET=leaked-to-agent\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        create_app_from_env(server_env)

    # Clean .env.agent boots cleanly
    agent_env.write_text(
        "PERKFOLD_URL=http://perkfold:8001\nPERKFOLD_API_KEY=scoped-agent-token\n",
        encoding="utf-8",
    )
    app = create_app_from_env(server_env)
    app.state.ledger.close()
    app.state.store.close()


async def test_server_holds_card_token_and_rejects_raw_pan_cvc() -> None:
    captured_forms: list[dict[str, str]] = []

    def stripe_handler(request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
        captured_forms.append(form)
        return httpx.Response(
            200,
            json={
                "id": "pi_vaulted_1",
                "status": "succeeded",
                "amount": int(form["amount"]),
                "currency": form["currency"],
                "latest_charge": {"id": "ch_vaulted_1"},
            },
        )

    policy = SpendPolicy(
        agent_id="card-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="200.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["api.stripe.com"]),
    )
    app = create_app(
        policy=policy,
        stripe_secret_key="sk_test_server_only",
        stripe_default_payment_method="pm_server_vaulted_01",
        stripe_default_customer="cus_server_01",
        stripe_transport=httpx.MockTransport(stripe_handler),
    )
    svc: PerkfoldService = app.state.service

    # Agent pays without holding or passing any pm_* card token
    paid = await svc.pay(
        "card-agent",
        rail="stripe",
        amount="20.00",
        currency="USD",
        recipient="Cloud Vendor",
        domain="api.stripe.com",
        idempotency_key="server-vaulted-pm-1",
    )
    assert paid["settled"] is True
    assert captured_forms[0]["payment_method"] == "pm_server_vaulted_01"
    assert captured_forms[0]["customer"] == "cus_server_01"

    # Raw card numbers / CVC passed by an agent are rejected
    with pytest.raises(ValueError, match="Raw card numbers/CVC are forbidden"):
        await svc.pay(
            "card-agent",
            rail="stripe",
            amount="10.00",
            currency="USD",
            recipient="Cloud Vendor",
            domain="api.stripe.com",
            idempotency_key="raw-pan-reject",
            params={"card_number": "4242424242424242", "cvc": "123"},
        )

    await app.state.container.aclose()


def test_issue_credential_strict_one_to_one_and_payload_hash_binding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    policy = SpendPolicy(
        agent_id="cred-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="300.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["stripe.com"]),
    )
    ledger = SQLiteLedger(":memory:")
    store = PerkfoldStore(":memory:")
    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)

    pending1 = svc.request_approval(
        "cred-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="80.00",
        currency="USD",
        idempotency_key="cred-apr-1",
    )
    apr1 = svc.resolve_approval(pending1.id, approved=True)

    pending2 = svc.request_approval(
        "cred-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="75.00",
        currency="USD",
        idempotency_key="cred-apr-2",
    )
    apr2 = svc.resolve_approval(pending2.id, approved=True)
    assert apr1.mandate_jwt and apr2.mandate_jwt

    # Mismatched approval_id + ap2_mandate_jwt is rejected
    with pytest.raises(PermissionError, match="does not match approved reservation"):
        svc.issue_credential(
            "cred-agent",
            idempotency_key="cred-mismatch-jwt",
            approval_id=apr1.id,
            ap2_mandate_jwt=apr2.mandate_jwt,
        )

    # Tampered payload_hash on the approval record is rejected
    tampered = apr1.model_copy(deep=True)
    tampered.payload_hash = "0" * 64
    orig_get = store.get_approval
    monkeypatch.setattr(store, "get_approval", lambda _id: tampered)
    with pytest.raises(PermissionError, match="payload_hash"):
        svc.issue_credential(
            "cred-agent", idempotency_key="cred-tampered-hash", approval_id=apr1.id
        )
    monkeypatch.setattr(store, "get_approval", orig_get)

    # First issuance succeeds 1:1 and settles reservation
    cred1 = svc.issue_credential("cred-agent", idempotency_key="cred-1", approval_id=apr1.id)
    assert cred1["approval_id"] == apr1.id
    assert cred1["reservation_id"] == apr1.reservation_id
    assert cred1["payload_hash"] == apr1.payload_hash
    assert svc.get_budget("cred-agent")["settled_micros"] == to_micros("80.00")

    # Exact idempotent retry replays the same single-use credential
    cred1_replay = svc.issue_credential(
        "cred-agent", idempotency_key="cred-1", approval_id=apr1.id
    )
    assert cred1_replay["jti"] == cred1["jti"]

    # Second issuance with a NEW idempotency_key (via approval_id OR ap2_mandate_jwt) is blocked
    with pytest.raises(PermissionError, match="already been settled"):
        svc.issue_credential("cred-agent", idempotency_key="cred-2", approval_id=apr1.id)
    with pytest.raises(PermissionError, match="already been settled"):
        svc.issue_credential(
            "cred-agent", idempotency_key="cred-3", ap2_mandate_jwt=apr1.mandate_jwt
        )

    # Issuing via ap2_mandate_jwt alone still binds 1:1 to apr2, settles it, and blocks reuse
    cred2 = svc.issue_credential(
        "cred-agent", idempotency_key="cred-jwt-only", ap2_mandate_jwt=apr2.mandate_jwt
    )
    assert cred2["approval_id"] == apr2.id
    assert svc.get_budget("cred-agent")["settled_micros"] == to_micros("155.00")
    with pytest.raises(PermissionError, match="already been settled"):
        svc.issue_credential(
            "cred-agent", idempotency_key="cred-jwt-reuse", ap2_mandate_jwt=apr2.mandate_jwt
        )

    ledger.close()
    store.close()


async def test_pay_x402_strict_one_to_one_domain_host_and_cross_tool_binding() -> None:
    policy = SpendPolicy(
        agent_id="x402-1to1-agent",
        currency="USDC",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="200.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["api.x402.dev"]),
    )
    facilitator = InMemoryFacilitator(payer_address="x402-1to1-agent")
    paid_api = FastAPI()
    paid_api.add_middleware(
        X402Middleware,
        routes=[
            X402RoutePrice(
                path="/data",
                method="GET",
                amount_micros=to_micros("80.00"),
                pay_to="merchant-wallet",
                asset="USDC",
                network="base-sepolia",
            ),
            X402RoutePrice(
                path="/wrong-asset",
                method="GET",
                amount_micros=to_micros("80.00"),
                pay_to="merchant-wallet",
                asset="EURC",
                network="base-sepolia",
            ),
        ],
        verifier=facilitator,
    )

    @paid_api.get("/data")
    async def data_ep() -> dict[str, Any]:
        return {"ok": True}

    @paid_api.get("/wrong-asset")
    async def wrong_asset_ep() -> dict[str, Any]:
        return {"ok": True}

    app = create_app(
        policy=policy,
        x402_settler=facilitator,
        x402_transport=httpx.ASGITransport(app=paid_api),
    )
    svc: PerkfoldService = app.state.service

    pending = svc.request_approval(
        "x402-1to1-agent",
        merchant="merchant-wallet",
        domain="api.x402.dev",
        amount="80.00",
        currency="USDC",
        category="data",
        idempotency_key="x402-1to1-apr",
    )
    approved = svc.resolve_approval(pending.id, approved=True)

    # 1. Spoofed domain= parameter when URL host differs is rejected before any network call
    with pytest.raises(X402PolicyDeniedError, match="does not match target URL host"):
        await svc.pay_x402(
            "x402-1to1-agent",
            url="https://evil.example/data",
            domain="api.x402.dev",
            category="data",
            idempotency_key="x402-spoof-domain",
            approval_id=approved.id,
        )

    # 2. Changed category or changed asset after approval is rejected; reservation stays pending
    with pytest.raises(X402PolicyDeniedError, match="category changed after approval"):
        await svc.pay_x402(
            "x402-1to1-agent",
            url="https://api.x402.dev/data",
            category="other",
            idempotency_key="x402-wrong-cat",
            approval_id=approved.id,
        )
    with pytest.raises(X402PolicyDeniedError, match="changed after approval"):
        await svc.pay_x402(
            "x402-1to1-agent",
            url="https://api.x402.dev/wrong-asset",
            category="data",
            idempotency_key="x402-wrong-asset",
            approval_id=approved.id,
        )
    assert svc.get_budget("x402-1to1-agent")["settled_micros"] == 0
    assert svc.get_budget("x402-1to1-agent")["pending_micros"] == to_micros("80.00")

    # 3. Exact 1:1 match settles once; same idempotency_key replays without re-settling
    res1 = await svc.pay_x402(
        "x402-1to1-agent",
        url="https://api.x402.dev/data",
        category="data",
        idempotency_key="x402-settle-1",
        approval_id=approved.id,
    )
    assert res1["paid"] is True
    assert svc.get_budget("x402-1to1-agent")["settled_micros"] == to_micros("80.00")

    res1_replay = await svc.pay_x402(
        "x402-1to1-agent",
        url="https://api.x402.dev/data",
        category="data",
        idempotency_key="x402-settle-1",
        approval_id=approved.id,
    )
    assert res1_replay == res1

    # 4. Reusing the same approval_id with a NEW idempotency_key or via issue_credential is blocked
    with pytest.raises(PermissionError, match="already been settled"):
        await svc.pay_x402(
            "x402-1to1-agent",
            url="https://api.x402.dev/data",
            category="data",
            idempotency_key="x402-settle-2",
            approval_id=approved.id,
        )
    with pytest.raises(PermissionError, match="already been settled"):
        svc.issue_credential(
            "x402-1to1-agent",
            idempotency_key="cred-after-x402",
            approval_id=approved.id,
        )

    await app.state.container.aclose()
