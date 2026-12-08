"""Unit & HTTP tests for reservation TTL, strict payload_hash idempotency, and isolation."""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from core_auth import MLDSAKeyPair, verify_jwt
from core_ledger import SQLiteLedger, to_micros
from core_x402 import InMemoryFacilitator, X402Middleware, X402RoutePrice
from fastapi import FastAPI

from perkfold import (
    IdempotencyMismatchError,
    PerkfoldService,
    PerkfoldStore,
    PolicyLimits,
    PolicyRules,
    PostgresPerkfoldLedger,
    PostgresPerkfoldStore,
    SpendPolicy,
    compute_payload_hash,
    create_app,
    load_policy_yaml,
)


class _MockPgCursor:
    def __init__(self, sqlite_conn: sqlite3.Connection) -> None:
        self._conn = sqlite_conn
        self._cur: sqlite3.Cursor | None = None
        self.rowcount = 0

    def __enter__(self) -> _MockPgCursor:
        return self

    def __exit__(self, *args: object) -> None:
        if self._cur is not None:
            self._cur.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        normalized = " ".join(sql.split())
        if normalized.startswith("SELECT pg_advisory_xact_lock"):
            return
        translated = re.sub(r"\s+FOR UPDATE\b", "", sql).replace("%s", "?")
        self._cur = self._conn.execute(translated, params)
        self.rowcount = self._cur.rowcount

    def fetchone(self) -> dict[str, Any] | None:
        if self._cur is None:
            return None
        row = self._cur.fetchone()
        return dict(row) if row is not None else None

    def fetchall(self) -> list[dict[str, Any]]:
        if self._cur is None:
            return []
        return [dict(r) for r in self._cur.fetchall()]


class _MockPgConn:
    def __init__(self) -> None:
        self._sqlite = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self._sqlite.row_factory = sqlite3.Row

    def cursor(self) -> _MockPgCursor:
        return _MockPgCursor(self._sqlite)

    def close(self) -> None:
        self._sqlite.close()


def test_policy_yaml_reservation_ttl_defaults_and_override() -> None:
    default_pol = SpendPolicy()
    assert default_pol.reservation_ttl_seconds == 900
    assert default_pol.credential_ttl_seconds == 300

    loaded = load_policy_yaml(
        """
version: "1.0"
agent_id: "ttl-agent"
currency: "USD"
reservation_ttl_seconds: 120
credential_ttl_seconds: 180
"""
    )
    assert loaded.reservation_ttl_seconds == 120
    assert loaded.credential_ttl_seconds == 180


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_reservation_ttl_auto_expires_abandoned_pending_human_holds(backend: str) -> None:
    policy = SpendPolicy(
        agent_id="ttl-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="100.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["stripe.com"]),
        reservation_ttl_seconds=60,
    )
    if backend == "sqlite":
        ledger: Any = SQLiteLedger(":memory:")
        store: Any = PerkfoldStore(":memory:")
    else:
        ledger = PostgresPerkfoldLedger(conn=_MockPgConn())
        store = PostgresPerkfoldStore(conn=_MockPgConn())

    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    # Abandon a $80 pending_human approval
    abandoned = svc.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="80.00",
        currency="USD",
        idempotency_key="apr-ttl-1",
        now=t0,
    )
    assert abandoned.status == "pending_human"
    assert abandoned.expires_at == t0 + timedelta(seconds=60)

    # Before TTL expires: daily cap ($100) blocks another $30 spend
    within_ttl = t0 + timedelta(seconds=30)
    assert svc.get_budget("ttl-agent", now=within_ttl)["pending_micros"] == to_micros("80.00")
    check_before = svc.check_policy(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        now=within_ttl,
    )
    assert check_before.decision == "denied"

    # After TTL expires: get_budget, check_policy, and request_approval free the $80 hold
    after_ttl = t0 + timedelta(seconds=61)
    budget_after = svc.get_budget("ttl-agent", now=after_ttl)
    assert budget_after["pending_micros"] == 0
    assert budget_after["available_micros"] == to_micros("100.00")

    check_after = svc.check_policy(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        now=after_ttl,
    )
    assert check_after.decision == "approved"

    fresh = svc.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        idempotency_key="apr-ttl-2",
        now=after_ttl,
    )
    assert fresh.status == "approved"

    # Abandoned approval is marked expired and cannot be resolved late
    stored_abandoned = store.get_approval(abandoned.id)
    assert stored_abandoned is not None
    assert stored_abandoned.status == "expired"
    with pytest.raises(ValueError, match="expired"):
        svc.resolve_approval(abandoned.id, approved=True, now=after_ttl)

    ledger.close()
    store.close()


async def test_strict_payload_hash_idempotency_and_multi_agent_isolation() -> None:
    policy = SpendPolicy(
        agent_id="idem-agent-1",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="300.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["api.stripe.com", "issuing.stripe.com", "api.x402.dev"]),
        credential_ttl_seconds=180,
    )
    stripe_calls: list[str] = []
    captured_metadata: list[dict[str, str]] = []

    def stripe_handler(request: httpx.Request) -> httpx.Response:
        form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
        stripe_calls.append(request.url.path)
        if request.url.path == "/v1/issuing/cards":
            captured_metadata.append(
                {k: v for k, v in form.items() if k.startswith("metadata[")}
            )
            return httpx.Response(
                200,
                json={
                    "id": "ic_strict_1",
                    "status": "active",
                    "brand": "Visa",
                    "last4": "4242",
                    "exp_month": 12,
                    "exp_year": 2030,
                    "currency": "usd",
                },
            )
        return httpx.Response(
            200,
            json={
                "id": "pi_strict_1",
                "status": "succeeded",
                "amount": int(form["amount"]),
                "currency": "usd",
                "latest_charge": {
                    "id": "ch_1",
                    "receipt_url": "https://pay.stripe.com/receipts/ch_1",
                },
            },
        )

    signing_key = MLDSAKeyPair.generate()
    app = create_app(
        policy=policy,
        signing_key=signing_key,
        stripe_secret_key="sk_test_strict",
        stripe_default_cardholder_id="ich_strict",
        stripe_transport=httpx.MockTransport(stripe_handler),
    )
    svc: PerkfoldService = app.state.service

    # 1. Approval same key + same payload replays; changed amount raises IDEMPOTENCY_MISMATCH
    a1 = svc.request_approval(
        "idem-agent-1",
        merchant="Stripe",
        domain="api.stripe.com",
        amount="20.00",
        currency="USD",
        idempotency_key="shared-k1",
    )
    a1_replay = svc.request_approval(
        "idem-agent-1",
        merchant="Stripe",
        domain="api.stripe.com",
        amount="20.00",
        currency="USD",
        idempotency_key="shared-k1",
    )
    assert a1_replay.id == a1.id
    assert a1.payload_hash == compute_payload_hash(
        merchant="Stripe",
        domain="api.stripe.com",
        amount_micros=to_micros("20.00"),
        currency="USD",
        protocol="approval",
    )
    with pytest.raises(IdempotencyMismatchError, match="IDEMPOTENCY_MISMATCH") as err_info:
        svc.request_approval(
            "idem-agent-1",
            merchant="Stripe",
            domain="api.stripe.com",
            amount="21.00",
            currency="USD",
            idempotency_key="shared-k1",
        )
    assert err_info.value.code == "IDEMPOTENCY_MISMATCH"

    # Different agent using the exact same idempotency_key is isolated cleanly
    a_other = svc.request_approval(
        "idem-agent-2",
        merchant="OtherVendor",
        domain="api.stripe.com",
        amount="10.00",
        currency="USD",
        idempotency_key="shared-k1",
    )
    assert a_other.agent_id == "idem-agent-2"

    # 2. Short-lived single-use credential + strict idempotency on issue_credential
    cred1 = svc.issue_credential(
        "idem-agent-1", idempotency_key="cred-strict", approval_id=a1.id
    )
    cred2 = svc.issue_credential(
        "idem-agent-1", idempotency_key="cred-strict", approval_id=a1.id
    )
    assert cred1["jti"] == cred2["jti"]
    assert cred1["single_use"] is True
    assert cred1["ttl_seconds"] == 180
    claims = verify_jwt(cred1["credential_token"], signing_key, expected_issuer="perkfold-oss")
    assert claims["single_use"] is True
    assert claims["jti"] == cred1["jti"]

    a2 = svc.request_approval(
        "idem-agent-1",
        merchant="Stripe",
        domain="api.stripe.com",
        amount="15.00",
        currency="USD",
        idempotency_key="shared-k2",
    )
    with pytest.raises(IdempotencyMismatchError, match="IDEMPOTENCY_MISMATCH"):
        svc.issue_credential("idem-agent-1", idempotency_key="cred-strict", approval_id=a2.id)

    # 3. MPP strict idempotency
    mpp1 = svc.open_mpp_session(
        "idem-agent-1",
        merchant="StreamVendor",
        domain="api.stripe.com",
        max_amount="15.00",
        currency="USD",
        idempotency_key="mpp-strict",
    )
    assert svc.open_mpp_session(
        "idem-agent-1",
        merchant="StreamVendor",
        domain="api.stripe.com",
        max_amount="15.00",
        currency="USD",
        idempotency_key="mpp-strict",
    ).id == mpp1.id
    with pytest.raises(IdempotencyMismatchError, match="IDEMPOTENCY_MISMATCH"):
        svc.open_mpp_session(
            "idem-agent-1",
            merchant="EvilVendor",
            domain="api.stripe.com",
            max_amount="15.00",
            currency="USD",
            idempotency_key="mpp-strict",
        )

    # 4. REST HTTP 409 Conflict + Stripe replay without duplicate outbound HTTP calls
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        pi_ok = await client.post(
            "/oss/payments",
            json={
                "agent_id": "idem-agent-1",
                "rail": "stripe",
                "amount": "10.00",
                "currency": "USD",
                "recipient": "Cloud",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-http-1",
                "params": {"payment_method": "pm_card_visa"},
            },
        )
        assert pi_ok.status_code == 200
        pi_replay = await client.post(
            "/oss/payments",
            json={
                "agent_id": "idem-agent-1",
                "rail": "stripe",
                "amount": "10.00",
                "currency": "USD",
                "recipient": "Cloud",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-http-1",
                "params": {"payment_method": "pm_card_visa"},
            },
        )
        assert pi_replay.status_code == 200
        assert stripe_calls.count("/v1/payment_intents") == 1

        pi_conflict = await client.post(
            "/oss/payments",
            json={
                "agent_id": "idem-agent-1",
                "rail": "stripe",
                "amount": "11.00",
                "currency": "USD",
                "recipient": "Cloud",
                "domain": "api.stripe.com",
                "idempotency_key": "pi-http-1",
                "params": {"payment_method": "pm_card_visa"},
            },
        )
        assert pi_conflict.status_code == 409
        assert "IDEMPOTENCY_MISMATCH" in pi_conflict.json()["detail"]

        apr_conflict = await client.post(
            "/oss/approvals",
            json={
                "agent_id": "idem-agent-1",
                "merchant": "Stripe",
                "domain": "api.stripe.com",
                "amount": "25.00",
                "currency": "USD",
                "idempotency_key": "shared-k1",
            },
        )
        assert apr_conflict.status_code == 409

        card_resp = await client.post(
            "/oss/payments",
            json={
                "agent_id": "idem-agent-1",
                "rail": "stripe",
                "amount": "12.00",
                "currency": "USD",
                "recipient": "Cloud",
                "domain": "issuing.stripe.com",
                "idempotency_key": "card-single-1",
                "params": {"mode": "virtual_card"},
            },
        )
        assert card_resp.status_code == 200
        assert captured_metadata[0]["metadata[perkfold_single_use]"] == "true"


async def test_x402_strict_idempotency_replay_and_mismatch() -> None:
    paid_api = FastAPI()
    facilitator = InMemoryFacilitator(payer_address="x402-idem-agent")
    paid_api.add_middleware(
        X402Middleware,
        routes=[
            X402RoutePrice(
                path="/data",
                method="GET",
                amount_micros=to_micros("5.00"),
                pay_to="merchant-wallet",
                asset="USDC",
                network="base-sepolia",
            )
        ],
        verifier=facilitator,
    )

    @paid_api.get("/data")
    async def data_endpoint() -> dict[str, str]:
        return {"ok": "paid"}

    policy = SpendPolicy(
        agent_id="x402-idem-agent",
        currency="USDC",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="100.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["api.x402.dev"]),
    )
    app = create_app(
        policy=policy,
        x402_settler=facilitator,
        x402_transport=httpx.ASGITransport(app=paid_api),
    )
    svc: PerkfoldService = app.state.service

    r1 = await svc.pay_x402(
        "x402-idem-agent", url="https://api.x402.dev/data", idempotency_key="x402-k1"
    )
    r2 = await svc.pay_x402(
        "x402-idem-agent", url="https://api.x402.dev/data", idempotency_key="x402-k1"
    )
    assert r1 == r2
    assert svc.get_budget("x402-idem-agent")["settled_micros"] == to_micros("5.00")

    with pytest.raises(IdempotencyMismatchError, match="IDEMPOTENCY_MISMATCH"):
        await svc.pay_x402(
            "x402-idem-agent", url="https://api.x402.dev/other", idempotency_key="x402-k1"
        )

    await app.state.container.aclose()
