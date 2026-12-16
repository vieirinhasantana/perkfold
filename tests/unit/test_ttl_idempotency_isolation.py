"""Unit & HTTP tests for reservation TTL, strict payload_hash idempotency, and isolation."""

from __future__ import annotations

import asyncio
import re
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from core_auth import MLDSAKeyPair, verify_jwt
from core_ledger import SQLiteLedger, to_micros
from core_x402 import (
    InMemoryFacilitator,
    X402Middleware,
    X402PolicyDeniedError,
    X402RoutePrice,
)
from fastapi import FastAPI

from perkfold import (
    HoldExpiredInsufficientBudgetError,
    IdempotencyMismatchError,
    PerkfoldService,
    PerkfoldSQLiteLedger,
    PerkfoldStore,
    PolicyLimits,
    PolicyRules,
    PostgresPerkfoldLedger,
    PostgresPerkfoldStore,
    SpendPolicy,
    compute_ledger_payload_hash,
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

    example_pol = load_policy_yaml(Path(__file__).resolve().parents[2] / "policy.example.yaml")
    assert example_pol.reservation_ttl_seconds == 900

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
        reservation_ttl_seconds=900,
    )
    if backend == "sqlite":
        ledger: Any = SQLiteLedger(":memory:")
        store: Any = PerkfoldStore(":memory:")
    else:
        ledger = PostgresPerkfoldLedger(conn=_MockPgConn())
        store = PostgresPerkfoldStore(conn=_MockPgConn())

    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    # Abandon an $80 pending_human approval (default 15 min TTL = 900s)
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
    assert abandoned.expires_at == t0 + timedelta(minutes=15)

    # Minute 14 (before TTL expires): daily cap ($100) blocks another $30 spend
    within_ttl = t0 + timedelta(minutes=14)
    budget_before = svc.get_budget("ttl-agent", now=within_ttl)
    assert budget_before["pending_micros"] == to_micros("80.00")
    assert budget_before["daily_remaining_micros"] == to_micros("20.00")
    check_before = svc.check_policy(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        now=within_ttl,
    )
    assert check_before.decision == "denied"

    # Minute 15 (expires_at <= now): get_budget auto-expires hold and frees daily cap
    at_expiry = t0 + timedelta(minutes=15)
    budget_after = svc.get_budget("ttl-agent", now=at_expiry)
    assert budget_after["pending_micros"] == 0
    assert budget_after["daily_remaining_micros"] == to_micros("100.00")
    assert budget_after["available_micros"] == to_micros("100.00")

    # Verify the underlying reservation row transitioned to status='expired'
    if backend == "sqlite":
        res_row = ledger._conn.execute(
            "SELECT status FROM reservations WHERE id = ?", (abandoned.reservation_id,)
        ).fetchone()
    else:
        res_row = ledger._direct_conn._sqlite.execute(
            "SELECT status FROM reservations WHERE id = ?", (abandoned.reservation_id,)
        ).fetchone()
    assert res_row is not None
    assert res_row["status"] == "expired"

    check_after = svc.check_policy(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        now=at_expiry,
    )
    assert check_after.decision == "approved"

    fresh = svc.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        idempotency_key="apr-ttl-2",
        now=at_expiry,
    )
    assert fresh.status == "approved"

    # Minute 16 late approval: the fresh $30 hold leaves only $70 free,
    # so the expired $80 hold returns explicit HOLD_EXPIRED_INSUFFICIENT_BUDGET.
    minute_16 = t0 + timedelta(minutes=16)
    stored_abandoned = store.get_approval(abandoned.id)
    assert stored_abandoned is not None
    assert stored_abandoned.status == "expired"
    with pytest.raises(
        HoldExpiredInsufficientBudgetError, match="HOLD_EXPIRED_INSUFFICIENT_BUDGET"
    ) as err_info:
        svc.resolve_approval(abandoned.id, approved=True, now=minute_16)
    assert err_info.value.code == "HOLD_EXPIRED_INSUFFICIENT_BUDGET"
    budget_final = svc.get_budget("ttl-agent", now=minute_16)
    assert budget_final["pending_micros"] == to_micros("30.00")
    assert budget_final["daily_remaining_micros"] == to_micros("70.00")
    assert budget_final["available_micros"] == to_micros("70.00")

    ledger.close()
    store.close()


def test_late_approval_re_reserves_expired_hold_when_capacity_available() -> None:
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
    ledger = SQLiteLedger(":memory:")
    store = PerkfoldStore(":memory:")
    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)
    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    pending = svc.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="80.00",
        currency="USD",
        idempotency_key="late-reserve-1",
        now=t0,
    )
    assert pending.status == "pending_human"
    old_reservation_id = pending.reservation_id

    late = svc.resolve_approval(
        pending.id, approved=True, now=t0 + timedelta(seconds=61)
    )
    assert late.status == "approved"
    assert late.reservation_id is not None
    assert late.reservation_id != old_reservation_id
    assert late.expires_at == t0 + timedelta(seconds=121)
    assert svc.get_budget("ttl-agent", now=t0 + timedelta(seconds=61))[
        "pending_micros"
    ] == to_micros("80.00")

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
    assert a1.policy_hash
    assert a1.payload_hash == compute_payload_hash(
        agent_id="idem-agent-1",
        merchant="Stripe",
        domain="api.stripe.com",
        amount_micros=to_micros("20.00"),
        currency="USD",
        protocol="approval",
        policy_hash=a1.policy_hash,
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


async def test_x402_approval_binding_rejects_changed_price_and_payee() -> None:
    async def _scenario(
        price_micros: int, pay_to: str, *, expected_ok: bool
    ) -> None:
        paid_api = FastAPI()
        facilitator = InMemoryFacilitator(payer_address="x402-binding-agent")
        paid_api.add_middleware(
            X402Middleware,
            routes=[
                X402RoutePrice(
                    path="/data",
                    method="GET",
                    amount_micros=price_micros,
                    pay_to=pay_to,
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
            agent_id="x402-binding-agent",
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
        approval = svc.request_approval(
            "x402-binding-agent",
            merchant="merchant-wallet",
            domain="api.x402.dev",
            amount="80.00",
            currency="USDC",
            idempotency_key="apr-x402-binding",
        )
        assert approval.status == "pending_human"
        approved = svc.resolve_approval(approval.id, approved=True)
        assert approved.status == "approved"

        if expected_ok:
            result = await svc.pay_x402(
                "x402-binding-agent",
                url="https://api.x402.dev/data",
                idempotency_key="x402-binding-1",
                approval_id=approval.id,
            )
            assert result["paid"] is True
            assert svc.get_budget("x402-binding-agent")[
                "settled_micros"
            ] == to_micros("80.00")
        else:
            with pytest.raises(
                X402PolicyDeniedError, match="changed after approval"
            ):
                await svc.pay_x402(
                    "x402-binding-agent",
                    url="https://api.x402.dev/data",
                    idempotency_key="x402-binding-1",
                    approval_id=approval.id,
                )
            budget = svc.get_budget("x402-binding-agent")
            assert budget["settled_micros"] == 0
            assert budget["pending_micros"] == to_micros("80.00")
        await app.state.container.aclose()

    await _scenario(to_micros("80.00"), "merchant-wallet", expected_ok=True)
    await _scenario(to_micros("90.00"), "merchant-wallet", expected_ok=False)
    await _scenario(to_micros("80.00"), "other-wallet", expected_ok=False)


async def test_late_approval_http_admin_approve_returns_409_hold_expired_code() -> None:
    policy = SpendPolicy(
        agent_id="http-ttl-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="100.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["stripe.com"]),
        reservation_ttl_seconds=900,
    )
    app = create_app(policy=policy, admin_secret="ttl-admin-secret")
    svc: PerkfoldService = app.state.service
    t0 = datetime.now(UTC) - timedelta(minutes=16)

    expired_hold = svc.request_approval(
        "http-ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="80.00",
        currency="USD",
        idempotency_key="http-late-1",
        now=t0,
    )
    # Consume $30 now (after the 15-min hold already expired), leaving only $70 remaining
    fresh = svc.request_approval(
        "http-ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="30.00",
        currency="USD",
        idempotency_key="http-fresh-30",
    )
    assert fresh.status == "approved"

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8001"
        ) as client,
    ):
        resp = await client.post(
            "/admin/approve",
            json={"approval_id": expired_hold.id},
            headers={"Authorization": "Bearer ttl-admin-secret"},
        )
        assert resp.status_code == 409
        assert "HOLD_EXPIRED_INSUFFICIENT_BUDGET" in resp.json()["detail"]
        assert resp.headers.get("x-perkfold-error-code") == "HOLD_EXPIRED_INSUFFICIENT_BUDGET"


@pytest.mark.parametrize("backend", ["sqlite_multi_worker", "postgres"])
def test_concurrent_late_approvals_never_overspend(backend: str, tmp_path: Path) -> None:
    policy = SpendPolicy(
        agent_id="ttl-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="120.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["stripe.com"]),
        reservation_ttl_seconds=900,
    )
    if backend == "sqlite_multi_worker":
        ledger_path = tmp_path / "shared_ledger.db"
        store_path = tmp_path / "shared_store.db"
        ledger1: Any = SQLiteLedger(ledger_path)
        store1: Any = PerkfoldStore(store_path)
        ledger2: Any = SQLiteLedger(ledger_path)
        store2: Any = PerkfoldStore(store_path)
        svc1 = PerkfoldService(ledger=ledger1, store=store1, default_policy=policy)
        svc2 = PerkfoldService(ledger=ledger2, store=store2, default_policy=policy)
    else:
        ledger1 = PostgresPerkfoldLedger(conn=_MockPgConn())
        store1 = PostgresPerkfoldStore(conn=_MockPgConn())
        ledger2 = ledger1
        store2 = store1
        svc1 = PerkfoldService(ledger=ledger1, store=store1, default_policy=policy)
        svc2 = svc1

    t0 = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
    first = svc1.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="60.00",
        currency="USD",
        idempotency_key="late-race-a",
        now=t0,
    )
    second = svc1.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="60.00",
        currency="USD",
        idempotency_key="late-race-b",
        now=t0,
    )
    assert svc1.get_budget("ttl-agent", now=t0)["daily_remaining_micros"] == 0

    # After 15m TTL both $60 holds expire; a new $50 spend consumes $50, leaving $70 free
    t15_30 = t0 + timedelta(minutes=15, seconds=30)
    consumed = svc1.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="50.00",
        currency="USD",
        idempotency_key="mid-spend-50",
        now=t15_30,
    )
    assert consumed.status == "approved"
    assert svc1.get_budget("ttl-agent", now=t15_30)["daily_remaining_micros"] == to_micros("70.00")

    # Minute 16: two concurrent late approvals for the two expired $60 holds land simultaneously
    minute_16 = t0 + timedelta(minutes=16)
    barrier = threading.Barrier(2)

    def resolve_pair(item: tuple[PerkfoldService, str]) -> str:
        svc, approval_id = item
        barrier.wait()
        try:
            svc.resolve_approval(approval_id, approved=True, now=minute_16)
            return "approved"
        except HoldExpiredInsufficientBudgetError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(resolve_pair, [(svc1, first.id), (svc2, second.id)]))

    assert sorted(outcomes) == ["HOLD_EXPIRED_INSUFFICIENT_BUDGET", "approved"]
    budget = svc1.get_budget("ttl-agent", now=minute_16)
    assert budget["total_committed_micros"] == to_micros("110.00")
    assert budget["daily_remaining_micros"] == to_micros("10.00")
    assert budget["daily_remaining_micros"] >= 0
    assert budget["total_committed_micros"] <= budget["daily_hard_cap_micros"]

    # Concurrent double-resolution of the exact same approval_id also serializes cleanly
    third = svc1.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="10.00",
        currency="USD",
        idempotency_key="same-id-race",
        now=t0 + timedelta(days=1),
    )
    # Force human approval by lowering threshold for the next-day check
    svc1.upsert_policy(
        policy.model_copy(
            update={
                "limits": PolicyLimits(
                    per_transaction_auto="5.00",
                    daily_hard_cap="120.00",
                    require_human_above="5.00",
                )
            }
        )
    )
    pending_same = svc1.request_approval(
        "ttl-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="10.00",
        currency="USD",
        idempotency_key="same-id-race-human",
        now=t0 + timedelta(days=1),
    )
    assert third.status == "approved"
    assert pending_same.status == "pending_human"

    same_barrier = threading.Barrier(2)

    def resolve_same(svc: PerkfoldService) -> str:
        same_barrier.wait()
        try:
            svc.resolve_approval(
                pending_same.id, approved=True, now=t0 + timedelta(days=1, minutes=1)
            )
            return "approved"
        except ValueError:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        same_outcomes = list(pool.map(resolve_same, [svc1, svc2]))
    assert sorted(same_outcomes) == ["approved", "conflict"]

    ledger1.close()
    store1.close()
    if backend == "sqlite_multi_worker":
        ledger2.close()
        store2.close()


def test_issue_credential_rejects_post_approval_changes(monkeypatch: Any) -> None:
    policy = SpendPolicy(
        agent_id="cred-binding-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="100.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["stripe.com"]),
    )
    ledger = SQLiteLedger(":memory:")
    store = PerkfoldStore(":memory:")
    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)

    pending = svc.request_approval(
        "cred-binding-agent",
        merchant="Stripe",
        domain="stripe.com",
        amount="80.00",
        currency="USD",
        idempotency_key="cred-binding-1",
    )
    approved = svc.resolve_approval(pending.id, approved=True)
    assert approved.status == "approved"

    mutated = approved.model_copy(deep=True)
    monkeypatch.setattr(store, "get_approval", lambda _id: mutated)
    mutated.amount_micros = to_micros("90.00")
    with pytest.raises(PermissionError, match="amount does not match"):
        svc.issue_credential(
            "cred-binding-agent",
            idempotency_key="cred-issue-1",
            approval_id=approved.id,
        )

    mutated.amount_micros = to_micros("80.00")
    mutated.merchant = "OtherPayee"
    with pytest.raises(PermissionError, match="payee does not match"):
        svc.issue_credential(
            "cred-binding-agent",
            idempotency_key="cred-issue-1",
            approval_id=approved.id,
        )

    ledger.close()
    store.close()


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_ledger_reservations_and_transactions_payload_hash_and_unique_index(
    backend: str,
) -> None:
    if backend == "sqlite":
        ledger: Any = PerkfoldSQLiteLedger(":memory:")
        raw_sqlite = ledger._conn
    else:
        pg_conn = _MockPgConn()
        ledger = PostgresPerkfoldLedger(conn=pg_conn)
        raw_sqlite = pg_conn._sqlite

    indexes = {
        row["name"]
        for row in raw_sqlite.execute(
            "SELECT name FROM sqlite_master WHERE type = 'index'"
        ).fetchall()
    }
    assert "uq_reservations_agent_idempotency" in indexes
    assert "uq_transactions_agent_idempotency" in indexes

    expected_hash = compute_ledger_payload_hash(
        agent_id="agent-a",
        amount_micros=to_micros("25.00"),
        currency="USD",
        payee="VendorA",
        protocol="rail:stripe",
    )
    res1 = ledger.reserve(
        agent_id="agent-a",
        amount_micros=to_micros("25.00"),
        currency="USD",
        idempotency_key="idem-ledger-1",
        daily_hard_cap_micros=to_micros("200.00"),
        merchant="VendorA",
        protocol="rail:stripe",
    )
    # Exact replay returns the cached reservation
    res1_replay = ledger.reserve(
        agent_id="agent-a",
        amount_micros=to_micros("25.00"),
        currency="USD",
        idempotency_key="idem-ledger-1",
        daily_hard_cap_micros=to_micros("200.00"),
        merchant="VendorA",
        protocol="rail:stripe",
    )
    assert res1_replay.id == res1.id

    res_row = raw_sqlite.execute(
        "SELECT payload_hash FROM reservations WHERE id = ?", (res1.id,)
    ).fetchone()
    assert res_row is not None
    assert res_row["payload_hash"] == expected_hash

    # Same (agent_id, idempotency_key) with altered payee / amount / currency / protocol -> mismatch
    for bad_kwargs in (
        {
            "merchant": "VendorB",
            "amount_micros": to_micros("25.00"),
            "currency": "USD",
            "protocol": "rail:stripe",
        },
        {
            "merchant": "VendorA",
            "amount_micros": to_micros("26.00"),
            "currency": "USD",
            "protocol": "rail:stripe",
        },
        {
            "merchant": "VendorA",
            "amount_micros": to_micros("25.00"),
            "currency": "EUR",
            "protocol": "rail:stripe",
        },
        {
            "merchant": "VendorA",
            "amount_micros": to_micros("25.00"),
            "currency": "USD",
            "protocol": "rail:pix",
        },
    ):
        with pytest.raises(IdempotencyMismatchError, match="IDEMPOTENCY_MISMATCH") as err_info:
            ledger.reserve(
                agent_id="agent-a",
                idempotency_key="idem-ledger-1",
                daily_hard_cap_micros=to_micros("200.00"),
                **bad_kwargs,
            )
        assert err_info.value.code == "IDEMPOTENCY_MISMATCH"

    # Different agent_id using the exact same idempotency_key is isolated cleanly
    res_other = ledger.reserve(
        agent_id="agent-b",
        amount_micros=to_micros("40.00"),
        currency="USD",
        idempotency_key="idem-ledger-1",
        daily_hard_cap_micros=to_micros("200.00"),
        merchant="OtherVendor",
        protocol="rail:stripe",
    )
    assert res_other.agent_id == "agent-b"
    assert res_other.id != res1.id

    # Settle stores canonical payload_hash in transactions, replays exact match, rejects mismatch
    _, tx1, rcpt1 = ledger.settle(
        res1.id,
        protocol="rail:stripe",
        merchant="VendorA",
        actual_amount_micros=to_micros("25.00"),
        idempotency_key="idem-ledger-1",
    )
    tx_row = raw_sqlite.execute(
        "SELECT payload_hash FROM transactions WHERE id = ?", (tx1.id,)
    ).fetchone()
    assert tx_row is not None
    assert tx_row["payload_hash"] == expected_hash

    _, tx1_replay, rcpt1_replay = ledger.settle(
        res1.id,
        protocol="rail:stripe",
        merchant="VendorA",
        actual_amount_micros=to_micros("25.00"),
        idempotency_key="idem-ledger-1",
    )
    assert tx1_replay.id == tx1.id
    assert rcpt1_replay.receipt_hash == rcpt1.receipt_hash

    with pytest.raises(IdempotencyMismatchError, match="IDEMPOTENCY_MISMATCH"):
        ledger.settle(
            res1.id,
            protocol="rail:stripe",
            merchant="EvilVendor",
            actual_amount_micros=to_micros("25.00"),
            idempotency_key="idem-ledger-1",
        )

    ledger.close()


async def test_ten_parallel_requests_and_altered_payee_or_amount_rejected_with_409() -> None:
    policy = SpendPolicy(
        agent_id="parallel-idem-agent",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="50.00",
            daily_hard_cap="100.00",
            require_human_above="50.00",
        ),
        rules=PolicyRules(allowed_domains=["api.stripe.com"]),
    )
    outbound_calls: list[dict[str, str]] = []

    async def slow_stripe_handler(request: httpx.Request) -> httpx.Response:
        await asyncio.sleep(0.01)
        form = {k: v[0] for k, v in parse_qs(request.content.decode("utf-8")).items()}
        outbound_calls.append(form)
        return httpx.Response(
            200,
            json={
                "id": f"pi_par_{len(outbound_calls)}",
                "status": "succeeded",
                "amount": int(form["amount"]),
                "currency": form["currency"],
                "latest_charge": {"id": f"ch_par_{len(outbound_calls)}"},
            },
        )

    app = create_app(
        policy=policy,
        stripe_secret_key="sk_test_parallel",
        stripe_default_payment_method="pm_server_parallel",
        stripe_transport=httpx.MockTransport(slow_stripe_handler),
    )

    pay_body = {
        "agent_id": "parallel-idem-agent",
        "rail": "stripe",
        "amount": "15.00",
        "currency": "USD",
        "recipient": "Acme Corp",
        "domain": "api.stripe.com",
        "idempotency_key": "parallel-pay-10",
    }

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 10 parallel identical POST /oss/payments requests execute outbound I/O once
        responses = await asyncio.gather(
            *(client.post("/oss/payments", json=pay_body) for _ in range(10))
        )
        assert all(r.status_code == 200 for r in responses)
        bodies = [r.json() for r in responses]
        assert len({b["transaction_id"] for b in bodies}) == 1
        assert len({b["reservation_id"] for b in bodies}) == 1
        assert len({b["receipt_hash"] for b in bodies}) == 1
        assert len({b["provider_ref"] for b in bodies}) == 1
        assert len(outbound_calls) == 1
        assert app.state.service.get_budget("parallel-idem-agent")["settled_micros"] == to_micros(
            "15.00"
        )

        # Retry with altered payee -> 409 Conflict (IDEMPOTENCY_MISMATCH)
        altered_payee = await client.post(
            "/oss/payments",
            json={**pay_body, "recipient": "Evil Corp"},
        )
        assert altered_payee.status_code == 409
        assert "IDEMPOTENCY_MISMATCH" in altered_payee.json()["detail"]
        assert altered_payee.headers.get("x-perkfold-error-code") == "IDEMPOTENCY_MISMATCH"

        # Retry with altered amount -> 409 Conflict (IDEMPOTENCY_MISMATCH)
        altered_amount = await client.post(
            "/oss/payments",
            json={**pay_body, "amount": "16.00"},
        )
        assert altered_amount.status_code == 409
        assert "IDEMPOTENCY_MISMATCH" in altered_amount.json()["detail"]
        assert altered_amount.headers.get("x-perkfold-error-code") == "IDEMPOTENCY_MISMATCH"
        assert len(outbound_calls) == 1

        # 10 parallel identical POST /oss/approvals requests return the same approval & reservation
        apr_body = {
            "agent_id": "parallel-idem-agent",
            "merchant": "Acme Corp",
            "domain": "api.stripe.com",
            "amount": "20.00",
            "currency": "USD",
            "idempotency_key": "parallel-apr-10",
        }
        apr_resps = await asyncio.gather(
            *(client.post("/oss/approvals", json=apr_body) for _ in range(10))
        )
        assert all(r.status_code == 200 for r in apr_resps)
        apr_bodies = [r.json() for r in apr_resps]
        assert len({b["id"] for b in apr_bodies}) == 1
        assert len({b["reservation_id"] for b in apr_bodies}) == 1

        # Altered payee or amount on approval idempotency_key -> 409 Conflict
        assert (
            await client.post("/oss/approvals", json={**apr_body, "merchant": "Other Merchant"})
        ).status_code == 409
        assert (
            await client.post("/oss/approvals", json={**apr_body, "amount": "21.00"})
        ).status_code == 409
