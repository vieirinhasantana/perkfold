"""End-to-end verification of all 9 r/mcp + Medium community security & concurrency specs."""

from __future__ import annotations

import asyncio
import re
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from core_ledger import to_micros
from core_x402 import InMemoryFacilitator, X402Middleware, X402PolicyDeniedError, X402RoutePrice
from fastapi import FastAPI

from perkfold import (
    DuplicateIntentWindowError,
    HoldExpiredInsufficientBudgetError,
    PaymentExecutionResult,
    PaymentRailInfo,
    PaymentRequest,
    PerkfoldService,
    PerkfoldSQLiteLedger,
    PerkfoldStore,
    PolicyChangedReapprovalRequiredError,
    PolicyLimits,
    PolicyRules,
    PostgresPerkfoldLedger,
    PostgresPerkfoldStore,
    SpendPolicy,
    compute_ledger_payload_hash,
    compute_policy_hash,
    create_app,
)


class _MockPgCursor:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._cur: sqlite3.Cursor | None = None
        self.rowcount = 0

    def __enter__(self) -> _MockPgCursor:
        return self

    def __exit__(self, *args: object) -> None:
        if self._cur is not None:
            self._cur.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        normalized = " ".join(sql.split())
        if normalized.startswith(
            ("SELECT pg_advisory_xact_lock", "SELECT pg_advisory_lock", "SELECT pg_advisory_unlock")
        ):
            return
        if normalized.startswith("ALTER TABLE") and "DROP CONSTRAINT IF EXISTS" in normalized:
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


class _DummyConnector:
    @property
    def info(self) -> PaymentRailInfo:
        return PaymentRailInfo(
            name="pix",
            description="Mock PIX connector",
            supported_currencies=("BRL", "USD"),
            kind="webhook",
        )

    async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
        return PaymentExecutionResult(
            rail="pix",
            provider_ref=f"pix_{request.idempotency_key}",
            status="settled",
            settle_immediately=True,
        )

    async def aclose(self) -> None:
        return None


def _brl_policy(
    *,
    auto_limit: str = "50.00",
    daily_cap: str = "100.00",
    ttl_seconds: int = 900,
    dup_window_seconds: int = 60,
) -> SpendPolicy:
    return SpendPolicy(
        agent_id="agent-01",
        currency="BRL",
        limits=PolicyLimits(
            per_transaction_auto=auto_limit,
            require_human_above=auto_limit,
            daily_hard_cap=daily_cap,
        ),
        rules=PolicyRules(allowed_domains=["api.vendor.com.br"]),
        reservation_ttl_seconds=ttl_seconds,
        duplicate_intent_window_seconds=dup_window_seconds,
    )


async def test_1_ten_parallel_40_against_100_daily_hard_cap() -> None:
    app = create_app(policy=_brl_policy(auto_limit="50.00", daily_cap="100.00"), admin_secret="adm")
    svc: PerkfoldService = app.state.service
    try:
        results = await asyncio.gather(
            *(
                asyncio.to_thread(
                    svc.request_approval,
                    "agent-01",
                    merchant="VendorBR",
                    domain="api.vendor.com.br",
                    amount="40.00",
                    currency="BRL",
                    idempotency_key=f"par-40-{idx}",
                )
                for idx in range(10)
            )
        )
        statuses = [r.status for r in results]
        assert statuses.count("approved") == 2
        assert statuses.count("denied") == 8
        budget = svc.get_budget("agent-01")
        assert budget["pending_micros"] == to_micros("80.00")
        assert budget["daily_remaining_micros"] == to_micros("20.00")
    finally:
        await app.state.container.aclose()


def test_2_ttl_expiry_frees_budget_for_new_task() -> None:
    ledger = PerkfoldSQLiteLedger(":memory:")
    store = PerkfoldStore(":memory:")
    svc = PerkfoldService(
        ledger=ledger,
        store=store,
        default_policy=_brl_policy(auto_limit="50.00", daily_cap="100.00", ttl_seconds=900),
    )
    t0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC)
    hold = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="80.00",
        currency="BRL",
        idempotency_key="ttl-hold-1",
        now=t0,
    )
    assert hold.status == "pending_human"
    assert svc.get_budget("agent-01", now=t0)["daily_remaining_micros"] == to_micros("20.00")

    t_after = t0 + timedelta(seconds=901)
    assert svc.get_budget("agent-01", now=t_after)["daily_remaining_micros"] == to_micros("100.00")

    next_task = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="45.00",
        currency="BRL",
        idempotency_key="ttl-next-1",
        now=t_after,
    )
    assert next_task.status == "approved"
    ledger.close()
    store.close()


async def test_3_late_approval_minute_16_returns_hold_expired_insufficient_budget() -> None:
    app = create_app(
        policy=_brl_policy(auto_limit="50.00", daily_cap="100.00", ttl_seconds=900),
        admin_secret="adm-sec",
    )
    svc: PerkfoldService = app.state.service
    t0 = datetime(2026, 12, 16, 10, 0, 0, tzinfo=UTC)
    hold = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="80.00",
        currency="BRL",
        idempotency_key="late-16-hold",
        now=t0,
    )
    assert hold.status == "pending_human"

    # Minute 15.5: hold expired, another task consumes R$ 45 of the R$ 100 daily cap
    t_consume = t0 + timedelta(minutes=15, seconds=30)
    other = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="45.00",
        currency="BRL",
        idempotency_key="late-16-consumer",
        now=t_consume,
    )
    assert other.status == "approved"

    # Minute 16: late approve fails explicitly with HOLD_EXPIRED_INSUFFICIENT_BUDGET
    t_min16 = t0 + timedelta(minutes=16)
    with pytest.raises(HoldExpiredInsufficientBudgetError) as exc_info:
        svc.resolve_approval(hold.id, approved=True, now=t_min16)
    assert exc_info.value.code == "HOLD_EXPIRED_INSUFFICIENT_BUDGET"
    assert svc.get_budget("agent-01", now=t_min16)["daily_remaining_micros"] == to_micros("55.00")
    await app.state.container.aclose()


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_4_two_simultaneous_late_approvals_never_go_negative(
    backend: str, tmp_path: Path
) -> None:
    policy = _brl_policy(auto_limit="40.00", daily_cap="100.00", ttl_seconds=900)
    if backend == "sqlite":
        db_file = tmp_path / "sim_late.db"
        ledger: Any = PerkfoldSQLiteLedger(db_file)
        store: Any = PerkfoldStore(db_file)
        raw_conn = ledger._conn
    else:
        pg_ledger_conn = _MockPgConn()
        pg_store_conn = _MockPgConn()
        ledger = PostgresPerkfoldLedger(conn=pg_ledger_conn)
        store = PostgresPerkfoldStore(conn=pg_store_conn)
        raw_conn = pg_ledger_conn._sqlite

    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)
    t0 = datetime(2026, 12, 16, 11, 0, 0, tzinfo=UTC)

    # Create two R$ 60 pending_human holds via TTL expiry, then spend R$ 40 -> R$ 60 left
    h1 = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="60.00",
        currency="BRL",
        idempotency_key="sim-h1",
        now=t0,
    )
    t1 = t0 + timedelta(minutes=16)
    h2 = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="60.00",
        currency="BRL",
        idempotency_key="sim-h2",
        now=t1,
    )
    t2 = t1 + timedelta(minutes=16)
    spent_40 = svc.request_approval(
        "agent-01",
        merchant="VendorBR",
        domain="api.vendor.com.br",
        amount="40.00",
        currency="BRL",
        idempotency_key="sim-40",
        now=t2,
    )
    assert spent_40.status == "approved"
    assert svc.get_budget("agent-01", now=t2)["daily_remaining_micros"] == to_micros("60.00")

    def approve_one(apr_id: str) -> str:
        try:
            res = svc.resolve_approval(apr_id, approved=True, now=t2)
            return res.status
        except HoldExpiredInsufficientBudgetError as exc:
            return exc.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = sorted(pool.map(approve_one, [h1.id, h2.id]))

    assert outcomes == ["HOLD_EXPIRED_INSUFFICIENT_BUDGET", "approved"]
    budget = svc.get_budget("agent-01", now=t2)
    assert budget["daily_remaining_micros"] == 0
    assert budget["daily_remaining_micros"] >= 0

    approved_rows = raw_conn.execute(
        "SELECT status FROM reservations WHERE status = 'approved'"
    ).fetchall()
    assert len(approved_rows) == 2  # spent_40 + winning R$ 60 late approval
    ledger.close()
    store.close()


async def test_5_strict_idempotency_replay_and_409_conflict_on_changed_payee_or_amount() -> None:
    app = create_app(policy=_brl_policy(auto_limit="50.00", daily_cap="100.00"), admin_secret="adm")
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        payload = {
            "agent_id": "agent-01",
            "merchant": "VendorA",
            "domain": "api.vendor.com.br",
            "amount": "30.00",
            "currency": "BRL",
            "idempotency_key": "idem-strict-1",
        }
        r1 = await client.post("/oss/approvals", json=payload)
        r2 = await client.post("/oss/approvals", json=payload)
        assert r1.status_code == 200 and r2.status_code == 200
        assert r1.json()["id"] == r2.json()["id"]
        assert app.state.service.get_budget("agent-01")["pending_micros"] == to_micros("30.00")

        r_bad_amt = await client.post("/oss/approvals", json={**payload, "amount": "31.00"})
        assert r_bad_amt.status_code == 409
        assert r_bad_amt.headers["x-perkfold-error-code"] == "IDEMPOTENCY_MISMATCH"

        r_bad_payee = await client.post("/oss/approvals", json={**payload, "merchant": "VendorB"})
        assert r_bad_payee.status_code == 409
        assert r_bad_payee.headers["x-perkfold-error-code"] == "IDEMPOTENCY_MISMATCH"


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
async def test_6_duplicate_intent_window_blocks_new_key_loop_and_allows_explicit_override(
    backend: str,
) -> None:
    policy = _brl_policy(auto_limit="50.00", daily_cap="200.00", dup_window_seconds=90)
    if backend == "sqlite":
        ledger: Any = PerkfoldSQLiteLedger(":memory:")
        store: Any = PerkfoldStore(":memory:")
        raw_conn = ledger._conn
    else:
        pg_l = _MockPgConn()
        pg_s = _MockPgConn()
        ledger = PostgresPerkfoldLedger(conn=pg_l)
        store = PostgresPerkfoldStore(conn=pg_s)
        raw_conn = pg_l._sqlite

    # Verify schema columns and duplicate-intent index required by Section 2.2
    cols = {r["name"] for r in raw_conn.execute("PRAGMA table_info(reservations)").fetchall()}
    assert {"payee", "policy_hash", "payload_hash", "context_id", "expires_at"}.issubset(cols)
    idxs = {
        r["name"]
        for r in raw_conn.execute("SELECT name FROM sqlite_master WHERE type = 'index'").fetchall()
    }
    assert "idx_reservations_duplicate_intent" in idxs
    assert "uq_reservations_agent_idempotency" in idxs

    svc = PerkfoldService(ledger=ledger, store=store, default_policy=policy)
    t0 = datetime(2026, 12, 16, 14, 0, 0, tzinfo=UTC)

    first = svc.request_approval(
        "agent-01",
        merchant="VendorLoop",
        domain="api.vendor.com.br",
        amount="25.00",
        currency="BRL",
        idempotency_key="loop-key-1",
        context_id="ctx-agent-task-7",
        now=t0,
    )
    assert first.status == "approved"

    # Second attempt 10s later in same context_id with a NEW idempotency_key -> blocked!
    with pytest.raises(DuplicateIntentWindowError) as exc_loop:
        svc.request_approval(
            "agent-01",
            merchant="VendorLoop",
            domain="api.vendor.com.br",
            amount="25.00",
            currency="BRL",
            idempotency_key="loop-key-2",
            context_id="ctx-agent-task-7",
            now=t0 + timedelta(seconds=10),
        )
    assert exc_loop.value.code == "DUPLICATE_INTENT_WINDOW"
    assert svc.get_budget("agent-01", now=t0 + timedelta(seconds=10))["pending_micros"] == (
        to_micros("25.00")
    )

    # Explicit allow_repeat=True or distinct request_nonce succeeds legitimately
    repeated_ok = svc.request_approval(
        "agent-01",
        merchant="VendorLoop",
        domain="api.vendor.com.br",
        amount="25.00",
        currency="BRL",
        idempotency_key="legit-repeat-1",
        context_id="ctx-agent-task-7",
        allow_repeat=True,
        now=t0 + timedelta(seconds=15),
    )
    assert repeated_ok.status == "approved"

    nonce_1 = svc.request_approval(
        "agent-01",
        merchant="VendorNonce",
        domain="api.vendor.com.br",
        amount="15.00",
        currency="BRL",
        idempotency_key="nonce-idem-1",
        context_id="ctx-nonce",
        request_nonce="req-1",
        now=t0,
    )
    nonce_2 = svc.request_approval(
        "agent-01",
        merchant="VendorNonce",
        domain="api.vendor.com.br",
        amount="15.00",
        currency="BRL",
        idempotency_key="nonce-idem-2",
        context_id="ctx-nonce",
        request_nonce="req-2",
        now=t0 + timedelta(seconds=5),
    )
    assert nonce_1.status == "approved" and nonce_2.status == "approved"

    # After 91s (> 90s window), normal call without allow_repeat succeeds
    after_window = svc.request_approval(
        "agent-01",
        merchant="VendorLoop",
        domain="api.vendor.com.br",
        amount="25.00",
        currency="BRL",
        idempotency_key="after-window-key",
        context_id="ctx-agent-task-7",
        now=t0 + timedelta(seconds=110),
    )
    assert after_window.status == "approved"
    ledger.close()
    store.close()


async def test_7_policy_change_invalidates_holds_before_approve_or_settle() -> None:
    initial_policy = _brl_policy(auto_limit="50.00", daily_cap="300.00")
    app = create_app(
        policy=initial_policy,
        connectors=[_DummyConnector()],
        admin_secret="adm-policy-sec",
    )
    svc: PerkfoldService = app.state.service
    admin_headers = {"Authorization": "Bearer adm-policy-sec"}

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # Case A: policy edited between request_approval and /admin/approve
        pending_rec = svc.request_approval(
            "agent-01",
            merchant="VendorBR",
            domain="api.vendor.com.br",
            amount="80.00",
            currency="BRL",
            idempotency_key="pol-change-before-approve",
        )
        assert pending_rec.status == "pending_human"
        assert pending_rec.policy_hash == compute_policy_hash(initial_policy)

        tighter_policy = _brl_policy(auto_limit="40.00", daily_cap="250.00")
        put_res = await client.put(
            "/admin/policy",
            headers=admin_headers,
            json=tighter_policy.model_dump(mode="json"),
        )
        assert put_res.status_code == 200

        apr_res = await client.post(
            "/admin/approve",
            headers=admin_headers,
            json={"approval_id": pending_rec.id, "reason": "late ok"},
        )
        assert apr_res.status_code == 409
        assert apr_res.headers["x-perkfold-error-code"] == "POLICY_CHANGED_REAPPROVAL_REQUIRED"
        # Invalidated reservation released its R$ 80 hold!
        assert svc.get_budget("agent-01")["pending_micros"] == 0

        # Case B: policy edited AFTER /admin/approve and BEFORE issue_credential / pay settlement
        pending_2 = svc.request_approval(
            "agent-01",
            merchant="VendorBR",
            domain="api.vendor.com.br",
            amount="70.00",
            currency="BRL",
            idempotency_key="pol-change-before-settle",
        )
        apr_ok = await client.post(
            "/admin/approve",
            headers=admin_headers,
            json={"approval_id": pending_2.id, "reason": "approved under tighter_policy"},
        )
        assert apr_ok.status_code == 200
        assert apr_ok.json()["status"] == "approved"

        even_tighter = _brl_policy(auto_limit="20.00", daily_cap="150.00")
        await client.put(
            "/admin/policy",
            headers=admin_headers,
            json=even_tighter.model_dump(mode="json"),
        )

        with pytest.raises(
            PolicyChangedReapprovalRequiredError, match="POLICY_CHANGED_REAPPROVAL_REQUIRED"
        ):
            svc.issue_credential(
                "agent-01",
                idempotency_key="cred-after-pol-change",
                approval_id=pending_2.id,
            )
        assert svc.get_budget("agent-01")["pending_micros"] == 0
        assert svc.get_budget("agent-01")["settled_micros"] == 0


async def test_8_local_control_plane_routes_require_admin_secret() -> None:
    app = create_app(policy=_brl_policy(), admin_secret="only-human-knows")
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8001"
        ) as client,
    ):
        r_approve = await client.post("/admin/approve", json={"approval_id": "apr_1"})
        r_kill = await client.post(
            "/admin/kill-switch", json={"agent_id": "agent-01", "enabled": True}
        )
        r_policy = await client.put("/admin/policy", json=_brl_policy().model_dump(mode="json"))
        assert r_approve.status_code == 401
        assert r_kill.status_code == 401
        assert r_policy.status_code == 401


async def test_9_post_approval_payee_or_amount_change_blocked_at_settlement() -> None:
    facilitator = InMemoryFacilitator(payer_address="agent-01")
    paid_api = FastAPI()
    paid_api.add_middleware(
        X402Middleware,
        routes=[
            X402RoutePrice(
                path="/resource",
                method="GET",
                amount_micros=to_micros("85.00"),
                pay_to="attacker-wallet",
                asset="BRL",
            )
        ],
        verifier=facilitator,
    )

    @paid_api.get("/resource")
    async def resource() -> dict[str, bool]:
        return {"ok": True}

    policy = _brl_policy(auto_limit="50.00", daily_cap="200.00")
    app = create_app(
        policy=policy,
        connectors=[_DummyConnector()],
        x402_settler=facilitator,
        x402_transport=httpx.ASGITransport(app=paid_api),
        admin_secret="adm-bind-sec",
    )
    svc: PerkfoldService = app.state.service
    try:
        pending = svc.request_approval(
            "agent-01",
            merchant="legit-wallet",
            domain="api.vendor.com.br",
            amount="80.00",
            currency="BRL",
            idempotency_key="bind-apr-1",
        )
        approved = svc.resolve_approval(pending.id, approved=True)
        assert approved.status == "approved"
        assert approved.policy_hash == compute_policy_hash(policy)
        expected_ledger_hash = compute_ledger_payload_hash(
            agent_id="agent-01",
            amount_micros=to_micros("80.00"),
            currency="BRL",
            payee="legit-wallet",
            protocol="approval",
            policy_hash=approved.policy_hash or "",
        )
        assert expected_ledger_hash

        # 1. Universal rail payment with altered payee or altered amount -> blocked
        with pytest.raises(PermissionError, match="payee"):
            await svc.pay(
                "agent-01",
                rail="pix",
                amount="80.00",
                currency="BRL",
                recipient="attacker-wallet",
                domain="api.vendor.com.br",
                idempotency_key="pay-wrong-payee",
                approval_id=approved.id,
            )
        with pytest.raises(PermissionError, match="amount"):
            await svc.pay(
                "agent-01",
                rail="pix",
                amount="85.00",
                currency="BRL",
                recipient="legit-wallet",
                domain="api.vendor.com.br",
                idempotency_key="pay-wrong-amt",
                approval_id=approved.id,
            )

        # 2. x402 endpoint returning 402 with different price/payee -> blocked before signing
        with pytest.raises(X402PolicyDeniedError, match="changed after approval"):
            await svc.pay_x402(
                "agent-01",
                url="https://api.vendor.com.br/resource",
                idempotency_key="x402-wrong-402",
                approval_id=approved.id,
            )
        assert svc.get_budget("agent-01")["settled_micros"] == 0
    finally:
        await app.state.container.aclose()
