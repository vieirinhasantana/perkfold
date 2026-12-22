"""Unit tests for Perkfold plug-and-play PostgreSQL store, ledger, and DSN switching."""

from __future__ import annotations

import re
import sqlite3
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from core_ledger import (
    IdempotencyConflictError,
    InsufficientBudgetError,
    SQLiteLedger,
    to_micros,
)

from perkfold import (
    ApprovalRecord,
    MPPSessionRecord,
    PerkfoldService,
    PerkfoldSettings,
    PerkfoldStore,
    PolicyRules,
    PostgresPerkfoldLedger,
    PostgresPerkfoldStore,
    SpendPolicy,
    create_perkfold_ledger,
    create_perkfold_store,
)


class _FakePgCursor:
    def __init__(self, sqlite_conn: sqlite3.Connection, log: list[str]) -> None:
        self._conn = sqlite_conn
        self._log = log
        self._cur: sqlite3.Cursor | None = None
        self.rowcount = 0

    def __enter__(self) -> _FakePgCursor:
        return self

    def __exit__(self, *args: object) -> None:
        if self._cur is not None:
            self._cur.close()

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        normalized = " ".join(sql.split())
        self._log.append(normalized)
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


class _FakePgConnection:
    def __init__(self) -> None:
        self._sqlite = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self._sqlite.row_factory = sqlite3.Row
        self.executed_sql: list[str] = []

    def cursor(self) -> _FakePgCursor:
        return _FakePgCursor(self._sqlite, self.executed_sql)

    def close(self) -> None:
        self._sqlite.close()


def test_perkfold_dsn_routing_and_settings_precedence() -> None:
    store = create_perkfold_store("sqlite:///:memory:")
    ledger = create_perkfold_ledger("sqlite:///:memory:")
    assert isinstance(store, PerkfoldStore)
    assert isinstance(ledger, SQLiteLedger)
    store.close()
    ledger.close()

    s_generic = PerkfoldSettings.from_env(
        None, environ={"DATABASE_URL": "postgresql://u:p@db:5432/perkfold"}
    )
    assert s_generic.resolved_database_dsn() == "postgresql://u:p@db:5432/perkfold"

    s_specific = PerkfoldSettings.from_env(
        None,
        environ={
            "DATABASE_URL": "postgresql://u:p@db:5432/shared",
            "PERKFOLD_DATABASE_URL": "postgresql://u:p@db:5432/perkfold_only",
        },
    )
    assert s_specific.resolved_database_dsn() == "postgresql://u:p@db:5432/perkfold_only"


def test_postgres_perkfold_store_and_ledger_end_to_end() -> None:
    store = PostgresPerkfoldStore(conn=_FakePgConnection())
    ledger_conn = _FakePgConnection()
    ledger = PostgresPerkfoldLedger(conn=ledger_conn)
    assert any("amount_micros BIGINT NOT NULL" in q for q in ledger_conn.executed_sql)

    policy = SpendPolicy(
        agent_id="pg-spender",
        currency="USD",
        rules=PolicyRules(allowed_domains=["stripe.com", "api.openai.com"]),
    )
    service = PerkfoldService(
        ledger=ledger, store=store, default_policy=policy, default_org_id="org-pg"
    )
    assert store.get_agent_policy("pg-spender") is not None

    approval = service.request_approval(
        "pg-spender",
        merchant="Stripe",
        domain="stripe.com",
        amount="20.00",
        currency="USD",
        idempotency_key="pg-apr-1",
    )
    assert isinstance(approval, ApprovalRecord)
    assert approval.mandate_jwt is not None
    assert store.get_approval(approval.id) is not None

    cred = service.issue_credential(
        "pg-spender", idempotency_key="pg-cred-1", approval_id=approval.id
    )
    assert cred["acp_payload"]["protocol"] == "acp"

    sess = service.open_mpp_session(
        "pg-spender",
        merchant="OpenAI",
        domain="api.openai.com",
        max_amount="15.00",
        currency="USD",
        idempotency_key="pg-mpp-1",
    )
    assert isinstance(sess, MPPSessionRecord)
    service.charge_mpp_session(sess.id, amount="5.00")
    closed = service.close_mpp_session(sess.id)
    assert closed["session"]["status"] == "closed"
    assert service.get_budget("pg-spender")["settled_micros"] == to_micros("25.00")

    now = datetime.now(UTC)
    r = ledger.reserve(
        agent_id="cap-agent",
        amount_micros=to_micros("10.00"),
        currency="USD",
        idempotency_key="cap-1",
        daily_hard_cap_micros=to_micros("12.00"),
        expires_at=now + timedelta(minutes=5),
        now=now,
    )
    with pytest.raises(IdempotencyConflictError):
        ledger.reserve(
            agent_id="cap-agent",
            amount_micros=to_micros("11.00"),
            currency="USD",
            idempotency_key="cap-1",
            now=now,
        )
    with pytest.raises(InsufficientBudgetError):
        ledger.reserve(
            agent_id="cap-agent",
            amount_micros=to_micros("5.00"),
            currency="USD",
            idempotency_key="cap-2",
            daily_hard_cap_micros=to_micros("12.00"),
            now=now,
        )
    ledger.release(r.id, now=now)
    assert "x402" not in service.export_transactions_csv("pg-spender")
    assert "acp" in service.export_transactions_csv("pg-spender")
    ledger.close()
    store.close()
