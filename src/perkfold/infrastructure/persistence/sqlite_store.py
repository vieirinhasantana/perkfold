"""Local SQLite state store for perkfold-oss (agents, mandates, approvals, MPP sessions)."""

from __future__ import annotations

import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from perkfold.domain.entities import ApprovalRecord, MPPSessionRecord, SpendPolicy

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    policy_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mandates (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    type TEXT NOT NULL,
    hash TEXT NOT NULL,
    max_amount INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    signed_jwt TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS approvals (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    merchant TEXT NOT NULL,
    domain TEXT NOT NULL,
    category TEXT NOT NULL,
    amount_micros INTEGER NOT NULL,
    currency TEXT NOT NULL,
    status TEXT NOT NULL,
    reservation_id TEXT,
    mandate_id TEXT,
    mandate_jwt TEXT,
    idempotency_key TEXT NOT NULL UNIQUE,
    task_id TEXT,
    webhook_url TEXT,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mpp_sessions (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL,
    merchant TEXT NOT NULL,
    domain TEXT NOT NULL,
    max_amount_micros INTEGER NOT NULL,
    spent_micros INTEGER NOT NULL,
    currency TEXT NOT NULL,
    status TEXT NOT NULL,
    reservation_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    task_id TEXT,
    created_at TEXT NOT NULL,
    closed_at TEXT
);
"""


class PerkfoldStore:
    """Thread-safe local SQLite store implementing PerkfoldRepository."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            self._db_path,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA busy_timeout=5000")
            self._conn.executescript(_SCHEMA_SQL)

    def upsert_agent_policy(
        self, policy: SpendPolicy, *, org_id: str = "local", name: str | None = None
    ) -> None:
        status = "killed" if policy.kill_switch else "active"
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO agents (id, org_id, name, status, policy_json, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    policy_json = excluded.policy_json,
                    updated_at = excluded.updated_at
                """,
                (
                    policy.agent_id,
                    org_id,
                    name or policy.agent_id,
                    status,
                    policy.model_dump_json(),
                    now_iso,
                ),
            )

    def get_agent_policy(self, agent_id: str) -> SpendPolicy | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT policy_json FROM agents WHERE id = ?", (agent_id,)
            ).fetchone()
            return SpendPolicy.model_validate_json(row["policy_json"]) if row else None

    def save_mandate(
        self,
        *,
        mandate_id: str,
        agent_id: str,
        mandate_type: str,
        mandate_hash: str,
        max_amount: int,
        expires_at: datetime,
        signed_jwt: str,
    ) -> None:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mandates (
                    id, agent_id, type, hash, max_amount, expires_at, signed_jwt, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mandate_id,
                    agent_id,
                    mandate_type,
                    mandate_hash,
                    max_amount,
                    expires_at.isoformat(),
                    signed_jwt,
                    now_iso,
                ),
            )

    @staticmethod
    def _row_to_approval(row: sqlite3.Row) -> ApprovalRecord:
        return ApprovalRecord(
            id=row["id"],
            agent_id=row["agent_id"],
            merchant=row["merchant"],
            domain=row["domain"],
            category=row["category"],
            amount_micros=row["amount_micros"],
            currency=row["currency"],
            status=row["status"],
            reservation_id=row["reservation_id"],
            mandate_id=row["mandate_id"],
            mandate_jwt=row["mandate_jwt"],
            idempotency_key=row["idempotency_key"],
            task_id=row["task_id"],
            webhook_url=row["webhook_url"],
            reason=row["reason"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    def get_approval_by_idempotency_key(self, idempotency_key: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            return self._row_to_approval(row) if row is not None else None

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE id = ?", (approval_id,)
            ).fetchone()
            return self._row_to_approval(row) if row is not None else None

    def save_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    id, agent_id, merchant, domain, category, amount_micros, currency,
                    status, reservation_id, mandate_id, mandate_jwt, idempotency_key,
                    task_id, webhook_url, reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    reservation_id = excluded.reservation_id,
                    mandate_id = excluded.mandate_id,
                    mandate_jwt = excluded.mandate_jwt,
                    reason = excluded.reason,
                    updated_at = excluded.updated_at
                """,
                (
                    record.id,
                    record.agent_id,
                    record.merchant,
                    record.domain,
                    record.category,
                    record.amount_micros,
                    record.currency,
                    record.status,
                    record.reservation_id,
                    record.mandate_id,
                    record.mandate_jwt,
                    record.idempotency_key,
                    record.task_id,
                    record.webhook_url,
                    record.reason,
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                ),
            )
            return record.model_copy(deep=True)

    def list_approvals(
        self, *, agent_id: str | None = None, status: str | None = None
    ) -> list[ApprovalRecord]:
        clauses: list[str] = []
        params: list[object] = []
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        sql = f"SELECT * FROM approvals {where}ORDER BY created_at DESC"
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        return [self._row_to_approval(r) for r in rows]

    @staticmethod
    def _row_to_mpp(row: sqlite3.Row) -> MPPSessionRecord:
        return MPPSessionRecord(
            id=row["id"],
            agent_id=row["agent_id"],
            merchant=row["merchant"],
            domain=row["domain"],
            max_amount_micros=row["max_amount_micros"],
            spent_micros=row["spent_micros"],
            currency=row["currency"],
            status=row["status"],
            reservation_id=row["reservation_id"],
            idempotency_key=row["idempotency_key"],
            task_id=row["task_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            closed_at=datetime.fromisoformat(row["closed_at"]) if row["closed_at"] else None,
        )

    def get_mpp_by_idempotency_key(self, idempotency_key: str) -> MPPSessionRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mpp_sessions WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            return self._row_to_mpp(row) if row is not None else None

    def get_mpp_session(self, session_id: str) -> MPPSessionRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM mpp_sessions WHERE id = ?", (session_id,)
            ).fetchone()
            return self._row_to_mpp(row) if row is not None else None

    def save_mpp_session(self, session: MPPSessionRecord) -> MPPSessionRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO mpp_sessions (
                    id, agent_id, merchant, domain, max_amount_micros, spent_micros,
                    currency, status, reservation_id, idempotency_key, task_id,
                    created_at, closed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    spent_micros = excluded.spent_micros,
                    status = excluded.status,
                    closed_at = excluded.closed_at
                """,
                (
                    session.id,
                    session.agent_id,
                    session.merchant,
                    session.domain,
                    session.max_amount_micros,
                    session.spent_micros,
                    session.currency,
                    session.status,
                    session.reservation_id,
                    session.idempotency_key,
                    session.task_id,
                    session.created_at.isoformat(),
                    session.closed_at.isoformat() if session.closed_at else None,
                ),
            )
            return session.model_copy(deep=True)

    def ping(self) -> bool:
        """Check SQLite connection readiness with a lightweight SELECT 1 probe."""
        try:
            with self._lock:
                self._conn.execute("SELECT 1").fetchone()
            return True
        except Exception:
            return False

    def close(self) -> None:
        with self._lock:
            self._conn.close()
