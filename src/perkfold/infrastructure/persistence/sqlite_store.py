"""Local SQLite state store for perkfold-oss (agents, mandates, approvals, MPP sessions)."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path

from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyMismatchError,
    IdempotencyRecord,
    MPPSessionRecord,
    SpendPolicy,
)


def _utc_iso(dt: datetime) -> str:
    norm = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return norm.isoformat(timespec="microseconds")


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
    idempotency_key TEXT NOT NULL,
    policy_hash TEXT,
    payload_hash TEXT,
    context_id TEXT,
    expires_at TEXT,
    task_id TEXT,
    webhook_url TEXT,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(agent_id, idempotency_key)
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
    idempotency_key TEXT NOT NULL,
    payload_hash TEXT,
    task_id TEXT,
    created_at TEXT NOT NULL,
    closed_at TEXT,
    UNIQUE(agent_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS idempotency_records (
    agent_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    protocol TEXT NOT NULL,
    payload_hash TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (agent_id, idempotency_key)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_approvals_agent_idempotency
    ON approvals (agent_id, idempotency_key);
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
            self._ensure_schema_columns()

    def _ensure_schema_columns(self) -> None:
        migrations = (
            ("approvals", "policy_hash", "TEXT"),
            ("approvals", "payload_hash", "TEXT"),
            ("approvals", "context_id", "TEXT"),
            ("approvals", "expires_at", "TEXT"),
            ("mpp_sessions", "payload_hash", "TEXT"),
        )
        for table, column, col_type in migrations:
            existing = {
                row["name"] for row in self._conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if column not in existing:
                self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_type}")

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
            policy_hash=row["policy_hash"],
            payload_hash=row["payload_hash"],
            context_id=row["context_id"],
            expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
            task_id=row["task_id"],
            webhook_url=row["webhook_url"],
            reason=row["reason"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
        )

    def get_approval_by_idempotency_key(
        self, idempotency_key: str, *, agent_id: str | None = None
    ) -> ApprovalRecord | None:
        with self._lock:
            if agent_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM approvals WHERE agent_id = ? AND idempotency_key = ?",
                    (agent_id, idempotency_key),
                ).fetchone()
            else:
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

    def get_approval_by_mandate_id(self, mandate_id: str) -> ApprovalRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM approvals WHERE mandate_id = ?", (mandate_id,)
            ).fetchone()
            return self._row_to_approval(row) if row is not None else None

    def claim_approval_resolution(self, approval_id: str) -> str | None:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT status FROM approvals WHERE id = ?", (approval_id,)
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                prev_status = str(row["status"])
                if prev_status not in ("pending_human", "expired"):
                    self._conn.execute("COMMIT")
                    raise ValueError(f"Approval {approval_id!r} is already {prev_status!r}")
                self._conn.execute(
                    "UPDATE approvals SET status = ?, updated_at = ? WHERE id = ?",
                    ("resolving", now_iso, approval_id),
                )
                self._conn.execute("COMMIT")
                return prev_status
            except Exception:
                if self._conn.in_transaction:
                    self._conn.execute("ROLLBACK")
                raise

    def release_approval_resolution_claim(
        self, approval_id: str, restore_status: str
    ) -> None:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute(
                "UPDATE approvals SET status = ?, updated_at = ? WHERE id = ? AND status = ?",
                (restore_status, now_iso, approval_id, "resolving"),
            )

    def claim_approval_settlement(self, approval_id: str) -> bool:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, updated_at = ?
                WHERE id = ? AND status = ?
                """,
                ("settling", now_iso, approval_id, "approved"),
            )
            return int(cur.rowcount or 0) == 1

    def finalize_approval_settlement(self, approval_id: str) -> None:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, updated_at = ?
                WHERE id = ? AND status IN (?, ?)
                """,
                ("settled", now_iso, approval_id, "settling", "approved"),
            )

    def release_approval_settlement_claim(self, approval_id: str) -> None:
        now_iso = datetime.now(UTC).isoformat()
        with self._lock:
            self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, updated_at = ?
                WHERE id = ? AND status = ?
                """,
                ("approved", now_iso, approval_id, "settling"),
            )

    def save_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO approvals (
                    id, agent_id, merchant, domain, category, amount_micros, currency,
                    status, reservation_id, mandate_id, mandate_jwt, idempotency_key,
                    policy_hash, payload_hash, context_id, expires_at, task_id,
                    webhook_url, reason, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    reservation_id = excluded.reservation_id,
                    mandate_id = excluded.mandate_id,
                    mandate_jwt = excluded.mandate_jwt,
                    policy_hash = excluded.policy_hash,
                    payload_hash = excluded.payload_hash,
                    context_id = excluded.context_id,
                    expires_at = excluded.expires_at,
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
                    record.policy_hash,
                    record.payload_hash,
                    record.context_id,
                    _utc_iso(record.expires_at) if record.expires_at else None,
                    record.task_id,
                    record.webhook_url,
                    record.reason,
                    _utc_iso(record.created_at),
                    _utc_iso(record.updated_at),
                ),
            )
            return record.model_copy(deep=True)

    def expire_stale_approvals(self, *, now: datetime | None = None) -> int:
        now_iso = _utc_iso(now or datetime.now(UTC))
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE approvals
                SET status = ?, reason = ?, updated_at = ?
                WHERE status = ?
                  AND expires_at IS NOT NULL
                  AND expires_at <= ?
                """,
                ("expired", "Reservation TTL expired", now_iso, "pending_human", now_iso),
            )
            return int(cur.rowcount or 0)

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
            payload_hash=row["payload_hash"],
            task_id=row["task_id"],
            created_at=datetime.fromisoformat(row["created_at"]),
            closed_at=datetime.fromisoformat(row["closed_at"]) if row["closed_at"] else None,
        )

    def get_mpp_by_idempotency_key(
        self, idempotency_key: str, *, agent_id: str | None = None
    ) -> MPPSessionRecord | None:
        with self._lock:
            if agent_id is not None:
                row = self._conn.execute(
                    "SELECT * FROM mpp_sessions WHERE agent_id = ? AND idempotency_key = ?",
                    (agent_id, idempotency_key),
                ).fetchone()
            else:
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
                    currency, status, reservation_id, idempotency_key, payload_hash, task_id,
                    created_at, closed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    spent_micros = excluded.spent_micros,
                    status = excluded.status,
                    payload_hash = excluded.payload_hash,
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
                    session.payload_hash,
                    session.task_id,
                    _utc_iso(session.created_at),
                    _utc_iso(session.closed_at) if session.closed_at else None,
                ),
            )
            return session.model_copy(deep=True)

    @staticmethod
    def _row_to_idempotency(row: sqlite3.Row) -> IdempotencyRecord:
        return IdempotencyRecord(
            agent_id=row["agent_id"],
            idempotency_key=row["idempotency_key"],
            protocol=row["protocol"],
            payload_hash=row["payload_hash"],
            response=json.loads(row["response_json"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    def get_idempotency_record(
        self, agent_id: str, idempotency_key: str
    ) -> IdempotencyRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM idempotency_records
                WHERE agent_id = ? AND idempotency_key = ?
                """,
                (agent_id, idempotency_key),
            ).fetchone()
            return self._row_to_idempotency(row) if row is not None else None

    def save_idempotency_record(self, record: IdempotencyRecord) -> IdempotencyRecord:
        with self._lock:
            existing = self.get_idempotency_record(record.agent_id, record.idempotency_key)
            if existing is not None:
                if existing.payload_hash != record.payload_hash:
                    raise IdempotencyMismatchError(
                        f"IDEMPOTENCY_MISMATCH: idempotency_key {record.idempotency_key!r} "
                        "already used with a different payload"
                    )
                return existing
            self._conn.execute(
                """
                INSERT INTO idempotency_records (
                    agent_id, idempotency_key, protocol, payload_hash, response_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.agent_id,
                    record.idempotency_key,
                    record.protocol,
                    record.payload_hash,
                    json.dumps(record.response, sort_keys=True),
                    _utc_iso(record.created_at),
                ),
            )
            return record.model_copy(deep=True)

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
