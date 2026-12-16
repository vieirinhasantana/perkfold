"""Thread-safe PostgreSQL repository adapter with lock-free connection pooling."""

from __future__ import annotations

import contextlib
import json
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from core_ledger.infrastructure.migrations import Migration, apply_postgres_migrations

from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyMismatchError,
    IdempotencyRecord,
    MPPSessionRecord,
    SpendPolicy,
)
from perkfold.infrastructure.persistence.postgres_connection import (
    PostgresConnectionPool,
    pg_execute,
    pg_fetchall,
    pg_fetchone,
)


def _utc_iso(dt: datetime) -> str:
    norm = dt.astimezone(UTC) if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    return norm.isoformat(timespec="microseconds")

_PG_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS agents (
        id TEXT PRIMARY KEY,
        org_id TEXT NOT NULL,
        name TEXT NOT NULL,
        status TEXT NOT NULL,
        policy_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mandates (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        type TEXT NOT NULL,
        hash TEXT NOT NULL,
        max_amount BIGINT NOT NULL,
        expires_at TEXT NOT NULL,
        signed_jwt TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS approvals (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        merchant TEXT NOT NULL,
        domain TEXT NOT NULL,
        category TEXT NOT NULL,
        amount_micros BIGINT NOT NULL,
        currency TEXT NOT NULL,
        status TEXT NOT NULL,
        reservation_id TEXT,
        mandate_id TEXT,
        mandate_jwt TEXT,
        idempotency_key TEXT NOT NULL,
        task_id TEXT,
        webhook_url TEXT,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(agent_id, idempotency_key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS mpp_sessions (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        merchant TEXT NOT NULL,
        domain TEXT NOT NULL,
        max_amount_micros BIGINT NOT NULL,
        spent_micros BIGINT NOT NULL,
        currency TEXT NOT NULL,
        status TEXT NOT NULL,
        reservation_id TEXT,
        idempotency_key TEXT NOT NULL,
        task_id TEXT,
        created_at TEXT NOT NULL,
        closed_at TEXT,
        UNIQUE(agent_id, idempotency_key)
    )
    """,
)


_PG_STORE_MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="initial_perkfold_schema",
        statements=_PG_SCHEMA_STATEMENTS,
    ),
    Migration(
        version=2,
        name="perkfold_production_indexes",
        statements=(
            """
            CREATE INDEX IF NOT EXISTS idx_mandates_agent_created
                ON mandates (agent_id, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_approvals_status_agent
                ON approvals (status, agent_id, created_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_mpp_sessions_agent_status
                ON mpp_sessions (agent_id, status)
            """,
        ),
    ),
    Migration(
        version=3,
        name="ttl_and_strict_idempotency",
        statements=(
            "ALTER TABLE approvals ADD COLUMN payload_hash TEXT",
            "ALTER TABLE approvals ADD COLUMN expires_at TEXT",
            "ALTER TABLE mpp_sessions ADD COLUMN payload_hash TEXT",
            """
            CREATE TABLE IF NOT EXISTS idempotency_records (
                agent_id TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                protocol TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                response_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (agent_id, idempotency_key)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_approvals_agent_idem
                ON approvals (agent_id, idempotency_key)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_approvals_pending_expires
                ON approvals (status, expires_at)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_mpp_agent_idem
                ON mpp_sessions (agent_id, idempotency_key)
            """,
        ),
    ),
    Migration(
        version=4,
        name="unique_approvals_agent_idempotency",
        statements=(
            """
            CREATE UNIQUE INDEX IF NOT EXISTS uq_approvals_agent_idempotency
                ON approvals (agent_id, idempotency_key)
            """,
        ),
    ),
    Migration(
        version=5,
        name="approvals_policy_hash_and_context_id",
        statements=(
            "ALTER TABLE approvals ADD COLUMN policy_hash TEXT",
            "ALTER TABLE approvals ADD COLUMN context_id TEXT",
        ),
    ),
)


class PostgresPerkfoldStore:
    """Thread-safe PostgreSQL store implementing PerkfoldRepository."""

    def __init__(
        self,
        dsn: str = "",
        *,
        conn: Any | None = None,
        pool: PostgresConnectionPool | None = None,
        pool_min_size: int = 1,
        pool_max_size: int = 10,
    ) -> None:
        if conn is None and pool is None and not dsn:
            raise ValueError("Provide a PostgreSQL DSN, pool, or an explicit DB-API connection")
        self._dsn = dsn
        self._direct_lock = threading.RLock()
        self._direct_conn = conn
        self._pool = (
            pool
            if pool is not None
            else (
                PostgresConnectionPool(dsn, min_size=pool_min_size, max_size=pool_max_size)
                if conn is None
                else None
            )
        )
        self._owns_pool = conn is None and pool is None
        with self._borrow_conn() as active:
            apply_postgres_migrations(active, _PG_STORE_MIGRATIONS, scope="perkfold_store")

    @contextmanager
    def _borrow_conn(self) -> Iterator[Any]:
        if self._direct_conn is not None:
            with self._direct_lock:
                yield self._direct_conn
            return
        assert self._pool is not None
        with self._pool.connection() as pooled:
            yield pooled

    def upsert_agent_policy(
        self, policy: SpendPolicy, *, org_id: str = "local", name: str | None = None
    ) -> None:
        status = "killed" if policy.kill_switch else "active"
        now_iso = datetime.now(UTC).isoformat()
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                """
                INSERT INTO agents (id, org_id, name, status, policy_json, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s)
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
        with self._borrow_conn() as conn:
            row = pg_fetchone(
                conn,
                "SELECT policy_json FROM agents WHERE id = %s",
                (agent_id,),
            )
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
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                """
                INSERT INTO mandates (
                    id, agent_id, type, hash, max_amount, expires_at, signed_jwt, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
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
    def _row_to_approval(row: Any) -> ApprovalRecord:
        return ApprovalRecord(
            id=row["id"],
            agent_id=row["agent_id"],
            merchant=row["merchant"],
            domain=row["domain"],
            category=row["category"],
            amount_micros=int(row["amount_micros"]),
            currency=row["currency"],
            status=row["status"],
            reservation_id=row["reservation_id"],
            mandate_id=row["mandate_id"],
            mandate_jwt=row["mandate_jwt"],
            idempotency_key=row["idempotency_key"],
            policy_hash=row.get("policy_hash") if isinstance(row, dict) else row["policy_hash"],
            payload_hash=row["payload_hash"],
            context_id=row.get("context_id") if isinstance(row, dict) else row["context_id"],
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
        with self._borrow_conn() as conn:
            if agent_id is not None:
                row = pg_fetchone(
                    conn,
                    "SELECT * FROM approvals WHERE agent_id = %s AND idempotency_key = %s",
                    (agent_id, idempotency_key),
                )
            else:
                row = pg_fetchone(
                    conn,
                    "SELECT * FROM approvals WHERE idempotency_key = %s",
                    (idempotency_key,),
                )
            return self._row_to_approval(row) if row is not None else None

    def get_approval(self, approval_id: str) -> ApprovalRecord | None:
        with self._borrow_conn() as conn:
            row = pg_fetchone(
                conn,
                "SELECT * FROM approvals WHERE id = %s",
                (approval_id,),
            )
            return self._row_to_approval(row) if row is not None else None

    def get_approval_by_mandate_id(self, mandate_id: str) -> ApprovalRecord | None:
        with self._borrow_conn() as conn:
            row = pg_fetchone(
                conn,
                "SELECT * FROM approvals WHERE mandate_id = %s",
                (mandate_id,),
            )
            return self._row_to_approval(row) if row is not None else None

    def claim_approval_resolution(self, approval_id: str) -> str | None:
        now_iso = _utc_iso(datetime.now(UTC))
        with self._borrow_conn() as conn:
            pg_execute(conn, "BEGIN")
            try:
                row = pg_fetchone(
                    conn,
                    "SELECT status FROM approvals WHERE id = %s FOR UPDATE",
                    (approval_id,),
                )
                if row is None:
                    pg_execute(conn, "COMMIT")
                    return None
                prev_status = str(row["status"])
                if prev_status not in ("pending_human", "expired"):
                    pg_execute(conn, "COMMIT")
                    raise ValueError(f"Approval {approval_id!r} is already {prev_status!r}")
                pg_execute(
                    conn,
                    "UPDATE approvals SET status = %s, updated_at = %s WHERE id = %s",
                    ("resolving", now_iso, approval_id),
                )
                pg_execute(conn, "COMMIT")
                return prev_status
            except Exception:
                with contextlib.suppress(Exception):
                    pg_execute(conn, "ROLLBACK")
                raise

    def release_approval_resolution_claim(
        self, approval_id: str, restore_status: str
    ) -> None:
        now_iso = _utc_iso(datetime.now(UTC))
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                "UPDATE approvals SET status = %s, updated_at = %s WHERE id = %s AND status = %s",
                (restore_status, now_iso, approval_id, "resolving"),
            )

    def claim_approval_settlement(self, approval_id: str) -> bool:
        now_iso = _utc_iso(datetime.now(UTC))
        with self._borrow_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE approvals
                SET status = %s, updated_at = %s
                WHERE id = %s AND status = %s
                """,
                ("settling", now_iso, approval_id, "approved"),
            )
            return int(cur.rowcount or 0) == 1

    def finalize_approval_settlement(self, approval_id: str) -> None:
        now_iso = _utc_iso(datetime.now(UTC))
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                """
                UPDATE approvals
                SET status = %s, updated_at = %s
                WHERE id = %s AND status IN (%s, %s)
                """,
                ("settled", now_iso, approval_id, "settling", "approved"),
            )

    def release_approval_settlement_claim(self, approval_id: str) -> None:
        now_iso = _utc_iso(datetime.now(UTC))
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                """
                UPDATE approvals
                SET status = %s, updated_at = %s
                WHERE id = %s AND status = %s
                """,
                ("approved", now_iso, approval_id, "settling"),
            )

    def save_approval(self, record: ApprovalRecord) -> ApprovalRecord:
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                """
                INSERT INTO approvals (
                    id, agent_id, merchant, domain, category, amount_micros, currency,
                    status, reservation_id, mandate_id, mandate_jwt, idempotency_key,
                    policy_hash, payload_hash, context_id, expires_at, task_id,
                    webhook_url, reason, created_at, updated_at
                ) VALUES (
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                    %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                )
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
        with self._borrow_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                UPDATE approvals
                SET status = %s, reason = %s, updated_at = %s
                WHERE status = %s
                  AND expires_at IS NOT NULL
                  AND expires_at <= %s
                """,
                ("expired", "Reservation TTL expired", now_iso, "pending_human", now_iso),
            )
            return int(cur.rowcount or 0)

    def list_approvals(
        self, *, agent_id: str | None = None, status: str | None = None
    ) -> list[ApprovalRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id is not None:
            clauses.append("agent_id = %s")
            params.append(agent_id)
        if status is not None:
            clauses.append("status = %s")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        sql = f"SELECT * FROM approvals {where}ORDER BY created_at DESC"
        with self._borrow_conn() as conn:
            rows = pg_fetchall(conn, sql, tuple(params))
        return [self._row_to_approval(r) for r in rows]

    @staticmethod
    def _row_to_mpp(row: Any) -> MPPSessionRecord:
        return MPPSessionRecord(
            id=row["id"],
            agent_id=row["agent_id"],
            merchant=row["merchant"],
            domain=row["domain"],
            max_amount_micros=int(row["max_amount_micros"]),
            spent_micros=int(row["spent_micros"]),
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
        with self._borrow_conn() as conn:
            if agent_id is not None:
                row = pg_fetchone(
                    conn,
                    "SELECT * FROM mpp_sessions WHERE agent_id = %s AND idempotency_key = %s",
                    (agent_id, idempotency_key),
                )
            else:
                row = pg_fetchone(
                    conn,
                    "SELECT * FROM mpp_sessions WHERE idempotency_key = %s",
                    (idempotency_key,),
                )
            return self._row_to_mpp(row) if row is not None else None

    def get_mpp_session(self, session_id: str) -> MPPSessionRecord | None:
        with self._borrow_conn() as conn:
            row = pg_fetchone(
                conn,
                "SELECT * FROM mpp_sessions WHERE id = %s",
                (session_id,),
            )
            return self._row_to_mpp(row) if row is not None else None

    def save_mpp_session(self, session: MPPSessionRecord) -> MPPSessionRecord:
        with self._borrow_conn() as conn:
            pg_execute(
                conn,
                """
                INSERT INTO mpp_sessions (
                    id, agent_id, merchant, domain, max_amount_micros, spent_micros,
                    currency, status, reservation_id, idempotency_key, payload_hash, task_id,
                    created_at, closed_at
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
    def _row_to_idempotency(row: Any) -> IdempotencyRecord:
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
        with self._borrow_conn() as conn:
            row = pg_fetchone(
                conn,
                "SELECT * FROM idempotency_records WHERE agent_id = %s AND idempotency_key = %s",
                (agent_id, idempotency_key),
            )
            return self._row_to_idempotency(row) if row is not None else None

    def save_idempotency_record(self, record: IdempotencyRecord) -> IdempotencyRecord:
        with self._borrow_conn() as conn:
            row = pg_fetchone(
                conn,
                "SELECT * FROM idempotency_records WHERE agent_id = %s AND idempotency_key = %s",
                (record.agent_id, record.idempotency_key),
            )
            if row is not None:
                existing = self._row_to_idempotency(row)
                if existing.payload_hash != record.payload_hash:
                    raise IdempotencyMismatchError(
                        f"IDEMPOTENCY_MISMATCH: idempotency_key {record.idempotency_key!r} "
                        "already used with a different payload"
                    )
                return existing
            pg_execute(
                conn,
                """
                INSERT INTO idempotency_records (
                    agent_id, idempotency_key, protocol, payload_hash, response_json, created_at
                ) VALUES (%s, %s, %s, %s, %s, %s)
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
        """Check PostgreSQL connection readiness with a lightweight SELECT 1 probe."""
        try:
            with self._borrow_conn() as conn:
                pg_fetchone(conn, "SELECT 1 AS ok")
            return True
        except Exception:
            return False

    def close(self) -> None:
        with self._direct_lock:
            if self._direct_conn is not None:
                self._direct_conn.close()
            elif self._owns_pool and self._pool is not None:
                self._pool.close()
