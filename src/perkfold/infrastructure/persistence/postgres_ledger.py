"""PostgreSQL sub-ledger adapter implementing LedgerPort for perkfold-oss."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import io
import json
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any

from core_ledger import (
    DailySpendSummary,
    IdempotencyConflictError,
    InsufficientBudgetError,
    InvalidReservationStateError,
    Receipt,
    Reservation,
    ReservationNotFoundError,
    ReservationStatus,
    Transaction,
)
from core_ledger.infrastructure.migrations import Migration, apply_postgres_migrations

from perkfold.infrastructure.persistence.postgres_connection import (
    PostgresConnectionPool,
    pg_execute,
    pg_fetchall,
    pg_fetchone,
)

_PG_LEDGER_SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS reservations (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        amount_micros BIGINT NOT NULL,
        currency TEXT NOT NULL,
        status TEXT NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        request_fingerprint TEXT NOT NULL,
        task_id TEXT,
        merchant TEXT,
        mandate_hash TEXT,
        expires_at TEXT,
        expires_at_epoch_us BIGINT,
        created_day_utc TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_reservations_agent_currency_day
        ON reservations (agent_id, currency, created_day_utc, status)
    """,
    """
    CREATE TABLE IF NOT EXISTS transactions (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        reservation_id TEXT,
        mandate_id TEXT,
        mandate_hash TEXT,
        task_id TEXT,
        protocol TEXT NOT NULL,
        merchant TEXT NOT NULL,
        amount_micros BIGINT NOT NULL,
        currency TEXT NOT NULL,
        idempotency_key TEXT NOT NULL UNIQUE,
        request_fingerprint TEXT NOT NULL,
        receipt_url TEXT,
        receipt_hash TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_day_utc TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_transactions_agent_currency_day
        ON transactions (agent_id, currency, created_day_utc)
    """,
)


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return now.astimezone(UTC) if now.tzinfo is not None else now.replace(tzinfo=UTC)


def _canonical_hash(data: Any) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _row_to_reservation(row: Any) -> Reservation:
    return Reservation(
        id=row["id"],
        agent_id=row["agent_id"],
        amount_micros=int(row["amount_micros"]),
        currency=row["currency"],
        status=ReservationStatus(row["status"]),
        idempotency_key=row["idempotency_key"],
        task_id=row["task_id"],
        merchant=row["merchant"],
        mandate_hash=row["mandate_hash"],
        expires_at=datetime.fromisoformat(row["expires_at"]) if row["expires_at"] else None,
        created_at=datetime.fromisoformat(row["created_at"]),
        updated_at=datetime.fromisoformat(row["updated_at"]),
    )


def _row_to_transaction(row: Any) -> Transaction:
    return Transaction(
        id=row["id"],
        agent_id=row["agent_id"],
        reservation_id=row["reservation_id"],
        mandate_id=row["mandate_id"],
        mandate_hash=row["mandate_hash"],
        task_id=row["task_id"],
        protocol=row["protocol"],
        merchant=row["merchant"],
        amount_micros=int(row["amount_micros"]),
        currency=row["currency"],
        idempotency_key=row["idempotency_key"],
        receipt_url=row["receipt_url"],
        receipt_hash=row["receipt_hash"],
        metadata=json.loads(row["metadata_json"]),
        created_at=datetime.fromisoformat(row["created_at"]),
    )


def _receipt_from_tx(tx: Transaction) -> Receipt:
    return Receipt(
        receipt_hash=tx.receipt_hash,
        transaction_id=tx.id,
        agent_id=tx.agent_id,
        protocol=tx.protocol,
        merchant=tx.merchant,
        amount_micros=tx.amount_micros,
        currency=tx.currency,
        issued_at=tx.created_at,
    )


_PG_LEDGER_MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="initial_perkfold_ledger_schema",
        statements=_PG_LEDGER_SCHEMA,
    ),
)


class PostgresPerkfoldLedger:
    """Thread-safe PostgreSQL sub-ledger implementing LedgerPort."""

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
        self._local = threading.local()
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
            apply_postgres_migrations(active, _PG_LEDGER_MIGRATIONS, scope="perkfold_ledger")

    @property
    def _conn(self) -> Any:
        return getattr(self._local, "conn", self._direct_conn)

    @contextmanager
    def _borrow_conn(self) -> Iterator[Any]:
        if self._direct_conn is not None:
            with self._direct_lock:
                self._local.conn = self._direct_conn
                yield self._direct_conn
            return
        assert self._pool is not None
        with self._pool.connection() as pooled:
            prev = getattr(self._local, "conn", None)
            self._local.conn = pooled
            try:
                yield pooled
            finally:
                self._local.conn = prev

    def _begin(self) -> None:
        pg_execute(self._conn, "BEGIN")

    def _commit(self) -> None:
        pg_execute(self._conn, "COMMIT")

    def _rollback(self) -> None:
        with contextlib.suppress(Exception):
            pg_execute(self._conn, "ROLLBACK")

    def _advisory_lock(self, agent_id: str, currency: str, day_utc: str) -> None:
        lock_key = f"ledger:{agent_id}:{currency}:{day_utc}"
        pg_execute(self._conn, "SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))

    def _expire_stale(self, now_dt: datetime) -> int:
        now_us = int(now_dt.timestamp() * 1_000_000)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                UPDATE reservations
                SET status = %s, updated_at = %s
                WHERE status = %s
                  AND expires_at_epoch_us IS NOT NULL
                  AND expires_at_epoch_us <= %s
                """,
                (
                    ReservationStatus.EXPIRED.value,
                    now_dt.isoformat(),
                    ReservationStatus.PENDING.value,
                    now_us,
                ),
            )
            return int(cur.rowcount or 0)

    def expire_stale_reservations(self, *, now: datetime | None = None) -> int:
        """Mark expired pending reservations as EXPIRED and return the count updated."""
        now_dt = _utc_now(now)
        with self._borrow_conn():
            self._begin()
            try:
                count = self._expire_stale(now_dt)
                self._commit()
                return count
            except Exception:
                self._rollback()
                raise

    def _committed_micros_for_day(
        self, agent_id: str, currency: str, day_utc: str
    ) -> tuple[int, int]:
        settled_row = pg_fetchone(
            self._conn,
            """
            SELECT COALESCE(SUM(amount_micros), 0) AS total
            FROM transactions
            WHERE agent_id = %s AND currency = %s AND created_day_utc = %s
            """,
            (agent_id, currency, day_utc),
        )
        pending_row = pg_fetchone(
            self._conn,
            """
            SELECT COALESCE(SUM(amount_micros), 0) AS total
            FROM reservations
            WHERE agent_id = %s AND currency = %s AND created_day_utc = %s AND status = %s
            """,
            (agent_id, currency, day_utc, ReservationStatus.PENDING.value),
        )
        assert settled_row is not None and pending_row is not None
        return int(settled_row["total"]), int(pending_row["total"])

    def _find_idempotent_reservation(
        self, idempotency_key: str, fingerprint: str
    ) -> Reservation | None:
        existing = pg_fetchone(
            self._conn,
            "SELECT * FROM reservations WHERE idempotency_key = %s",
            (idempotency_key,),
        )
        if existing is None:
            return None
        if existing["request_fingerprint"] != fingerprint:
            raise IdempotencyConflictError(
                f"Idempotency key {idempotency_key!r} reused with different payload"
            )
        return _row_to_reservation(existing)

    def _assert_daily_cap(
        self,
        agent_id: str,
        currency: str,
        day_utc: str,
        amount_micros: int,
        daily_hard_cap_micros: int | None,
    ) -> None:
        if daily_hard_cap_micros is None:
            return
        settled, pending = self._committed_micros_for_day(agent_id, currency, day_utc)
        if settled + pending + amount_micros > daily_hard_cap_micros:
            raise InsufficientBudgetError(
                f"Daily cap exceeded: committed={settled + pending}, "
                f"requested={amount_micros}, cap={daily_hard_cap_micros}"
            )

    def reserve(
        self,
        *,
        agent_id: str,
        amount_micros: int,
        currency: str,
        idempotency_key: str,
        daily_hard_cap_micros: int | None = None,
        task_id: str | None = None,
        merchant: str | None = None,
        mandate_hash: str | None = None,
        expires_at: datetime | None = None,
        now: datetime | None = None,
    ) -> Reservation:
        if amount_micros < 0:
            raise ValueError("amount_micros must be non-negative")
        norm_currency = currency.upper()
        now_dt = _utc_now(now)
        day_utc = now_dt.strftime("%Y-%m-%d")
        fingerprint = _canonical_hash(
            {
                "agent_id": agent_id,
                "amount_micros": amount_micros,
                "currency": norm_currency,
                "task_id": task_id,
                "merchant": merchant,
                "mandate_hash": mandate_hash,
            }
        )

        with self._borrow_conn():
            self._begin()
            try:
                self._advisory_lock(agent_id, norm_currency, day_utc)
                existing = self._find_idempotent_reservation(idempotency_key, fingerprint)
                if existing is not None:
                    self._commit()
                    return existing
                self._expire_stale(now_dt)
                self._assert_daily_cap(
                    agent_id, norm_currency, day_utc, amount_micros, daily_hard_cap_micros
                )
                res_id = f"res_{uuid.uuid4().hex}"
                now_iso = now_dt.isoformat()
                exp_dt = _utc_now(expires_at) if expires_at is not None else None
                pg_execute(
                    self._conn,
                    """
                    INSERT INTO reservations (
                        id, agent_id, amount_micros, currency, status, idempotency_key,
                        request_fingerprint, task_id, merchant, mandate_hash,
                        expires_at, expires_at_epoch_us, created_day_utc, created_at, updated_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        res_id,
                        agent_id,
                        amount_micros,
                        norm_currency,
                        ReservationStatus.PENDING.value,
                        idempotency_key,
                        fingerprint,
                        task_id,
                        merchant,
                        mandate_hash,
                        exp_dt.isoformat() if exp_dt else None,
                        int(exp_dt.timestamp() * 1_000_000) if exp_dt else None,
                        day_utc,
                        now_iso,
                        now_iso,
                    ),
                )
                row = pg_fetchone(
                    self._conn, "SELECT * FROM reservations WHERE id = %s", (res_id,)
                )
                self._commit()
                return _row_to_reservation(row)
            except Exception:
                self._rollback()
                raise

    def _settled_replay(
        self, row: Any, actual_amount_micros: int | None
    ) -> tuple[Reservation, Transaction, Receipt]:
        tx_row = pg_fetchone(
            self._conn, "SELECT * FROM transactions WHERE reservation_id = %s", (row["id"],)
        )
        if tx_row is None:
            raise InvalidReservationStateError("Settled reservation missing transaction")
        if actual_amount_micros is not None and actual_amount_micros != tx_row["amount_micros"]:
            raise IdempotencyConflictError("Reservation already settled with a different amount")
        self._commit()
        tx = _row_to_transaction(tx_row)
        return _row_to_reservation(row), tx, _receipt_from_tx(tx)

    def _resolve_settle_amount(self, row: Any, actual_amount_micros: int | None) -> int:
        amount = (
            actual_amount_micros if actual_amount_micros is not None else int(row["amount_micros"])
        )
        if amount < 0:
            raise ValueError("actual_amount_micros must be non-negative")
        if amount > int(row["amount_micros"]):
            raise InsufficientBudgetError(
                f"Settlement amount {amount} exceeds reserved {row['amount_micros']}"
            )
        return amount

    def settle(
        self,
        reservation_id: str,
        *,
        protocol: str,
        merchant: str | None = None,
        mandate_id: str | None = None,
        mandate_hash: str | None = None,
        receipt_url: str | None = None,
        actual_amount_micros: int | None = None,
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> tuple[Reservation, Transaction, Receipt]:
        now_dt = _utc_now(now)
        now_iso = now_dt.isoformat()
        now_us = int(now_dt.timestamp() * 1_000_000)

        with self._borrow_conn():
            self._begin()
            try:
                row = pg_fetchone(
                    self._conn,
                    "SELECT * FROM reservations WHERE id = %s FOR UPDATE",
                    (reservation_id,),
                )
                if row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")
                status = ReservationStatus(row["status"])
                if status == ReservationStatus.SETTLED:
                    return self._settled_replay(row, actual_amount_micros)
                if status in (ReservationStatus.RELEASED, ReservationStatus.EXPIRED):
                    raise InvalidReservationStateError(
                        f"Cannot settle reservation in status {status.value!r}"
                    )
                if row["expires_at_epoch_us"] is not None and row["expires_at_epoch_us"] <= now_us:
                    pg_execute(
                        self._conn,
                        "UPDATE reservations SET status = %s, updated_at = %s WHERE id = %s",
                        (ReservationStatus.EXPIRED.value, now_iso, reservation_id),
                    )
                    self._commit()
                    raise InvalidReservationStateError("Reservation has expired")

                amount = self._resolve_settle_amount(row, actual_amount_micros)
                tx_id = f"tx_{uuid.uuid4().hex}"
                final_merchant = merchant or row["merchant"] or "unknown"
                final_mandate_hash = mandate_hash or row["mandate_hash"]
                receipt_hash = _canonical_hash(
                    {
                        "transaction_id": tx_id,
                        "reservation_id": reservation_id,
                        "agent_id": row["agent_id"],
                        "protocol": protocol,
                        "merchant": final_merchant,
                        "amount_micros": amount,
                        "currency": row["currency"],
                        "mandate_id": mandate_id,
                        "mandate_hash": final_mandate_hash,
                        "issued_at": now_iso,
                    }
                )
                fp = _canonical_hash(
                    {
                        "reservation_id": reservation_id,
                        "amount_micros": amount,
                        "protocol": protocol,
                        "merchant": final_merchant,
                    }
                )
                pg_execute(
                    self._conn,
                    "UPDATE reservations SET status = %s, updated_at = %s WHERE id = %s",
                    (ReservationStatus.SETTLED.value, now_iso, reservation_id),
                )
                pg_execute(
                    self._conn,
                    """
                    INSERT INTO transactions (
                        id, agent_id, reservation_id, mandate_id, mandate_hash, task_id,
                        protocol, merchant, amount_micros, currency, idempotency_key,
                        request_fingerprint, receipt_url, receipt_hash, metadata_json,
                        created_day_utc, created_at
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        tx_id,
                        row["agent_id"],
                        reservation_id,
                        mandate_id,
                        final_mandate_hash,
                        row["task_id"],
                        protocol,
                        final_merchant,
                        amount,
                        row["currency"],
                        f"settle:{reservation_id}",
                        fp,
                        receipt_url,
                        receipt_hash,
                        json.dumps(dict(metadata or {}), sort_keys=True),
                        now_dt.strftime("%Y-%m-%d"),
                        now_iso,
                    ),
                )
                upd_res = pg_fetchone(
                    self._conn, "SELECT * FROM reservations WHERE id = %s", (reservation_id,)
                )
                tx_row = pg_fetchone(
                    self._conn, "SELECT * FROM transactions WHERE id = %s", (tx_id,)
                )
                self._commit()
                tx = _row_to_transaction(tx_row)
                return _row_to_reservation(upd_res), tx, _receipt_from_tx(tx)
            except InvalidReservationStateError:
                raise
            except Exception:
                self._rollback()
                raise

    def release(self, reservation_id: str, *, now: datetime | None = None) -> Reservation:
        now_iso = _utc_now(now).isoformat()
        with self._borrow_conn():
            self._begin()
            try:
                row = pg_fetchone(
                    self._conn,
                    "SELECT * FROM reservations WHERE id = %s FOR UPDATE",
                    (reservation_id,),
                )
                if row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")
                status = ReservationStatus(row["status"])
                if status == ReservationStatus.RELEASED:
                    self._commit()
                    return _row_to_reservation(row)
                if status == ReservationStatus.SETTLED:
                    raise InvalidReservationStateError("Cannot release a settled reservation")
                pg_execute(
                    self._conn,
                    "UPDATE reservations SET status = %s, updated_at = %s WHERE id = %s",
                    (ReservationStatus.RELEASED.value, now_iso, reservation_id),
                )
                updated = pg_fetchone(
                    self._conn, "SELECT * FROM reservations WHERE id = %s", (reservation_id,)
                )
                self._commit()
                return _row_to_reservation(updated)
            except Exception:
                self._rollback()
                raise

    def get_daily_spend(
        self,
        agent_id: str,
        currency: str,
        *,
        day_utc: str | None = None,
        now: datetime | None = None,
    ) -> DailySpendSummary:
        now_dt = _utc_now(now)
        target_day = day_utc or now_dt.strftime("%Y-%m-%d")
        norm_currency = currency.upper()
        with self._borrow_conn():
            self._begin()
            try:
                self._expire_stale(now_dt)
                settled, pending = self._committed_micros_for_day(
                    agent_id, norm_currency, target_day
                )
                self._commit()
            except Exception:
                self._rollback()
                raise
        return DailySpendSummary(
            agent_id=agent_id,
            currency=norm_currency,
            day_utc=target_day,
            settled_micros=settled,
            pending_micros=pending,
            total_committed_micros=settled + pending,
        )

    def export_transactions_csv(self, agent_id: str | None = None) -> str:
        with self._borrow_conn():
            if agent_id is not None:
                rows = pg_fetchall(
                    self._conn,
                    "SELECT * FROM transactions WHERE agent_id = %s "
                    "ORDER BY created_at DESC LIMIT 100000",
                    (agent_id,),
                )
            else:
                rows = pg_fetchall(
                    self._conn,
                    "SELECT * FROM transactions ORDER BY created_at DESC LIMIT 100000",
                )
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "id",
                "agent_id",
                "reservation_id",
                "mandate_id",
                "mandate_hash",
                "task_id",
                "protocol",
                "merchant",
                "amount_micros",
                "currency",
                "idempotency_key",
                "receipt_url",
                "receipt_hash",
                "created_at",
            ]
        )
        for row in rows:
            tx = _row_to_transaction(row)
            writer.writerow(
                [
                    tx.id,
                    tx.agent_id,
                    tx.reservation_id or "",
                    tx.mandate_id or "",
                    tx.mandate_hash or "",
                    tx.task_id or "",
                    tx.protocol,
                    tx.merchant,
                    tx.amount_micros,
                    tx.currency,
                    tx.idempotency_key,
                    tx.receipt_url or "",
                    tx.receipt_hash,
                    tx.created_at.isoformat(),
                ]
            )
        return buf.getvalue()

    def close(self) -> None:
        with self._direct_lock:
            if self._direct_conn is not None:
                self._direct_conn.close()
            elif self._owns_pool and self._pool is not None:
                self._pool.close()
