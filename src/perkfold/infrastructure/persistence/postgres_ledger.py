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
from datetime import UTC, datetime, timedelta
from typing import Any

from core_ledger import (
    DailySpendSummary,
    InsufficientBudgetError,
    InvalidReservationStateError,
    Receipt,
    Reservation,
    ReservationNotFoundError,
    ReservationStatus,
    Transaction,
)
from core_ledger.infrastructure.migrations import Migration, apply_postgres_migrations

from perkfold.domain.entities import (
    DuplicateIntentWindowError,
    HoldExpiredInsufficientBudgetError,
    IdempotencyMismatchError,
    PolicyChangedReapprovalRequiredError,
    compute_ledger_payload_hash,
)
from perkfold.infrastructure.persistence.postgres_connection import (
    PostgresConnectionPool,
    pg_execute,
    pg_fetchall,
    pg_fetchone,
)

_DEFAULT_TTL_SECONDS = 900

_PG_LEDGER_SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS reservations (
        id TEXT PRIMARY KEY,
        agent_id TEXT NOT NULL,
        amount_micros BIGINT NOT NULL,
        currency TEXT NOT NULL,
        status TEXT NOT NULL,
        idempotency_key TEXT NOT NULL,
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
        idempotency_key TEXT NOT NULL,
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


def _to_epoch_us(dt: datetime) -> int:
    return int(_utc_now(dt).timestamp() * 1_000_000)


def _canonical_hash(data: Any) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _row_to_reservation(row: Any) -> Reservation:
    payee_val = row.get("payee") if isinstance(row, dict) else row["payee"]
    return Reservation(
        id=row["id"],
        agent_id=row["agent_id"],
        amount_micros=int(row["amount_micros"]),
        currency=row["currency"],
        status=ReservationStatus(str(row["status"])),
        idempotency_key=row["idempotency_key"],
        task_id=row["task_id"],
        merchant=row["merchant"] or payee_val,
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
    Migration(
        version=2,
        name="ledger_payload_hash_and_scoped_idempotency",
        statements=(
            "ALTER TABLE reservations ADD COLUMN payload_hash TEXT",
            "ALTER TABLE reservations ADD COLUMN protocol TEXT",
            "ALTER TABLE transactions ADD COLUMN payload_hash TEXT",
            """
            CREATE UNIQUE INDEX IF NOT EXISTS uq_reservations_agent_idempotency
                ON reservations (agent_id, idempotency_key)
            """,
            """
            CREATE UNIQUE INDEX IF NOT EXISTS uq_transactions_agent_idempotency
                ON transactions (agent_id, idempotency_key)
            """,
        ),
    ),
    Migration(
        version=3,
        name="payee_policy_hash_context_and_duplicate_intent_index",
        statements=(
            "ALTER TABLE reservations ADD COLUMN payee TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE reservations ADD COLUMN policy_hash TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE reservations ADD COLUMN context_id TEXT",
            "ALTER TABLE reservations ADD COLUMN request_nonce TEXT",
            "ALTER TABLE reservations ADD COLUMN created_at_epoch_us BIGINT NOT NULL DEFAULT 0",
            "UPDATE reservations SET payee = COALESCE(merchant, '') WHERE payee = ''",
            """
            CREATE INDEX IF NOT EXISTS idx_reservations_duplicate_intent
                ON reservations (agent_id, context_id, payee, amount_micros, created_at)
            """,
        ),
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
            with contextlib.suppress(Exception):
                pg_execute(
                    active,
                    "ALTER TABLE reservations DROP CONSTRAINT IF EXISTS "
                    "reservations_idempotency_key_key",
                )
            with contextlib.suppress(Exception):
                pg_execute(
                    active,
                    "ALTER TABLE transactions DROP CONSTRAINT IF EXISTS "
                    "transactions_idempotency_key_key",
                )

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

    def _lock_agent_day_reservations(
        self, agent_id: str, currency: str, day_utc: str
    ) -> None:
        pg_fetchall(
            self._conn,
            """
            SELECT id FROM reservations
            WHERE agent_id = %s AND currency = %s AND created_day_utc = %s
            FOR UPDATE
            """,
            (agent_id, currency, day_utc),
        )

    def _expire_stale(self, now_dt: datetime) -> int:
        now_us = _to_epoch_us(now_dt)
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
            WHERE agent_id = %s AND currency = %s AND created_day_utc = %s
              AND status IN ('pending', 'approved')
            """,
            (agent_id, currency, day_utc),
        )
        assert settled_row is not None and pending_row is not None
        return int(settled_row["total"]), int(pending_row["total"])

    def _find_idempotent_reservation(
        self, agent_id: str, idempotency_key: str, payload_hash: str
    ) -> Reservation | None:
        existing = pg_fetchone(
            self._conn,
            "SELECT * FROM reservations WHERE agent_id = %s AND idempotency_key = %s",
            (agent_id, idempotency_key),
        )
        if existing is None:
            return None
        stored_hash = existing.get("payload_hash") or existing["request_fingerprint"]
        if stored_hash != payload_hash:
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                "already used with a different payload_hash"
            )
        return _row_to_reservation(existing)

    def _find_idempotent_transaction(
        self, agent_id: str, idempotency_key: str, payload_hash: str
    ) -> tuple[Transaction, Receipt] | None:
        existing = pg_fetchone(
            self._conn,
            "SELECT * FROM transactions WHERE agent_id = %s AND idempotency_key = %s",
            (agent_id, idempotency_key),
        )
        if existing is None:
            return None
        stored_hash = existing.get("payload_hash") or existing["request_fingerprint"]
        if stored_hash != payload_hash:
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                "already used with a different payload_hash"
            )
        tx = _row_to_transaction(existing)
        return tx, _receipt_from_tx(tx)

    def _assert_no_duplicate_intent(
        self,
        *,
        agent_id: str,
        context_id: str | None,
        payee: str,
        amount_micros: int,
        currency: str,
        window_seconds: int,
        allow_repeat: bool,
        request_nonce: str | None,
        now_us: int,
    ) -> None:
        norm_ctx = (context_id or "").strip()
        if allow_repeat or window_seconds <= 0 or not norm_ctx:
            return
        cutoff_us = now_us - (window_seconds * 1_000_000)
        if request_nonce is not None:
            dup = pg_fetchone(
                self._conn,
                """
                SELECT id FROM reservations
                WHERE agent_id = %s
                  AND context_id = %s
                  AND payee = %s
                  AND amount_micros = %s
                  AND currency = %s
                  AND status IN ('pending', 'approved', 'settled')
                  AND created_at_epoch_us >= %s
                  AND COALESCE(request_nonce, '') = %s
                LIMIT 1
                """,
                (
                    agent_id,
                    norm_ctx,
                    payee,
                    amount_micros,
                    currency,
                    cutoff_us,
                    request_nonce.strip(),
                ),
            )
        else:
            dup = pg_fetchone(
                self._conn,
                """
                SELECT id FROM reservations
                WHERE agent_id = %s
                  AND context_id = %s
                  AND payee = %s
                  AND amount_micros = %s
                  AND currency = %s
                  AND status IN ('pending', 'approved', 'settled')
                  AND created_at_epoch_us >= %s
                LIMIT 1
                """,
                (agent_id, norm_ctx, payee, amount_micros, currency, cutoff_us),
            )
        if dup is not None:
            raise DuplicateIntentWindowError(
                f"DUPLICATE_INTENT_WINDOW: duplicate spend intent for payee={payee!r} "
                f"amount_micros={amount_micros} in context_id={norm_ctx!r} "
                f"within {window_seconds}s"
            )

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
        protocol: str = "reserve",
        payload_hash: str | None = None,
        payee: str | None = None,
        policy_hash: str = "",
        context_id: str | None = None,
        duplicate_intent_window_seconds: int = 0,
        allow_repeat: bool = False,
        request_nonce: str | None = None,
    ) -> Reservation:
        if amount_micros < 0:
            raise ValueError("amount_micros must be non-negative")
        norm_currency = currency.upper()
        now_dt = _utc_now(now)
        now_us = _to_epoch_us(now_dt)
        day_utc = now_dt.strftime("%Y-%m-%d")
        norm_protocol = protocol.strip().lower() or "reserve"
        norm_payee = (payee if payee is not None else (merchant or "")).strip()
        norm_merchant = merchant if merchant is not None else (norm_payee or None)
        norm_policy_hash = policy_hash.strip()
        eff_ctx = (context_id if context_id is not None else task_id) or None
        resolved_hash = payload_hash or compute_ledger_payload_hash(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=norm_currency,
            payee=norm_payee,
            protocol=norm_protocol,
            policy_hash=norm_policy_hash,
        )

        with self._borrow_conn():
            self._begin()
            try:
                self._advisory_lock(agent_id, norm_currency, day_utc)
                self._lock_agent_day_reservations(agent_id, norm_currency, day_utc)
                self._expire_stale(now_dt)
                existing = self._find_idempotent_reservation(
                    agent_id, idempotency_key, resolved_hash
                )
                if existing is not None:
                    self._commit()
                    return existing
                self._assert_no_duplicate_intent(
                    agent_id=agent_id,
                    context_id=eff_ctx,
                    payee=norm_payee,
                    amount_micros=amount_micros,
                    currency=norm_currency,
                    window_seconds=duplicate_intent_window_seconds,
                    allow_repeat=allow_repeat,
                    request_nonce=request_nonce,
                    now_us=now_us,
                )
                self._assert_daily_cap(
                    agent_id, norm_currency, day_utc, amount_micros, daily_hard_cap_micros
                )
                res_id = f"res_{uuid.uuid4().hex}"
                now_iso = now_dt.isoformat()
                exp_dt = (
                    _utc_now(expires_at)
                    if expires_at is not None
                    else now_dt + timedelta(seconds=_DEFAULT_TTL_SECONDS)
                )
                pg_execute(
                    self._conn,
                    """
                    INSERT INTO reservations (
                        id, agent_id, amount_micros, currency, status, idempotency_key,
                        request_fingerprint, payload_hash, policy_hash, payee, context_id,
                        request_nonce, protocol, task_id, merchant, mandate_hash,
                        expires_at, expires_at_epoch_us, created_day_utc,
                        created_at, created_at_epoch_us, updated_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        res_id,
                        agent_id,
                        amount_micros,
                        norm_currency,
                        ReservationStatus.PENDING.value,
                        idempotency_key,
                        resolved_hash,
                        resolved_hash,
                        norm_policy_hash,
                        norm_payee,
                        eff_ctx.strip() if eff_ctx else None,
                        request_nonce.strip() if request_nonce else None,
                        norm_protocol,
                        task_id,
                        norm_merchant,
                        mandate_hash,
                        exp_dt.isoformat(),
                        _to_epoch_us(exp_dt),
                        day_utc,
                        now_iso,
                        now_us,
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

    def approve_reservation(
        self,
        reservation_id: str,
        *,
        current_policy_hash: str,
        daily_hard_cap_micros: int | None,
        ttl_seconds: int = _DEFAULT_TTL_SECONDS,
        now: datetime | None = None,
    ) -> Reservation:
        """Atomically approve a pending hold or re-reserve an expired hold under FOR UPDATE."""
        now_dt = _utc_now(now)
        now_iso = now_dt.isoformat()
        day_utc = now_dt.strftime("%Y-%m-%d")
        new_exp = now_dt + timedelta(seconds=max(1, ttl_seconds))
        committed = False

        with self._borrow_conn():
            self._begin()
            try:
                head = pg_fetchone(
                    self._conn,
                    "SELECT agent_id, currency FROM reservations WHERE id = %s",
                    (reservation_id,),
                )
                if head is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")
                self._advisory_lock(head["agent_id"], head["currency"], day_utc)
                self._lock_agent_day_reservations(head["agent_id"], head["currency"], day_utc)

                row = pg_fetchone(
                    self._conn,
                    "SELECT * FROM reservations WHERE id = %s FOR UPDATE",
                    (reservation_id,),
                )
                assert row is not None
                stored_pol = str(row.get("policy_hash") or "").strip()
                if stored_pol and current_policy_hash and stored_pol != current_policy_hash.strip():
                    if str(row["status"]) in ("pending", "approved"):
                        pg_execute(
                            self._conn,
                            "UPDATE reservations SET status = 'released', updated_at = %s "
                            "WHERE id = %s",
                            (now_iso, reservation_id),
                        )
                    self._commit()
                    committed = True
                    raise PolicyChangedReapprovalRequiredError(
                        "POLICY_CHANGED_REAPPROVAL_REQUIRED: Active policy changed since "
                        "reservation was requested"
                    )

                self._expire_stale(now_dt)
                row = pg_fetchone(
                    self._conn,
                    "SELECT * FROM reservations WHERE id = %s FOR UPDATE",
                    (reservation_id,),
                )
                assert row is not None
                raw_status = str(row["status"])
                if raw_status == "approved":
                    self._commit()
                    committed = True
                    return _row_to_reservation(row)
                if raw_status == "pending":
                    pg_execute(
                        self._conn,
                        "UPDATE reservations SET status = 'approved', expires_at = %s, "
                        "expires_at_epoch_us = %s, updated_at = %s WHERE id = %s",
                        (new_exp.isoformat(), _to_epoch_us(new_exp), now_iso, reservation_id),
                    )
                    upd = pg_fetchone(
                        self._conn, "SELECT * FROM reservations WHERE id = %s", (reservation_id,)
                    )
                    self._commit()
                    committed = True
                    return _row_to_reservation(upd)
                if raw_status == "expired":
                    try:
                        self._assert_daily_cap(
                            row["agent_id"],
                            row["currency"],
                            day_utc,
                            int(row["amount_micros"]),
                            daily_hard_cap_micros,
                        )
                    except InsufficientBudgetError as exc:
                        self._commit()
                        committed = True
                        raise HoldExpiredInsufficientBudgetError(
                            f"HOLD_EXPIRED_INSUFFICIENT_BUDGET: {exc}"
                        ) from exc
                    pg_execute(
                        self._conn,
                        "UPDATE reservations SET status = 'approved', created_day_utc = %s, "
                        "expires_at = %s, expires_at_epoch_us = %s, updated_at = %s WHERE id = %s",
                        (
                            day_utc,
                            new_exp.isoformat(),
                            _to_epoch_us(new_exp),
                            now_iso,
                            reservation_id,
                        ),
                    )
                    upd = pg_fetchone(
                        self._conn, "SELECT * FROM reservations WHERE id = %s", (reservation_id,)
                    )
                    self._commit()
                    committed = True
                    return _row_to_reservation(upd)

                self._commit()
                committed = True
                raise InvalidReservationStateError(
                    f"Cannot approve reservation in status {raw_status!r}"
                )
            except Exception:
                if not committed:
                    self._rollback()
                raise

    def _settled_replay(
        self,
        row: Any,
        *,
        actual_amount_micros: int | None,
        payload_hash: str,
        tx_idem_key: str,
    ) -> tuple[Reservation, Transaction, Receipt]:
        tx_row = pg_fetchone(
            self._conn, "SELECT * FROM transactions WHERE reservation_id = %s", (row["id"],)
        )
        if tx_row is None:
            raise InvalidReservationStateError("Settled reservation missing transaction")
        stored_hash = tx_row.get("payload_hash") or tx_row["request_fingerprint"]
        amount_changed = (
            actual_amount_micros is not None
            and actual_amount_micros != int(tx_row["amount_micros"])
        )
        if amount_changed or (stored_hash and stored_hash != payload_hash):
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: transaction key {tx_idem_key!r} "
                "already settled with a different payload_hash"
            )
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

    def _check_settle_policy_and_state(
        self,
        row: Any,
        *,
        reservation_id: str,
        expected_policy_hash: str | None,
        now_iso: str,
        now_us: int,
    ) -> bool:
        raw_status = str(row["status"])
        stored_pol = str(row.get("policy_hash") or "").strip()
        if (
            expected_policy_hash
            and stored_pol
            and stored_pol != expected_policy_hash.strip()
        ):
            if raw_status in ("pending", "approved"):
                pg_execute(
                    self._conn,
                    "UPDATE reservations SET status = 'released', updated_at = %s WHERE id = %s",
                    (now_iso, reservation_id),
                )
            self._commit()
            raise PolicyChangedReapprovalRequiredError(
                "POLICY_CHANGED_REAPPROVAL_REQUIRED: Active policy changed before settlement"
            )
        if raw_status in ("released", "expired"):
            raise InvalidReservationStateError(
                f"Cannot settle reservation in status {raw_status!r}"
            )
        if (
            raw_status == "pending"
            and row["expires_at_epoch_us"] is not None
            and row["expires_at_epoch_us"] <= now_us
        ):
            pg_execute(
                self._conn,
                "UPDATE reservations SET status = %s, updated_at = %s WHERE id = %s",
                (ReservationStatus.EXPIRED.value, now_iso, reservation_id),
            )
            self._commit()
            raise InvalidReservationStateError("Reservation has expired")
        return False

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
        idempotency_key: str | None = None,
        payload_hash: str | None = None,
        expected_policy_hash: str | None = None,
    ) -> tuple[Reservation, Transaction, Receipt]:
        now_dt = _utc_now(now)
        now_iso = now_dt.isoformat()
        now_us = _to_epoch_us(now_dt)
        committed = False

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
                final_merchant = merchant or row["merchant"] or row.get("payee") or "unknown"
                tx_idem_key = idempotency_key or f"settle:{reservation_id}"
                check_amount = (
                    actual_amount_micros
                    if actual_amount_micros is not None
                    else int(row["amount_micros"])
                )
                resolved_hash = payload_hash or compute_ledger_payload_hash(
                    agent_id=row["agent_id"],
                    amount_micros=check_amount,
                    currency=row["currency"],
                    payee=final_merchant,
                    protocol=protocol,
                    policy_hash=str(row.get("policy_hash") or ""),
                )

                existing_tx = self._find_idempotent_transaction(
                    row["agent_id"], tx_idem_key, resolved_hash
                )
                if existing_tx is not None:
                    self._commit()
                    committed = True
                    return _row_to_reservation(row), existing_tx[0], existing_tx[1]

                if str(row["status"]) == ReservationStatus.SETTLED.value:
                    res = self._settled_replay(
                        row,
                        actual_amount_micros=actual_amount_micros,
                        payload_hash=resolved_hash,
                        tx_idem_key=tx_idem_key,
                    )
                    committed = True
                    return res

                try:
                    self._check_settle_policy_and_state(
                        row,
                        reservation_id=reservation_id,
                        expected_policy_hash=expected_policy_hash,
                        now_iso=now_iso,
                        now_us=now_us,
                    )
                except PolicyChangedReapprovalRequiredError:
                    committed = True
                    raise
                except InvalidReservationStateError as exc:
                    if str(exc) == "Reservation has expired":
                        committed = True
                    raise

                amount = self._resolve_settle_amount(row, actual_amount_micros)
                tx_id = f"tx_{uuid.uuid4().hex}"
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
                        request_fingerprint, payload_hash, receipt_url, receipt_hash,
                        metadata_json, created_day_utc, created_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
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
                        tx_idem_key,
                        resolved_hash,
                        resolved_hash,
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
                committed = True
                tx = _row_to_transaction(tx_row)
                return _row_to_reservation(upd_res), tx, _receipt_from_tx(tx)
            except Exception:
                if not committed:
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
                raw_status = str(row["status"])
                if raw_status == "released":
                    self._commit()
                    return _row_to_reservation(row)
                if raw_status == "settled":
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

    def refund_reservation(
        self,
        reservation_id: str,
        *,
        amount_micros: int,
        idempotency_key: str,
        protocol: str = "rail:stripe:refund",
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
    ) -> int:
        """Record an idempotent credit reversal against a settled reservation."""
        if amount_micros <= 0:
            return 0
        now_dt = _utc_now(now)
        now_iso = now_dt.isoformat()
        with self._borrow_conn():
            self._begin()
            try:
                res_row = pg_fetchone(
                    self._conn,
                    "SELECT * FROM reservations WHERE id = %s FOR UPDATE",
                    (reservation_id,),
                )
                if res_row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")
                agent_id = str(res_row["agent_id"])
                existing_tx = pg_fetchone(
                    self._conn,
                    "SELECT amount_micros FROM transactions "
                    "WHERE agent_id = %s AND idempotency_key = %s",
                    (agent_id, idempotency_key),
                )
                if existing_tx is not None:
                    self._commit()
                    return abs(int(existing_tx["amount_micros"]))

                net_row = pg_fetchone(
                    self._conn,
                    "SELECT COALESCE(SUM(amount_micros), 0) AS net "
                    "FROM transactions WHERE reservation_id = %s",
                    (reservation_id,),
                )
                net_settled = int(net_row["net"]) if net_row is not None else 0
                credit_micros = min(amount_micros, max(0, net_settled))
                if credit_micros <= 0:
                    self._commit()
                    return 0

                tx_id = f"tx_{uuid.uuid4().hex[:12]}"
                payload_hash = _canonical_hash(
                    {
                        "reservation_id": reservation_id,
                        "amount_micros": -credit_micros,
                        "idempotency_key": idempotency_key,
                        "protocol": protocol,
                    }
                )
                pg_execute(
                    self._conn,
                    """
                    INSERT INTO transactions (
                        id, agent_id, reservation_id, mandate_id, mandate_hash, task_id,
                        protocol, merchant, amount_micros, currency, idempotency_key,
                        request_fingerprint, payload_hash, receipt_url, receipt_hash,
                        metadata_json, created_day_utc, created_at
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s
                    )
                    """,
                    (
                        tx_id,
                        agent_id,
                        reservation_id,
                        None,
                        res_row["mandate_hash"],
                        res_row["task_id"],
                        protocol,
                        str(res_row["merchant"] or ""),
                        -credit_micros,
                        str(res_row["currency"]),
                        idempotency_key,
                        payload_hash,
                        payload_hash,
                        None,
                        payload_hash,
                        json.dumps(dict(metadata or {}), sort_keys=True),
                        str(res_row["created_day_utc"]),
                        now_iso,
                    ),
                )
                self._commit()
                return credit_micros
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
                self._lock_agent_day_reservations(agent_id, norm_currency, target_day)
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
