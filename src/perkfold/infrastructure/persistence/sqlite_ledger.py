"""Perkfold SQLite ledger with payload_hash, policy_hash, anti-loop window, and approved holds."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from core_ledger import (
    DailySpendSummary,
    InsufficientBudgetError,
    InvalidReservationStateError,
    Receipt,
    Reservation,
    ReservationNotFoundError,
    ReservationStatus,
    SQLiteLedger,
    Transaction,
)
from core_ledger.infrastructure.migrations import Migration, apply_sqlite_migrations

from perkfold.domain.entities import (
    DuplicateIntentWindowError,
    HoldExpiredInsufficientBudgetError,
    IdempotencyMismatchError,
    PolicyChangedReapprovalRequiredError,
    compute_ledger_payload_hash,
)

_DEFAULT_TTL_SECONDS = 900


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    return now.astimezone(UTC) if now.tzinfo is not None else now.replace(tzinfo=UTC)


def _to_iso(dt: datetime) -> str:
    return _utc_now(dt).isoformat()


def _to_epoch_us(dt: datetime) -> int:
    return int(_utc_now(dt).timestamp() * 1_000_000)


def _canonical_hash(data: Any) -> str:
    encoded = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _row_to_reservation(row: Any) -> Reservation:
    merchant_val = row["merchant"] or row["payee"] or None
    return Reservation(
        id=row["id"],
        agent_id=row["agent_id"],
        amount_micros=int(row["amount_micros"]),
        currency=row["currency"],
        status=ReservationStatus(str(row["status"])),
        idempotency_key=row["idempotency_key"],
        task_id=row["task_id"],
        merchant=merchant_val,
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


_PERKFOLD_SQLITE_LEDGER_MIGRATIONS: tuple[Migration, ...] = (
    Migration(
        version=1,
        name="strict_payload_hash_and_scoped_idempotency",
        statements=(
            """
            CREATE TABLE reservations_v2 (
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                amount_micros INTEGER NOT NULL,
                currency TEXT NOT NULL,
                status TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_fingerprint TEXT NOT NULL,
                payload_hash TEXT NOT NULL DEFAULT '',
                protocol TEXT NOT NULL DEFAULT 'reserve',
                task_id TEXT,
                merchant TEXT,
                mandate_hash TEXT,
                expires_at TEXT,
                expires_at_epoch_us INTEGER,
                created_day_utc TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE (agent_id, idempotency_key)
            )
            """,
            """
            INSERT INTO reservations_v2 (
                id, agent_id, amount_micros, currency, status, idempotency_key,
                request_fingerprint, payload_hash, protocol, task_id, merchant,
                mandate_hash, expires_at, expires_at_epoch_us, created_day_utc,
                created_at, updated_at
            )
            SELECT
                id, agent_id, amount_micros, currency, status, idempotency_key,
                request_fingerprint, COALESCE(request_fingerprint, ''), 'reserve',
                task_id, merchant, mandate_hash, expires_at, expires_at_epoch_us,
                created_day_utc, created_at, updated_at
            FROM reservations
            """,
            "DROP TABLE reservations",
            "ALTER TABLE reservations_v2 RENAME TO reservations",
            """
            CREATE UNIQUE INDEX IF NOT EXISTS uq_reservations_agent_idempotency
                ON reservations (agent_id, idempotency_key)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_reservations_agent_currency_day
                ON reservations (agent_id, currency, created_day_utc, status)
            """,
            """
            CREATE TABLE transactions_v2 (
                id TEXT PRIMARY KEY,
                agent_id TEXT NOT NULL,
                reservation_id TEXT,
                mandate_id TEXT,
                mandate_hash TEXT,
                task_id TEXT,
                protocol TEXT NOT NULL,
                merchant TEXT NOT NULL,
                amount_micros INTEGER NOT NULL,
                currency TEXT NOT NULL,
                idempotency_key TEXT NOT NULL,
                request_fingerprint TEXT NOT NULL,
                payload_hash TEXT NOT NULL DEFAULT '',
                receipt_url TEXT,
                receipt_hash TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                created_day_utc TEXT NOT NULL,
                created_at TEXT NOT NULL,
                UNIQUE (agent_id, idempotency_key)
            )
            """,
            """
            INSERT INTO transactions_v2 (
                id, agent_id, reservation_id, mandate_id, mandate_hash, task_id,
                protocol, merchant, amount_micros, currency, idempotency_key,
                request_fingerprint, payload_hash, receipt_url, receipt_hash,
                metadata_json, created_day_utc, created_at
            )
            SELECT
                id, agent_id, reservation_id, mandate_id, mandate_hash, task_id,
                protocol, merchant, amount_micros, currency, idempotency_key,
                request_fingerprint, COALESCE(request_fingerprint, ''), receipt_url,
                receipt_hash, metadata_json, created_day_utc, created_at
            FROM transactions
            """,
            "DROP TABLE transactions",
            "ALTER TABLE transactions_v2 RENAME TO transactions",
            """
            CREATE UNIQUE INDEX IF NOT EXISTS uq_transactions_agent_idempotency
                ON transactions (agent_id, idempotency_key)
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_transactions_agent_currency_day
                ON transactions (agent_id, currency, created_day_utc)
            """,
        ),
    ),
    Migration(
        version=2,
        name="payee_policy_hash_context_and_duplicate_intent_index",
        statements=(
            "ALTER TABLE reservations ADD COLUMN payee TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE reservations ADD COLUMN policy_hash TEXT NOT NULL DEFAULT ''",
            "ALTER TABLE reservations ADD COLUMN context_id TEXT",
            "ALTER TABLE reservations ADD COLUMN request_nonce TEXT",
            "ALTER TABLE reservations ADD COLUMN created_at_epoch_us INTEGER NOT NULL DEFAULT 0",
            "UPDATE reservations SET payee = COALESCE(merchant, '') WHERE payee = ''",
            """
            CREATE INDEX IF NOT EXISTS idx_reservations_duplicate_intent
                ON reservations (agent_id, context_id, payee, amount_micros, created_at)
            """,
        ),
    ),
)


class PerkfoldSQLiteLedger(SQLiteLedger):
    """SQLiteLedger enforcing payload_hash, policy_hash, anti-loop window, and approved holds."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        super().__init__(db_path)
        with self._lock:
            apply_sqlite_migrations(
                self._conn,
                _PERKFOLD_SQLITE_LEDGER_MIGRATIONS,
                scope="perkfold_sqlite_ledger",
            )

    def _committed_micros_for_day(
        self, agent_id: str, currency: str, day_utc: str
    ) -> tuple[int, int]:
        settled_row = self._conn.execute(
            """
            SELECT COALESCE(SUM(amount_micros), 0) AS total
            FROM transactions
            WHERE agent_id = ? AND currency = ? AND created_day_utc = ?
            """,
            (agent_id, currency, day_utc),
        ).fetchone()
        pending_row = self._conn.execute(
            """
            SELECT COALESCE(SUM(amount_micros), 0) AS total
            FROM reservations
            WHERE agent_id = ? AND currency = ? AND created_day_utc = ?
              AND status IN ('pending', 'approved')
            """,
            (agent_id, currency, day_utc),
        ).fetchone()
        return int(settled_row["total"]), int(pending_row["total"])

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
        with self._lock:
            self._begin_immediate()
            try:
                self._expire_stale_reservations(now_dt)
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

    def _find_scoped_reservation(
        self, agent_id: str, idempotency_key: str, payload_hash: str
    ) -> Reservation | None:
        existing = self._conn.execute(
            "SELECT * FROM reservations WHERE agent_id = ? AND idempotency_key = ?",
            (agent_id, idempotency_key),
        ).fetchone()
        if existing is None:
            return None
        stored_hash = existing["payload_hash"] or existing["request_fingerprint"]
        if stored_hash != payload_hash:
            raise IdempotencyMismatchError(
                f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                "already used with a different payload_hash"
            )
        return _row_to_reservation(existing)

    def _find_scoped_transaction(
        self, agent_id: str, idempotency_key: str, payload_hash: str
    ) -> tuple[Transaction, Receipt] | None:
        existing = self._conn.execute(
            "SELECT * FROM transactions WHERE agent_id = ? AND idempotency_key = ?",
            (agent_id, idempotency_key),
        ).fetchone()
        if existing is None:
            return None
        stored_hash = existing["payload_hash"] or existing["request_fingerprint"]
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
            dup = self._conn.execute(
                """
                SELECT id FROM reservations
                WHERE agent_id = ?
                  AND context_id = ?
                  AND payee = ?
                  AND amount_micros = ?
                  AND currency = ?
                  AND status IN ('pending', 'approved', 'settled')
                  AND created_at_epoch_us >= ?
                  AND COALESCE(request_nonce, '') = ?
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
            ).fetchone()
        else:
            dup = self._conn.execute(
                """
                SELECT id FROM reservations
                WHERE agent_id = ?
                  AND context_id = ?
                  AND payee = ?
                  AND amount_micros = ?
                  AND currency = ?
                  AND status IN ('pending', 'approved', 'settled')
                  AND created_at_epoch_us >= ?
                LIMIT 1
                """,
                (agent_id, norm_ctx, payee, amount_micros, currency, cutoff_us),
            ).fetchone()
        if dup is not None:
            raise DuplicateIntentWindowError(
                f"DUPLICATE_INTENT_WINDOW: duplicate spend intent for payee={payee!r} "
                f"amount_micros={amount_micros} in context_id={norm_ctx!r} "
                f"within {window_seconds}s"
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

        with self._lock:
            self._begin_immediate()
            try:
                self._expire_stale_reservations(now_dt)
                existing = self._find_scoped_reservation(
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
                now_iso = _to_iso(now_dt)
                exp_dt = (
                    _utc_now(expires_at)
                    if expires_at is not None
                    else now_dt + timedelta(seconds=_DEFAULT_TTL_SECONDS)
                )
                self._conn.execute(
                    """
                    INSERT INTO reservations (
                        id, agent_id, amount_micros, currency, status, idempotency_key,
                        request_fingerprint, payload_hash, policy_hash, payee, context_id,
                        request_nonce, protocol, task_id, merchant, mandate_hash,
                        expires_at, expires_at_epoch_us, created_day_utc,
                        created_at, created_at_epoch_us, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                        _to_iso(exp_dt),
                        _to_epoch_us(exp_dt),
                        day_utc,
                        now_iso,
                        now_us,
                        now_iso,
                    ),
                )
                row = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (res_id,)
                ).fetchone()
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
        """Atomically approve a pending hold or re-reserve an expired hold under BEGIN IMMEDIATE."""
        now_dt = _utc_now(now)
        now_iso = _to_iso(now_dt)
        day_utc = now_dt.strftime("%Y-%m-%d")
        new_exp = now_dt + timedelta(seconds=max(1, ttl_seconds))

        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
                if row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")

                stored_pol = str(row["policy_hash"] or "").strip()
                if stored_pol and current_policy_hash and stored_pol != current_policy_hash.strip():
                    if str(row["status"]) in ("pending", "approved"):
                        self._conn.execute(
                            "UPDATE reservations SET status = 'released', updated_at = ? "
                            "WHERE id = ?",
                            (now_iso, reservation_id),
                        )
                    self._commit()
                    raise PolicyChangedReapprovalRequiredError(
                        "POLICY_CHANGED_REAPPROVAL_REQUIRED: Active policy changed since "
                        "reservation was requested"
                    )

                self._expire_stale_reservations(now_dt)
                row = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
                raw_status = str(row["status"])
                if raw_status == "approved":
                    self._commit()
                    return _row_to_reservation(row)
                if raw_status == "pending":
                    self._conn.execute(
                        "UPDATE reservations SET status = 'approved', expires_at = ?, "
                        "expires_at_epoch_us = ?, updated_at = ? WHERE id = ?",
                        (_to_iso(new_exp), _to_epoch_us(new_exp), now_iso, reservation_id),
                    )
                    updated = self._conn.execute(
                        "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                    ).fetchone()
                    self._commit()
                    return _row_to_reservation(updated)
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
                        raise HoldExpiredInsufficientBudgetError(
                            f"HOLD_EXPIRED_INSUFFICIENT_BUDGET: {exc}"
                        ) from exc
                    self._conn.execute(
                        "UPDATE reservations SET status = 'approved', created_day_utc = ?, "
                        "expires_at = ?, expires_at_epoch_us = ?, updated_at = ? WHERE id = ?",
                        (
                            day_utc,
                            _to_iso(new_exp),
                            _to_epoch_us(new_exp),
                            now_iso,
                            reservation_id,
                        ),
                    )
                    updated = self._conn.execute(
                        "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                    ).fetchone()
                    self._commit()
                    return _row_to_reservation(updated)

                self._commit()
                raise InvalidReservationStateError(
                    f"Cannot approve reservation in status {raw_status!r}"
                )
            except (
                PolicyChangedReapprovalRequiredError,
                HoldExpiredInsufficientBudgetError,
                InvalidReservationStateError,
            ):
                if self._conn.in_transaction:
                    self._rollback()
                raise
            except Exception:
                self._rollback()
                raise

    def release(self, reservation_id: str, *, now: datetime | None = None) -> Reservation:
        now_iso = _to_iso(_utc_now(now))
        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
                if row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")
                raw_status = str(row["status"])
                if raw_status == "released":
                    self._commit()
                    return _row_to_reservation(row)
                if raw_status == "settled":
                    raise InvalidReservationStateError("Cannot release a settled reservation")
                self._conn.execute(
                    "UPDATE reservations SET status = 'released', updated_at = ? WHERE id = ?",
                    (now_iso, reservation_id),
                )
                updated = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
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
        now_iso = _to_iso(now_dt)
        with self._lock:
            self._begin_immediate()
            try:
                res_row = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
                if res_row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")
                agent_id = str(res_row["agent_id"])
                existing_tx = self._conn.execute(
                    "SELECT amount_micros FROM transactions "
                    "WHERE agent_id = ? AND idempotency_key = ?",
                    (agent_id, idempotency_key),
                ).fetchone()
                if existing_tx is not None:
                    self._commit()
                    return abs(int(existing_tx["amount_micros"]))

                net_row = self._conn.execute(
                    "SELECT COALESCE(SUM(amount_micros), 0) AS net "
                    "FROM transactions WHERE reservation_id = ?",
                    (reservation_id,),
                ).fetchone()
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
                self._insert_tx_with_hash(
                    tx_id=tx_id,
                    agent_id=agent_id,
                    reservation_id=reservation_id,
                    mandate_id=None,
                    mandate_hash=res_row["mandate_hash"],
                    task_id=res_row["task_id"],
                    protocol=protocol,
                    merchant=str(res_row["merchant"] or ""),
                    amount_micros=-credit_micros,
                    currency=str(res_row["currency"]),
                    idempotency_key=idempotency_key,
                    payload_hash=payload_hash,
                    receipt_url=None,
                    receipt_hash=payload_hash,
                    metadata=dict(metadata or {}),
                    day_utc=str(res_row["created_day_utc"]),
                    now_iso=now_iso,
                )
                self._commit()
                return credit_micros
            except Exception:
                self._rollback()
                raise

    def _replay_settled_row(
        self,
        row: Any,
        *,
        actual_amount_micros: int | None,
        payload_hash: str,
        tx_idem_key: str,
    ) -> tuple[Reservation, Transaction, Receipt]:
        tx_row = self._conn.execute(
            "SELECT * FROM transactions WHERE reservation_id = ?", (row["id"],)
        ).fetchone()
        if tx_row is None:
            raise InvalidReservationStateError("Settled reservation missing transaction")
        stored_hash = tx_row["payload_hash"] or tx_row["request_fingerprint"]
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

    def _insert_tx_with_hash(
        self,
        *,
        tx_id: str,
        agent_id: str,
        reservation_id: str | None,
        mandate_id: str | None,
        mandate_hash: str | None,
        task_id: str | None,
        protocol: str,
        merchant: str,
        amount_micros: int,
        currency: str,
        idempotency_key: str,
        payload_hash: str,
        receipt_url: str | None,
        receipt_hash: str,
        metadata: dict[str, Any],
        day_utc: str,
        now_iso: str,
    ) -> Any:
        self._conn.execute(
            """
            INSERT INTO transactions (
                id, agent_id, reservation_id, mandate_id, mandate_hash, task_id,
                protocol, merchant, amount_micros, currency, idempotency_key,
                request_fingerprint, payload_hash, receipt_url, receipt_hash,
                metadata_json, created_day_utc, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                tx_id,
                agent_id,
                reservation_id,
                mandate_id,
                mandate_hash,
                task_id,
                protocol,
                merchant,
                amount_micros,
                currency,
                idempotency_key,
                payload_hash,
                payload_hash,
                receipt_url,
                receipt_hash,
                json.dumps(metadata, sort_keys=True),
                day_utc,
                now_iso,
            ),
        )
        return self._conn.execute("SELECT * FROM transactions WHERE id = ?", (tx_id,)).fetchone()

    def _check_settle_policy_and_state(
        self,
        row: Any,
        *,
        reservation_id: str,
        expected_policy_hash: str | None,
        now_iso: str,
        now_us: int,
    ) -> None:
        raw_status = str(row["status"])
        stored_pol = str(row["policy_hash"] or "").strip()
        if (
            expected_policy_hash
            and stored_pol
            and stored_pol != expected_policy_hash.strip()
        ):
            if raw_status in ("pending", "approved"):
                self._conn.execute(
                    "UPDATE reservations SET status = 'released', updated_at = ? WHERE id = ?",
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
            self._conn.execute(
                "UPDATE reservations SET status = ?, updated_at = ? WHERE id = ?",
                (ReservationStatus.EXPIRED.value, now_iso, reservation_id),
            )
            self._commit()
            raise InvalidReservationStateError("Reservation has expired")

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
        now_iso = _to_iso(now_dt)
        now_us = _to_epoch_us(now_dt)

        with self._lock:
            self._begin_immediate()
            try:
                row = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
                if row is None:
                    raise ReservationNotFoundError(f"Reservation {reservation_id!r} not found")

                final_merchant = merchant or row["merchant"] or row["payee"] or "unknown"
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
                    policy_hash=str(row["policy_hash"] or ""),
                )

                existing_tx = self._find_scoped_transaction(
                    row["agent_id"], tx_idem_key, resolved_hash
                )
                if existing_tx is not None:
                    self._commit()
                    return _row_to_reservation(row), existing_tx[0], existing_tx[1]

                if str(row["status"]) == ReservationStatus.SETTLED.value:
                    return self._replay_settled_row(
                        row,
                        actual_amount_micros=actual_amount_micros,
                        payload_hash=resolved_hash,
                        tx_idem_key=tx_idem_key,
                    )

                self._check_settle_policy_and_state(
                    row,
                    reservation_id=reservation_id,
                    expected_policy_hash=expected_policy_hash,
                    now_iso=now_iso,
                    now_us=now_us,
                )

                settle_amount = self._validate_settle_amount(row, actual_amount_micros)
                tx_id = f"tx_{uuid.uuid4().hex}"
                final_mandate_hash = mandate_hash or row["mandate_hash"]
                receipt_hash = _canonical_hash(
                    {
                        "transaction_id": tx_id,
                        "reservation_id": reservation_id,
                        "agent_id": row["agent_id"],
                        "protocol": protocol,
                        "merchant": final_merchant,
                        "amount_micros": settle_amount,
                        "currency": row["currency"],
                        "mandate_id": mandate_id,
                        "mandate_hash": final_mandate_hash,
                        "issued_at": now_iso,
                    }
                )
                self._conn.execute(
                    "UPDATE reservations SET status = ?, updated_at = ? WHERE id = ?",
                    (ReservationStatus.SETTLED.value, now_iso, reservation_id),
                )
                tx_row = self._insert_tx_with_hash(
                    tx_id=tx_id,
                    agent_id=row["agent_id"],
                    reservation_id=reservation_id,
                    mandate_id=mandate_id,
                    mandate_hash=final_mandate_hash,
                    task_id=row["task_id"],
                    protocol=protocol,
                    merchant=final_merchant,
                    amount_micros=settle_amount,
                    currency=row["currency"],
                    idempotency_key=tx_idem_key,
                    payload_hash=resolved_hash,
                    receipt_url=receipt_url,
                    receipt_hash=receipt_hash,
                    metadata=dict(metadata or {}),
                    day_utc=now_dt.strftime("%Y-%m-%d"),
                    now_iso=now_iso,
                )
                updated_res = self._conn.execute(
                    "SELECT * FROM reservations WHERE id = ?", (reservation_id,)
                ).fetchone()
                self._commit()
                tx = _row_to_transaction(tx_row)
                return _row_to_reservation(updated_res), tx, _receipt_from_tx(tx)
            except (InvalidReservationStateError, PolicyChangedReapprovalRequiredError):
                if self._conn.in_transaction:
                    self._rollback()
                raise
            except Exception:
                self._rollback()
                raise

    def record_transaction(
        self,
        *,
        agent_id: str,
        protocol: str,
        merchant: str,
        amount_micros: int,
        currency: str,
        idempotency_key: str,
        daily_hard_cap_micros: int | None = None,
        mandate_id: str | None = None,
        mandate_hash: str | None = None,
        task_id: str | None = None,
        receipt_url: str | None = None,
        metadata: dict[str, Any] | None = None,
        now: datetime | None = None,
        payload_hash: str | None = None,
    ) -> tuple[Transaction, Receipt]:
        if amount_micros < 0:
            raise ValueError("amount_micros must be non-negative")
        norm_currency = currency.upper()
        now_dt = _utc_now(now)
        now_iso = _to_iso(now_dt)
        day_utc = now_dt.strftime("%Y-%m-%d")
        resolved_hash = payload_hash or compute_ledger_payload_hash(
            agent_id=agent_id,
            amount_micros=amount_micros,
            currency=norm_currency,
            payee=merchant,
            protocol=protocol,
        )

        with self._lock:
            self._begin_immediate()
            try:
                existing = self._find_scoped_transaction(
                    agent_id, idempotency_key, resolved_hash
                )
                if existing is not None:
                    self._commit()
                    return existing

                self._expire_stale_reservations(now_dt)
                self._assert_daily_cap(
                    agent_id, norm_currency, day_utc, amount_micros, daily_hard_cap_micros
                )
                tx_id = f"tx_{uuid.uuid4().hex}"
                receipt_hash = _canonical_hash(
                    {
                        "transaction_id": tx_id,
                        "agent_id": agent_id,
                        "protocol": protocol,
                        "merchant": merchant,
                        "amount_micros": amount_micros,
                        "currency": norm_currency,
                        "mandate_id": mandate_id,
                        "mandate_hash": mandate_hash,
                        "issued_at": now_iso,
                    }
                )
                tx_row = self._insert_tx_with_hash(
                    tx_id=tx_id,
                    agent_id=agent_id,
                    reservation_id=None,
                    mandate_id=mandate_id,
                    mandate_hash=mandate_hash,
                    task_id=task_id,
                    protocol=protocol,
                    merchant=merchant,
                    amount_micros=amount_micros,
                    currency=norm_currency,
                    idempotency_key=idempotency_key,
                    payload_hash=resolved_hash,
                    receipt_url=receipt_url,
                    receipt_hash=receipt_hash,
                    metadata=dict(metadata or {}),
                    day_utc=day_utc,
                    now_iso=now_iso,
                )
                self._commit()
                tx = _row_to_transaction(tx_row)
                return tx, _receipt_from_tx(tx)
            except Exception:
                self._rollback()
                raise
