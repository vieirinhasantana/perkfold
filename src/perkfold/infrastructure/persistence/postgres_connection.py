"""Database DSN detection, PostgreSQL connector, and connection pool for perkfold-oss."""

from __future__ import annotations

import contextlib
import importlib
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_POSTGRES_PREFIXES = ("postgresql://", "postgres://", "postgresql+psycopg://")


def is_postgres_dsn(dsn: str | Path) -> bool:
    """Return True when dsn targets PostgreSQL rather than a SQLite path."""
    return str(dsn).strip().lower().startswith(_POSTGRES_PREFIXES)


def normalize_sqlite_path(dsn: str | Path) -> str:
    """Normalize an optional sqlite:/// URI into a SQLite file path or :memory:."""
    text = str(dsn).strip()
    lower = text.lower()
    if lower == "sqlite:///:memory:":
        return ":memory:"
    if lower.startswith("sqlite:///"):
        return text[len("sqlite:///") :]
    return text


def _normalize_postgres_dsn(dsn: str) -> str:
    stripped = dsn.strip()
    lower = stripped.lower()
    if lower.startswith("postgresql+psycopg://"):
        return f"postgresql://{stripped[len('postgresql+psycopg://') :]}"
    if lower.startswith("postgres://"):
        return f"postgresql://{stripped[len('postgres://') :]}"
    return stripped


def connect_postgres(dsn: str) -> Any:
    """Open a dict-row autocommit PostgreSQL connection using psycopg (v3) or psycopg2."""
    pg_dsn = _normalize_postgres_dsn(dsn)
    try:
        psycopg = importlib.import_module("psycopg")
        rows = importlib.import_module("psycopg.rows")
        return psycopg.connect(pg_dsn, row_factory=rows.dict_row, autocommit=True)
    except ImportError:
        pass

    try:
        psycopg2 = importlib.import_module("psycopg2")
        extras = importlib.import_module("psycopg2.extras")
        conn = psycopg2.connect(pg_dsn, cursor_factory=extras.RealDictCursor)
        conn.autocommit = True
        return conn
    except ImportError as exc:
        raise ImportError(
            "PostgreSQL backend requested, but neither 'psycopg' nor 'psycopg2' is installed. "
            "Install PostgreSQL support via `pip install 'agent-suite-perkfold[postgres]'` "
            "or `uv sync --extra postgres`."
        ) from exc


def _is_connection_healthy(conn: Any) -> bool:
    if getattr(conn, "closed", False):
        return False
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            cur.fetchone()
        return True
    except Exception:
        return False


class PostgresConnectionPool:
    """Pooled PostgreSQL connector with health checks and automatic reconnect."""

    def __init__(
        self,
        dsn: str,
        *,
        min_size: int = 1,
        max_size: int = 10,
        connector: Callable[[str], Any] | None = None,
    ) -> None:
        self._dsn = _normalize_postgres_dsn(dsn)
        self._min_size = max(1, min_size)
        self._max_size = max(self._min_size, max_size)
        self._connector = connector or connect_postgres
        self._lock = threading.RLock()
        self._mode = "fallback"
        self._backend_pool: Any | None = None
        self._fallback_conn: Any | None = None
        if self._connector is connect_postgres:
            self._init_backend()

    def _init_backend(self) -> None:
        try:
            rows = importlib.import_module("psycopg.rows")
            psycopg_pool = importlib.import_module("psycopg_pool")
            self._backend_pool = psycopg_pool.ConnectionPool(
                self._dsn,
                min_size=self._min_size,
                max_size=self._max_size,
                kwargs={"row_factory": rows.dict_row, "autocommit": True},
                open=True,
            )
            self._mode = "psycopg_pool"
            return
        except ImportError:
            pass
        try:
            psycopg2_pool = importlib.import_module("psycopg2.pool")
            extras = importlib.import_module("psycopg2.extras")
            self._backend_pool = psycopg2_pool.ThreadedConnectionPool(
                self._min_size,
                self._max_size,
                self._dsn,
                cursor_factory=extras.RealDictCursor,
            )
            self._mode = "psycopg2_pool"
        except ImportError:
            self._mode = "fallback"

    @contextmanager
    def connection(self) -> Iterator[Any]:
        if self._mode == "psycopg_pool" and self._backend_pool is not None:
            with self._backend_pool.connection() as conn:
                if not _is_connection_healthy(conn):
                    fresh = self._connector(self._dsn)
                    try:
                        yield fresh
                    finally:
                        with contextlib.suppress(Exception):
                            fresh.close()
                    return
                yield conn
            return
        if self._mode == "psycopg2_pool" and self._backend_pool is not None:
            conn = self._backend_pool.getconn()
            put_close = False
            try:
                conn.autocommit = True
                if not _is_connection_healthy(conn):
                    put_close = True
                    self._backend_pool.putconn(conn, close=True)
                    conn = self._backend_pool.getconn()
                    conn.autocommit = True
                    put_close = False
                yield conn
            finally:
                with contextlib.suppress(Exception):
                    self._backend_pool.putconn(conn, close=put_close)
            return

        with self._lock:
            if self._fallback_conn is None or not _is_connection_healthy(self._fallback_conn):
                if self._fallback_conn is not None:
                    with contextlib.suppress(Exception):
                        self._fallback_conn.close()
                self._fallback_conn = self._connector(self._dsn)
            yield self._fallback_conn

    def close(self) -> None:
        with self._lock:
            if self._backend_pool is not None:
                if self._mode == "psycopg_pool":
                    self._backend_pool.close()
                elif self._mode == "psycopg2_pool":
                    self._backend_pool.closeall()
                self._backend_pool = None
            if self._fallback_conn is not None:
                with contextlib.suppress(Exception):
                    self._fallback_conn.close()
                self._fallback_conn = None


def pg_execute(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> None:
    """Execute a parameterized PostgreSQL statement."""
    with conn.cursor() as cur:
        cur.execute(sql, params)


def pg_fetchone(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> Any | None:
    """Execute a PostgreSQL query and return one dict-like row."""
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return cur.fetchone()


def pg_fetchall(conn: Any, sql: str, params: tuple[Any, ...] = ()) -> list[Any]:
    """Execute a PostgreSQL query and return all dict-like rows."""
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return list(cur.fetchall())
