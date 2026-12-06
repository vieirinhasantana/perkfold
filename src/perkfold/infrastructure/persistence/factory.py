"""Plug-and-play persistence factories selecting SQLite or PostgreSQL from a DSN."""

from __future__ import annotations

from pathlib import Path

from core_ledger import SQLiteLedger

from perkfold.domain.ports import LedgerPort, PerkfoldRepository
from perkfold.infrastructure.persistence.postgres_connection import (
    is_postgres_dsn,
    normalize_sqlite_path,
)
from perkfold.infrastructure.persistence.postgres_ledger import PostgresPerkfoldLedger
from perkfold.infrastructure.persistence.postgres_store import PostgresPerkfoldStore
from perkfold.infrastructure.persistence.sqlite_store import PerkfoldStore


def create_perkfold_store(dsn: str | Path = ":memory:") -> PerkfoldRepository:
    """Create PostgresPerkfoldStore for postgresql:// DSNs or PerkfoldStore (SQLite) otherwise."""
    if is_postgres_dsn(dsn):
        return PostgresPerkfoldStore(str(dsn))
    return PerkfoldStore(normalize_sqlite_path(dsn))


def create_perkfold_ledger(dsn: str | Path = ":memory:") -> LedgerPort:
    """Create a PostgreSQL or SQLite ledger implementing LedgerPort based on DSN."""
    if is_postgres_dsn(dsn):
        return PostgresPerkfoldLedger(str(dsn))
    return SQLiteLedger(normalize_sqlite_path(dsn))
